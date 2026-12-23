// sk_udf.h - minimal read-only UDF reader for Windows setup discs (ISO files)  -  Developed by Anis Ansari (anis.ansari1991@gmail.com)
// Written from scratch (ECMA-167 / OSTA UDF 1.02, the format Microsoft's Windows 7 / 8 / 8.1 / 10 / 11 ISO files use;
// their ISO 9660 part only holds a README). Used by SnapKitSetup when Windows cannot open an ISO itself (Windows 7 has no
// Mount-DiskImage) or when opening it fails: only a few named files are copied out (sources\boot.wim, boot\boot.sdi).
// Portable C++ (no Windows headers) so the Linux CI unit test runs the same code. Every field read from the disc image is
// bounds-checked: a damaged or crafted ISO gives a plain error, never a crash. Only type-1 partition maps (UDF 1.02 -
// 2.01 discs); a UDF 2.50 metadata partition is refused with a clear message.
#pragma once
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace skudf {
using ReadFn = std::function<bool(uint64_t off, void* buf, size_t n)>;
struct Ext { uint64_t off; uint64_t len; bool zero; };   // byte offset in the ISO, length, "not recorded" (reads as zeros)
struct File { uint64_t size = 0; std::vector<Ext> ext; bool dir = false; std::vector<uint8_t> embedded; bool isEmbedded = false; };

class Reader {
public:
    bool open(ReadFn rd, uint64_t imageSize, std::string& err) {
        rd_ = rd; size_ = imageSize;
        uint8_t s[B];
        if (!sector(256, s) || tagId(s) != 2) { err = "not a UDF disc image (no anchor at sector 256)"; return false; }
        uint32_t vdsLen = le32(s + 16), vdsLoc = le32(s + 20);
        uint32_t n = vdsLen / B; if (n > 64) n = 64;
        bool havePd = false, haveLvd = false;
        for (uint32_t i = 0; i < n; ++i) {
            if (!sector((uint64_t)vdsLoc + i, s)) break;
            uint16_t t = tagId(s);
            if (t == 8) break;                                    // terminating descriptor
            if (t == 5 && !havePd) { partNum_ = le16(s + 22); partStart_ = le32(s + 188); partLen_ = le32(s + 192); havePd = true; }
            if (t == 6 && !haveLvd) {
                if (le32(s + 212) != B) { err = "UDF logical block size is not 2048"; return false; }
                fsdLbn_ = le32(s + 252);
                uint32_t mapLen = le32(s + 264), maps = le32(s + 268);
                if (maps < 1 || mapLen < 6 || 440 + 6 > B) { err = "UDF partition map missing"; return false; }
                uint8_t type = s[440];
                if (type != 1) { err = "UDF 2.50+ (metadata partition) is not supported - copy sources\\boot.wim out of the ISO and choose that file"; return false; }
                haveLvd = true;
            }
        }
        if (!havePd || !haveLvd) { err = "UDF volume descriptors not found"; return false; }
        if ((uint64_t)partStart_ * B >= size_) { err = "UDF partition lies outside the file"; return false; }
        if (!sector(lbnToSector(fsdLbn_), s) || tagId(s) != 256) { err = "UDF file set descriptor not found"; return false; }
        rootLbn_ = le32(s + 404);
        return true;
    }
    // path with '/' or '\' separators, compared case-insensitively (ASCII)
    bool find(const std::string& path, File& out, std::string& err) {
        File cur; if (!fileEntry(rootLbn_, cur, err)) return false;
        std::vector<std::string> parts; std::string p;
        for (char c : path) { if (c == '/' || c == '\\') { if (!p.empty()) parts.push_back(p); p.clear(); } else p += c; }
        if (!p.empty()) parts.push_back(p);
        for (size_t i = 0; i < parts.size(); ++i) {
            if (!cur.dir) { err = "not a folder on the disc: " + parts[i - 1]; return false; }
            std::vector<uint8_t> d; if (!readAll(cur, d, 64u << 20, err)) return false;
            uint32_t lbn = 0; bool found = false, isDir = false;
            size_t o = 0;
            while (o + 38 <= d.size()) {
                const uint8_t* f = d.data() + o;
                if (le16(f) != 257) break;
                uint8_t ch = f[18], lfi = f[19]; uint16_t liu = le16(f + 36);
                size_t total = (38 + (size_t)liu + lfi + 3) & ~(size_t)3;
                if (o + 38 + liu + lfi > d.size()) break;
                if (!(ch & 0x04) && !(ch & 0x08) && lfi > 0) {   // not deleted, not the parent entry
                    std::string name = decodeName(f + 38 + liu, lfi);
                    if (ieq(name, parts[i])) { lbn = le32(f + 24); isDir = (ch & 0x02) != 0; found = true; break; }
                }
                o += total;
            }
            if (!found) { err = "not on the disc: " + path; return false; }
            File nx; if (!fileEntry(lbn, nx, err)) return false;
            if (nx.dir != isDir && i + 1 < parts.size()) { err = "not a folder on the disc: " + parts[i]; return false; }
            cur = nx;
        }
        out = cur; return true;
    }
    // copy a file out in pieces; sink gets (data, n) and returns false to stop
    bool copy(const File& f, const std::function<bool(const uint8_t*, size_t)>& sink, std::string& err) {
        if (f.isEmbedded) return sink(f.embedded.data(), f.embedded.size());
        uint64_t left = f.size; std::vector<uint8_t> b(1u << 20);
        for (const Ext& e : f.ext) {
            uint64_t l = e.len < left ? e.len : left, off = 0;
            while (l) {
                size_t n = (size_t)(l < b.size() ? l : b.size());
                if (e.zero) memset(b.data(), 0, n);
                else if (e.off + off + n > size_ || !rd_(e.off + off, b.data(), n)) { err = "read error inside the disc image"; return false; }
                if (!sink(b.data(), n)) { err = "write error"; return false; }
                l -= n; off += n; left -= n;
            }
            if (!left) break;
        }
        if (left) { err = "file on the disc is shorter than its size"; return false; }
        return true;
    }
private:
    static const uint32_t B = 2048;
    ReadFn rd_; uint64_t size_ = 0;
    uint32_t partNum_ = 0, partStart_ = 0, partLen_ = 0, fsdLbn_ = 0, rootLbn_ = 0;
    static uint16_t le16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
    static uint32_t le32(const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
    static uint64_t le64(const uint8_t* p) { return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32); }
    static uint16_t tagId(const uint8_t* s) {   // descriptor tag with its checksum checked
        uint8_t sum = 0; for (int i = 0; i < 16; ++i) if (i != 4) sum = (uint8_t)(sum + s[i]);
        return sum == s[4] ? le16(s) : 0xFFFF;
    }
    uint64_t lbnToSector(uint32_t lbn) const { return (uint64_t)partStart_ + lbn; }
    bool sector(uint64_t sec, uint8_t* s) { uint64_t off = sec * B; return off + B <= size_ && rd_(off, s, B); }
    static bool ieq(const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) { char x = a[i], y = b[i]; if (x >= 'A' && x <= 'Z') x += 32; if (y >= 'A' && y <= 'Z') y += 32; if (x != y) return false; }
        return true;
    }
    static std::string decodeName(const uint8_t* p, size_t n) {   // OSTA compressed unicode -> ASCII (others become '?')
        std::string r; if (!n) return r;
        if (p[0] == 8) { for (size_t i = 1; i < n; ++i) r += (p[i] < 128) ? (char)p[i] : '?'; }
        else if (p[0] == 16) { for (size_t i = 1; i + 1 < n; i += 2) { uint16_t c = (uint16_t)((p[i] << 8) | p[i + 1]); r += c < 128 ? (char)c : '?'; } }
        return r;
    }
    bool fileEntry(uint32_t lbn, File& f, std::string& err) {
        uint8_t s[B];
        if (!sector(lbnToSector(lbn), s)) { err = "file entry outside the disc image"; return false; }
        uint16_t t = tagId(s); uint32_t lea, lad, adStart;
        if (t == 261) { lea = le32(s + 168); lad = le32(s + 172); adStart = 176; }
        else if (t == 266) { lea = le32(s + 208); lad = le32(s + 212); adStart = 216; }
        else { err = "damaged file entry on the disc"; return false; }
        if (lea > B || lad > B || adStart + lea + lad > B) { err = "damaged file entry on the disc"; return false; }
        f = File(); f.size = le64(s + 56); f.dir = s[16 + 11] == 4;
        int adType = le16(s + 16 + 18) & 7;
        const uint8_t* ad = s + adStart + lea;
        if (adType == 3) { if (f.size > lad) { err = "damaged embedded file"; return false; } f.isEmbedded = true; f.embedded.assign(ad, ad + f.size); return true; }
        size_t step = adType == 0 ? 8 : adType == 1 ? 16 : 0;
        if (!step) { err = "unsupported allocation type on the disc"; return false; }
        for (size_t o = 0; o + step <= lad; o += step) {
            uint32_t len = le32(ad + o), pos = le32(ad + o + 4);
            uint32_t kind = len >> 30; len &= 0x3FFFFFFF;
            if (!len) break;
            if (kind == 3) { err = "file split over several allocation blocks (not supported)"; return false; }
            Ext e; e.off = lbnToSector(pos) * B; e.len = len; e.zero = kind != 0;
            if (!e.zero && e.off + e.len > size_) { err = "file data outside the disc image"; return false; }
            f.ext.push_back(e);
        }
        return true;
    }
    bool readAll(const File& f, std::vector<uint8_t>& out, uint64_t cap, std::string& err) {
        if (f.size > cap) { err = "folder too large"; return false; }
        out.clear(); out.reserve((size_t)f.size);
        return copy(f, [&](const uint8_t* p, size_t n) { out.insert(out.end(), p, p + n); return true; }, err);
    }
};
}  // namespace skudf
