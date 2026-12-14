// SnapKit - minimal read-only NTFS parser. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
#include "sk_ntfs.h"
#include <cstring>
#include <algorithm>

namespace skntfs {

static inline uint16_t u16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint32_t u32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint64_t u64(const uint8_t* p) { return (uint64_t)u32(p) | (uint64_t)u32(p + 4) << 32; }
static const uint64_t REF_MASK = 0x0000FFFFFFFFFFFFull;

std::u16string foldCase(const std::u16string& s) {
    std::u16string r = s;
    for (auto& c : r) {
        if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32);
        else if (c >= 0xE0 && c <= 0xFE && c != 0xF7) c = (char16_t)(c - 32);
        else if (c >= 0x430 && c <= 0x44F) c = (char16_t)(c - 32);          // Cyrillic
    }
    return r;
}

// decode a mapping-pairs array
static bool decodeRuns(const uint8_t* p, const uint8_t* end, uint64_t vcn, std::vector<std::pair<uint64_t, std::pair<uint64_t, int64_t>>>& out) {
    int64_t lcn = 0;
    while (p < end && *p) {
        int lb = *p & 15, ob = *p >> 4; ++p;
        if (lb == 0 || lb > 8 || ob > 8 || p + lb + ob > end) return false;
        uint64_t len = 0; for (int i = 0; i < lb; ++i) len |= (uint64_t)p[i] << (8 * i);
        p += lb;
        if (ob == 0) { out.push_back({vcn, {len, -1}}); }
        else {
            int64_t off = 0; for (int i = 0; i < ob; ++i) off |= (int64_t)((uint64_t)p[i] << (8 * i));
            if (p[ob - 1] & 0x80) for (int i = ob; i < 8; ++i) off |= (int64_t)((uint64_t)0xFF << (8 * i));
            lcn += off;
            if (lcn < 0) return false;
            out.push_back({vcn, {len, lcn}});
        }
        p += ob; vcn += len;
    }
    return true;
}

bool Volume::fixup(uint8_t* p) const {
    if (memcmp(p, "FILE", 4) != 0) return false;
    uint16_t uo = u16(p + 4), uc = u16(p + 6);
    if (uc == 0 || uo + uc * 2u > recSize_ || (uc - 1) * 512u > recSize_) return false;
    uint8_t* usa = p + uo;
    for (uint16_t i = 1; i < uc; ++i) {
        uint8_t* end = p + i * 512 - 2;
        if (end[0] != usa[0] || end[1] != usa[1]) return false;
        end[0] = usa[i * 2]; end[1] = usa[i * 2 + 1];
    }
    return true;
}

bool Volume::readClusters(uint64_t vcnStart, const std::vector<Run>& runs, uint64_t byteOff, uint8_t* out, size_t len) {
    (void)vcnStart;
    while (len) {
        uint64_t vcn = byteOff / bpc_, within = byteOff % bpc_;
        const Run* hit = nullptr;
        for (auto& r : runs) if (vcn >= r.vcn && vcn < r.vcn + r.len) { hit = &r; break; }
        if (!hit) return false;
        uint64_t runBytesLeft = (hit->vcn + hit->len - vcn) * bpc_ - within;
        size_t take = (size_t)std::min<uint64_t>(len, runBytesLeft);
        if (hit->lcn < 0) memset(out, 0, take);
        else if (!r_->read(((uint64_t)hit->lcn + (vcn - hit->vcn)) * bpc_ + within, out, take)) return false;
        out += take; len -= take; byteOff += take;
    }
    return true;
}

bool Volume::readRecord(uint64_t i, std::vector<uint8_t>& buf) {
    buf.resize(recSize_);
    if (i >= nrec_ && nrec_) return false;
    if (!readClusters(0, mftRuns_, i * recSize_, buf.data(), recSize_)) return false;
    return fixup(buf.data());
}

bool Volume::open(Reader* r, std::string& err) {
    r_ = r;
    uint8_t bs[512];
    if (!r->read(0, bs, 512)) { err = "cannot read boot sector"; return false; }
    if (memcmp(bs + 3, "NTFS    ", 8) != 0) { err = "not an NTFS volume"; return false; }
    bps_ = u16(bs + 0x0B);
    uint8_t spcRaw = bs[0x0D];
    uint32_t spc = spcRaw <= 0x80 ? spcRaw : (1u << (256 - spcRaw));
    bpc_ = bps_ * spc;
    if (bps_ < 256 || bpc_ == 0 || bpc_ > (2u << 20)) { err = "bad NTFS geometry"; return false; }
    mftLcn_ = u64(bs + 0x30);
    int8_t cpr = (int8_t)bs[0x40];
    recSize_ = cpr > 0 ? (uint32_t)cpr * bpc_ : (1u << (-cpr));
    if (recSize_ < 512 || recSize_ > 65536) { err = "bad MFT record size"; return false; }

    // record 0 = $MFT itself, read straight from mftLcn
    std::vector<uint8_t> rec(recSize_);
    if (!r->read(mftLcn_ * bpc_, rec.data(), recSize_) || !fixup(rec.data())) { err = "cannot read $MFT record"; return false; }
    uint16_t ao = u16(rec.data() + 0x14);
    uint64_t mftSize = 0;
    std::vector<std::pair<uint64_t, std::pair<uint64_t, int64_t>>> runs;
    for (uint32_t off = ao; off + 16 <= recSize_;) {
        const uint8_t* a = rec.data() + off;
        uint32_t type = u32(a), len = u32(a + 4);
        if (type == 0xFFFFFFFF || len < 16 || off + len > recSize_) break;
        if (type == 0x80 && a[8] && a[9] == 0) {
            uint64_t svcn = u64(a + 0x10);
            if (svcn == 0) mftSize = u64(a + 0x30);
            decodeRuns(a + u16(a + 0x20), a + len, svcn, runs);
        }
        off += len;
    }
    if (runs.empty() || !mftSize) { err = "$MFT has no data runs"; return false; }
    for (auto& x : runs) mftRuns_.push_back({x.first, x.second.first, x.second.second});
    nrec_ = mftSize / recSize_;
    // MFT may be longer than the runs we know (attribute list on a hugely fragmented MFT): cap to what is mapped
    uint64_t mapped = 0; for (auto& m : mftRuns_) mapped = std::max(mapped, m.vcn + m.len);
    nrec_ = std::min<uint64_t>(nrec_, mapped * bpc_ / recSize_);
    recs_.assign((size_t)nrec_, Rec());

    // scan the MFT in 1 MiB blocks
    const size_t per = std::max<size_t>(1, (1u << 20) / recSize_);
    std::vector<uint8_t> block(per * recSize_);
    for (uint64_t i = 0; i < nrec_; i += per) {
        size_t n = (size_t)std::min<uint64_t>(per, nrec_ - i);
        if (!readClusters(0, mftRuns_, i * recSize_, block.data(), n * recSize_)) { err = "cannot read the MFT"; return false; }
        for (size_t k = 0; k < n; ++k) {
            uint8_t* p = block.data() + k * recSize_;
            if (memcmp(p, "FILE", 4) != 0 || !fixup(p)) continue;
            parseRecord(i + k, p);
        }
    }
    if (!(recs_.size() > ROOT && (recs_[ROOT].flags & 2))) { err = "root folder not found in the MFT"; return false; }
    return true;
}

bool Volume::parseRecord(uint64_t i, const uint8_t* p) {
    uint16_t flags = u16(p + 0x16);
    if (!(flags & 1)) return false;
    uint64_t base = u64(p + 0x20) & REF_MASK;
    uint16_t ao = u16(p + 0x14);
    uint32_t used = u32(p + 0x18); if (used > recSize_) used = recSize_;
    uint64_t owner = base ? base : i;
    if (base) { if (base < nrec_) ext_[base].push_back(i); }
    else { recs_[(size_t)i].flags |= 1; if (flags & 2) recs_[(size_t)i].flags |= 2; }
    for (uint32_t off = ao; off + 16 <= used;) {
        const uint8_t* a = p + off;
        uint32_t type = u32(a), len = u32(a + 4);
        if (type == 0xFFFFFFFF || len < 16 || off + len > used) break;
        bool nonres = a[8] != 0; uint8_t nameLen = a[9];
        if (type == 0x10 && !nonres && !base) {                 // $STANDARD_INFORMATION: last-write time at +8
            uint32_t vl = u32(a + 0x10); uint16_t vo = u16(a + 0x14);
            if (vo + 16u <= len && vl >= 16) recs_[(size_t)i].mtime = u64(a + vo + 8);
        } else if (type == 0x30 && !nonres) {                          // $FILE_NAME
            uint32_t vl = u32(a + 0x10); uint16_t vo = u16(a + 0x14);
            if (vo + vl <= len && vl >= 0x42) {
                const uint8_t* v = a + vo;
                uint8_t nl = v[0x40], ns = v[0x41];
                if (ns != 2 && 0x42u + nl * 2u <= vl && owner >= 24) {
                    Link L; L.parent = u64(v) & REF_MASK; L.rec = owner;
                    for (int c = 0; c < nl; ++c) L.name += (char16_t)u16(v + 0x42 + c * 2);
                    kids_[L.parent].push_back((uint32_t)links_.size());
                    links_.push_back(L);
                }
            }
        } else if (type == 0xC0) {                              // $REPARSE_POINT
            if (owner < nrec_) recs_[(size_t)owner].flags |= 4;
        } else if (type == 0x80 && nameLen == 0 && owner < nrec_) {   // unnamed $DATA
            Rec& R = recs_[(size_t)owner];
            if (!nonres) { R.size = u32(a + 0x10); R.flags |= 8; }
            else if (u64(a + 0x10) == 0) { R.size = u64(a + 0x30); R.flags |= 8; }
        }
        off += len;
    }
    return true;
}

bool Volume::info(uint64_t rec, Entry& e) const {
    if (rec >= recs_.size() || !(recs_[(size_t)rec].flags & 1)) return false;
    e.rec = rec; e.dir = (recs_[(size_t)rec].flags & 2) != 0; e.reparse = (recs_[(size_t)rec].flags & 4) != 0;
    e.size = e.dir ? 0 : recs_[(size_t)rec].size;
    e.mtime = recs_[(size_t)rec].mtime;
    return true;
}

std::vector<Entry> Volume::children(uint64_t rec) const {
    std::vector<Entry> out;
    auto it = kids_.find(rec);
    if (it == kids_.end()) return out;
    for (uint32_t li : it->second) {
        const Link& L = links_[li];
        Entry e;
        if (!info(L.rec, e)) continue;
        e.name = L.name;
        out.push_back(e);
    }
    std::sort(out.begin(), out.end(), [](const Entry& a, const Entry& b) {
        if (a.dir != b.dir) return a.dir;
        return foldCase(a.name) < foldCase(b.name);
    });
    out.erase(std::unique(out.begin(), out.end(), [](const Entry& a, const Entry& b) { return a.rec == b.rec && a.name == b.name; }), out.end());
    return out;
}

bool Volume::lookup(const std::u16string& path, uint64_t& rec, std::string& err) const {
    rec = ROOT;
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == u'\\' || path[i] == u'/')) ++i;
        if (i >= path.size()) break;
        size_t j = i; while (j < path.size() && path[j] != u'\\' && path[j] != u'/') ++j;
        std::u16string part = foldCase(path.substr(i, j - i));
        i = j;
        if (part == u".") continue;
        auto it = kids_.find(rec);
        bool found = false;
        if (it != kids_.end()) for (uint32_t li : it->second) {
            const Link& L = links_[li];
            if (L.rec < recs_.size() && (recs_[(size_t)L.rec].flags & 1) && foldCase(L.name) == part) { rec = L.rec; found = true; break; }
        }
        if (!found) { err = "path not found in the snapshot"; return false; }
    }
    return true;
}

bool Volume::readFile(uint64_t rec, const std::function<bool(const uint8_t*, size_t)>& sink, std::string& err) {
    Entry e;
    if (!info(rec, e)) { err = "no such file"; return false; }
    if (e.dir) { err = "is a folder"; return false; }
    if (e.reparse) { err = "unsupported: reparse point (symbolic link, junction, WOF-compressed or deduplicated file)"; return false; }
    std::vector<uint64_t> recsToRead{rec};
    auto it = ext_.find(rec);
    if (it != ext_.end()) recsToRead.insert(recsToRead.end(), it->second.begin(), it->second.end());
    std::vector<Run> runs;
    uint64_t dataSize = 0, initSize = 0; bool have = false, resident = false;
    std::vector<uint8_t> resData, buf;
    for (uint64_t r : recsToRead) {
        if (!readRecord(r, buf)) { err = "cannot read MFT record"; return false; }
        const uint8_t* p = buf.data();
        uint16_t ao = u16(p + 0x14); uint32_t used = std::min<uint32_t>(u32(p + 0x18), recSize_);
        for (uint32_t off = ao; off + 16 <= used;) {
            const uint8_t* a = p + off;
            uint32_t type = u32(a), len = u32(a + 4);
            if (type == 0xFFFFFFFF || len < 16 || off + len > used) break;
            if (type == 0x80 && a[9] == 0) {
                uint16_t af = u16(a + 0x0C);
                if (af & 0x0001) { err = "unsupported: NTFS-compressed file"; return false; }
                if (af & 0x4000) { err = "unsupported: EFS-encrypted file"; return false; }
                if (!a[8]) {
                    uint32_t vl = u32(a + 0x10); uint16_t vo = u16(a + 0x14);
                    if (vo + vl > len) { err = "corrupt resident data"; return false; }
                    resData.assign(a + vo, a + vo + vl); resident = true; have = true;
                } else {
                    uint64_t svcn = u64(a + 0x10);
                    if (svcn == 0) { dataSize = u64(a + 0x30); initSize = u64(a + 0x38); have = true; }
                    std::vector<std::pair<uint64_t, std::pair<uint64_t, int64_t>>> rr;
                    if (!decodeRuns(a + u16(a + 0x20), a + len, svcn, rr)) { err = "corrupt data runs"; return false; }
                    for (auto& x : rr) runs.push_back({x.first, x.second.first, x.second.second});
                }
            }
            off += len;
        }
    }
    if (!have) { err = "file has no data attribute"; return false; }
    if (resident) return sink(resData.data(), resData.size());
    std::sort(runs.begin(), runs.end(), [](const Run& a, const Run& b) { return a.vcn < b.vcn; });
    const size_t BLK = 1u << 20;
    std::vector<uint8_t> chunk(BLK);
    for (uint64_t pos = 0; pos < dataSize;) {
        size_t take = (size_t)std::min<uint64_t>(BLK, dataSize - pos);
        if (pos >= initSize) memset(chunk.data(), 0, take);
        else {
            size_t valid = (size_t)std::min<uint64_t>(take, initSize - pos);
            if (!readClusters(0, runs, pos, chunk.data(), valid)) { err = "file data outside its runs (damaged or unsupported layout)"; return false; }
            if (valid < take) memset(chunk.data() + valid, 0, take - valid);
        }
        if (!sink(chunk.data(), take)) { err = "write failed"; return false; }
        pos += take;
    }
    if (dataSize == 0 && !sink(chunk.data(), 0)) { err = "write failed"; return false; }
    return true;
}

bool Volume::extents(uint64_t rec, std::vector<std::pair<uint64_t, uint64_t>>& out, std::string& err) {
    out.clear();
    if (rec >= recs_.size() || !(recs_[(size_t)rec].flags & 1)) { err = "no such file"; return false; }
    std::vector<uint64_t> recsToRead{rec};
    auto it = ext_.find(rec);
    if (it != ext_.end()) recsToRead.insert(recsToRead.end(), it->second.begin(), it->second.end());
    std::vector<uint8_t> buf;
    for (uint64_t r : recsToRead) {
        if (!readRecord(r, buf)) { err = "cannot read MFT record"; return false; }
        const uint8_t* p = buf.data();
        uint16_t ao = u16(p + 0x14); uint32_t used = std::min<uint32_t>(u32(p + 0x18), recSize_);
        for (uint32_t off = ao; off + 16 <= used;) {
            const uint8_t* a = p + off;
            uint32_t type = u32(a), len = u32(a + 4);
            if (type == 0xFFFFFFFF || len < 16 || off + len > used) break;
            if (type == 0x80 && a[9] == 0 && a[8]) {
                std::vector<std::pair<uint64_t, std::pair<uint64_t, int64_t>>> rr;
                if (!decodeRuns(a + u16(a + 0x20), a + len, u64(a + 0x10), rr)) { err = "corrupt data runs"; return false; }
                for (auto& x : rr) if (x.second.second >= 0 && x.second.first) out.push_back({(uint64_t)x.second.second, x.second.first});
            }
            off += len;
        }
    }
    return true;
}

} // namespace skntfs
