// SnapKit - minimal read-only NTFS parser. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
//
// sec fix 8 (security audit 2026-12-15, H7): every structure read from the image is bounded before use. All offset/length
// sums are done in 64 bits; boot-sector geometry must be powers of two in range (no undefined shifts); the volume size is
// the smaller of the boot sector and what the reader holds; $MFT lies inside the volume and its record count is capped by
// the volume; fixups need exactly recordSize/512 + 1 entries inside the record; the attribute walk is 64-bit checked with
// a loop limit and per-type minimum sizes; mapping pairs (runlists) are checked for zero / oversized lengths, vcn and lcn
// overflow and clusters outside the volume; a file's size must fit inside its own runs; extension records per file are
// capped; a folder keeps a single parent link (folders cannot be hard-linked, so the walk from the root is a tree and can
// never loop). File names are returned as stored; safeName() says whether one may be written to disk.
#include "sk_ntfs.h"
#include <cstring>
#include <climits>
#include <algorithm>

namespace skntfs {

static inline uint16_t u16(const uint8_t* p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint32_t u32(const uint8_t* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint64_t u64(const uint8_t* p) { return (uint64_t)u32(p) | (uint64_t)u32(p + 4) << 32; }
static const uint64_t REF_MASK = 0x0000FFFFFFFFFFFFull;
static const uint64_t MAX_RECORDS = 0xFFFFFFFFull;      // NTFS limit (32-bit file record numbers)
static const size_t   MAX_EXT_PER_FILE = 65536;        // extension records of one file
static const size_t   MAX_RUNS_PER_FILE = 1u << 22;    // data runs of one file
static const uint32_t MAX_ATTRS_PER_REC = 4096;        // loop limit for the attribute walk (65536 / 16)
static inline bool pow2(uint64_t x) { return x && !(x & (x - 1)); }

std::u16string foldCase(const std::u16string& s) {
    std::u16string r = s;
    for (auto& c : r) {
        if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32);
        else if (c >= 0xE0 && c <= 0xFE && c != 0xF7) c = (char16_t)(c - 32);
        else if (c >= 0x430 && c <= 0x44F) c = (char16_t)(c - 32);          // Cyrillic
    }
    return r;
}

bool safeName(const std::u16string& n, const char** why) {
    const char* w = nullptr;
    if (n.empty()) w = "empty name";
    else if (n.size() > 255) w = "name longer than 255 characters";
    else if (n == u"." || n == u"..") w = "'.' or '..' (parent folder)";
    else {
        for (char16_t c : n) {
            if (c < 0x20) { w = "control character in the name"; break; }
            if (c == u':') { w = "':' in the name (drive letter or alternate data stream)"; break; }
            if (c == u'\\' || c == u'/') { w = "path separator in the name"; break; }
            if (c == u'*' || c == u'?' || c == u'"' || c == u'<' || c == u'>' || c == u'|') { w = "character not allowed in Windows names"; break; }
        }
        if (!w && (n.back() == u'.' || n.back() == u' ')) w = "name ends with a dot or space";
        if (!w) {
            std::u16string base = n.substr(0, n.find(u'.'));
            while (!base.empty() && base.back() == u' ') base.pop_back();
            base = foldCase(base);
            static const char16_t* DEV[] = { u"CON", u"PRN", u"AUX", u"NUL", u"CONIN$", u"CONOUT$", u"CLOCK$" };
            for (auto d : DEV) if (base == d) w = "Windows device name";
            if (!w && base.size() == 4 && (base.compare(0, 3, u"COM") == 0 || base.compare(0, 3, u"LPT") == 0)) {
                char16_t c = base[3];
                if ((c >= u'0' && c <= u'9') || c == 0xB9 || c == 0xB2 || c == 0xB3) w = "Windows device name";
            }
        }
    }
    if (why) *why = w;
    return w == nullptr;
}

// decode a mapping-pairs array; every run must stay inside the volume (sparse runs: below maxVcn_)
bool Volume::decode(const uint8_t* p, const uint8_t* end, uint64_t vcn, RawRuns& out) const {
    if (p > end || vcn > maxVcn_) return false;
    int64_t lcn = 0;
    size_t n = 0;
    while (p < end && *p) {
        int lb = *p & 15, ob = *p >> 4; ++p;
        if (lb == 0 || lb > 8 || ob > 8 || (size_t)(end - p) < (size_t)(lb + ob)) return false;
        uint64_t len = 0; for (int i = 0; i < lb; ++i) len |= (uint64_t)p[i] << (8 * i);
        p += lb;
        if (len == 0 || len > maxVcn_ - vcn) return false;               // zero / vcn overflow
        if (ob == 0) { out.push_back({vcn, {len, -1}}); }
        else {
            uint64_t uo = 0; for (int i = 0; i < ob; ++i) uo |= (uint64_t)p[i] << (8 * i);
            if (ob < 8 && (p[ob - 1] & 0x80)) uo |= ~0ull << (8 * ob);        // sign-extend
            int64_t off = (int64_t)uo;
            if ((off > 0 && lcn > INT64_MAX - off) || (off < 0 && lcn < INT64_MIN - off)) return false;
            lcn += off;
            if (lcn < 0 || (uint64_t)lcn >= totClu_ || len > totClu_ - (uint64_t)lcn) return false;   // outside the volume
            out.push_back({vcn, {len, lcn}});
        }
        p += ob; vcn += len;
        if (++n > MAX_RUNS_PER_FILE) return false;
    }
    return true;
}

bool Volume::fixup(uint8_t* p) const {
    if (memcmp(p, "FILE", 4) != 0) return false;
    uint32_t uo = u16(p + 4), uc = u16(p + 6);
    if (uc < 2 || (uc - 1) * 512u != recSize_ || uo < 8 || (uo & 1) || uo + uc * 2u > recSize_) return false;
    uint8_t* usa = p + uo;
    for (uint32_t i = 1; i < uc; ++i) {
        uint8_t* end = p + i * 512 - 2;
        if (end[0] != usa[0] || end[1] != usa[1]) return false;
        end[0] = usa[i * 2]; end[1] = usa[i * 2 + 1];
    }
    return true;
}

// one attribute header inside a record: 64-bit checked. ok -> type/len set; false = end of the list or damaged
static bool attrAt(const uint8_t* p, uint32_t used, uint32_t off, uint32_t& type, uint32_t& len) {
    if ((uint64_t)off + 16 > used) return false;
    const uint8_t* a = p + off;
    type = u32(a); len = u32(a + 4);
    if (type == 0xFFFFFFFF) return false;
    if (len < 0x18 || (len & 7) || (uint64_t)off + len > used) return false;
    if (a[8] && len < 0x40) return false;                                   // non-resident header is 0x40 bytes
    if (a[9] && (uint64_t)u16(a + 10) + a[9] * 2ull > len) return false;   // attribute name inside the attribute
    return true;
}
// resident value [vo, vo+vl) inside the attribute
static bool resValue(const uint8_t* a, uint32_t len, uint32_t& vo, uint32_t& vl) {
    vl = u32(a + 0x10); vo = u16(a + 0x14);
    return (uint64_t)vo + vl <= len;
}
// first attribute offset + used size of a record (0 = damaged)
static bool recBounds(const uint8_t* p, uint32_t recSize, uint32_t& ao, uint32_t& used) {
    ao = u16(p + 0x14); used = u32(p + 0x18);
    if (used > recSize) used = recSize;
    return ao >= 0x18 && ao < used;
}

bool Volume::readClusters(uint64_t vcnStart, const std::vector<Run>& runs, uint64_t byteOff, uint8_t* out, size_t len) {
    (void)vcnStart;
    while (len) {
        uint64_t vcn = byteOff / bpc_, within = byteOff % bpc_;
        const Run* hit = nullptr;
        for (auto& r : runs) if (vcn >= r.vcn && vcn - r.vcn < r.len) { hit = &r; break; }
        if (!hit) return false;
        uint64_t runBytesLeft = (hit->len - (vcn - hit->vcn)) * bpc_ - within;   // < 2^63: runs end below maxVcn_
        size_t take = (size_t)std::min<uint64_t>(len, runBytesLeft);
        if (hit->lcn < 0) memset(out, 0, take);
        else if (!r_->read(((uint64_t)hit->lcn + (vcn - hit->vcn)) * bpc_ + within, out, take)) return false;
        out += take; len -= take; byteOff += take;
    }
    return true;
}

bool Volume::readRecord(uint64_t i, std::vector<uint8_t>& buf) {
    buf.resize(recSize_);
    if (i >= nrec_) return false;
    if (!readClusters(0, mftRuns_, i * recSize_, buf.data(), recSize_)) return false;
    return fixup(buf.data());
}

bool Volume::open(Reader* r, std::string& err) {
    r_ = r;
    mftRuns_.clear(); recs_.clear(); links_.clear(); kids_.clear(); ext_.clear(); nrec_ = 0;
    uint8_t bs[512];
    if (!r->read(0, bs, 512)) { err = "cannot read boot sector"; return false; }
    if (memcmp(bs + 3, "NTFS    ", 8) != 0) { err = "not an NTFS volume"; return false; }
    bps_ = u16(bs + 0x0B);
    if (!pow2(bps_) || bps_ < 256 || bps_ > 4096) { err = "bad NTFS geometry (bytes per sector)"; return false; }
    uint8_t spcRaw = bs[0x0D];
    uint32_t spc;
    if (spcRaw <= 0x80) spc = spcRaw;
    else { uint32_t sh = 256u - spcRaw; if (sh > 16) { err = "bad NTFS geometry (sectors per cluster)"; return false; } spc = 1u << sh; }
    if (!pow2(spc) || (uint64_t)bps_ * spc > (2u << 20)) { err = "bad NTFS geometry (cluster size)"; return false; }
    bpc_ = bps_ * spc;
    uint64_t totSec = u64(bs + 0x28);
    if (totSec == 0 || totSec > (1ull << 62) / bps_) { err = "bad NTFS geometry (volume size)"; return false; }
    uint64_t volBytes = totSec * bps_;
    if (r->size() && r->size() < volBytes) volBytes = r->size();
    totClu_ = volBytes / bpc_;
    maxVcn_ = (1ull << 62) / bpc_;
    if (totClu_ < 2) { err = "bad NTFS geometry (volume too small)"; return false; }
    mftLcn_ = u64(bs + 0x30);
    if (mftLcn_ >= totClu_) { err = "$MFT position outside the volume"; return false; }
    int8_t cpr = (int8_t)bs[0x40];
    if (cpr > 0) {
        uint64_t rs = (uint64_t)cpr * bpc_;
        if (rs > 65536) { err = "bad MFT record size"; return false; }
        recSize_ = (uint32_t)rs;
    } else {
        int sh = -(int)cpr;
        if (sh < 9 || sh > 16) { err = "bad MFT record size"; return false; }
        recSize_ = 1u << sh;
    }
    if (!pow2(recSize_) || recSize_ < 512 || recSize_ > 65536) { err = "bad MFT record size"; return false; }
    if ((uint64_t)mftLcn_ * bpc_ + recSize_ > volBytes) { err = "$MFT position outside the volume"; return false; }

    // record 0 = $MFT itself, read straight from mftLcn
    std::vector<uint8_t> rec(recSize_);
    if (!r->read(mftLcn_ * bpc_, rec.data(), recSize_) || !fixup(rec.data())) { err = "cannot read $MFT record"; return false; }
    uint32_t ao, used;
    if (!recBounds(rec.data(), recSize_, ao, used)) { err = "damaged $MFT record"; return false; }
    uint64_t mftSize = 0;
    RawRuns runs;
    uint32_t type = 0, len = 0, guard = 0;
    for (uint32_t off = ao; attrAt(rec.data(), used, off, type, len) && ++guard <= MAX_ATTRS_PER_REC; off += len) {
        const uint8_t* a = rec.data() + off;
        if (type == 0x80 && a[8] && a[9] == 0) {
            uint64_t svcn = u64(a + 0x10);
            if (svcn == 0) mftSize = u64(a + 0x30);
            uint32_t ro = u16(a + 0x20);
            if (ro < 0x40 || ro > len || !decode(a + ro, a + len, svcn, runs)) { err = "damaged $MFT data runs"; return false; }
        }
    }
    if (runs.empty() || !mftSize) { err = "$MFT has no data runs"; return false; }
    if (mftSize > volBytes) { err = "$MFT larger than the volume"; return false; }
    for (auto& x : runs) mftRuns_.push_back({x.first, x.second.first, x.second.second});
    nrec_ = mftSize / recSize_;
    // MFT may be longer than the runs we know (attribute list on a hugely fragmented MFT): cap to what is mapped
    uint64_t mapped = 0; for (auto& m : mftRuns_) mapped = std::max(mapped, m.vcn + m.len);
    nrec_ = std::min<uint64_t>(nrec_, mapped * bpc_ / recSize_);
    nrec_ = std::min<uint64_t>(nrec_, MAX_RECORDS);
    if (nrec_ <= ROOT) { err = "$MFT too small"; return false; }
    if (nrec_ > (uint64_t)(SIZE_MAX / 4 / sizeof(Rec))) { err = "$MFT too large for this program (use the 64-bit SnapKit)"; return false; }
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

    // a folder has exactly one parent (NTFS cannot hard-link folders): keep its first name only, drop links to itself and
    // links whose parent is not a folder, so every walk from the root is a tree (no loops, no folder reached twice)
    std::vector<Link> keep; keep.reserve(links_.size());
    std::vector<uint8_t> dirSeen;
    for (auto& L : links_) {
        if (L.rec == L.parent || L.rec >= recs_.size() || L.parent >= recs_.size()) continue;
        if (!(recs_[(size_t)L.parent].flags & 2)) continue;
        if (recs_[(size_t)L.rec].flags & 2) {
            if (L.rec == ROOT) continue;
            if (dirSeen.empty()) dirSeen.assign(recs_.size() / 8 + 1, 0);
            uint8_t& b = dirSeen[(size_t)(L.rec >> 3)]; uint8_t m = (uint8_t)(1u << (L.rec & 7));
            if (b & m) continue;
            b |= m;
        }
        keep.push_back(std::move(L));
    }
    links_.swap(keep);
    kids_.clear();
    for (uint32_t li = 0; li < links_.size(); ++li) kids_[links_[li].parent].push_back(li);
    return true;
}

bool Volume::parseRecord(uint64_t i, const uint8_t* p) {
    uint16_t flags = u16(p + 0x16);
    if (!(flags & 1)) return false;
    uint64_t base = u64(p + 0x20) & REF_MASK;
    uint32_t ao, used;
    if (!recBounds(p, recSize_, ao, used)) return false;
    if (base == i) base = 0;
    if (base && base >= nrec_) return false;
    uint64_t owner = base ? base : i;
    if (base) { auto& v = ext_[base]; if (v.size() >= MAX_EXT_PER_FILE) return false; v.push_back(i); }
    else { recs_[(size_t)i].flags |= 1; if (flags & 2) recs_[(size_t)i].flags |= 2; }
    uint32_t type = 0, len = 0, guard = 0;
    for (uint32_t off = ao; attrAt(p, used, off, type, len) && ++guard <= MAX_ATTRS_PER_REC; off += len) {
        const uint8_t* a = p + off;
        bool nonres = a[8] != 0; uint8_t nameLen = a[9];
        uint32_t vo = 0, vl = 0;
        if (type == 0x10 && !nonres && !base) {                 // $STANDARD_INFORMATION: last-write time at +8
            if (resValue(a, len, vo, vl) && vl >= 16) recs_[(size_t)i].mtime = u64(a + vo + 8);
        } else if (type == 0x30 && !nonres) {                          // $FILE_NAME
            if (resValue(a, len, vo, vl) && vl >= 0x42) {
                const uint8_t* v = a + vo;
                uint8_t nl = v[0x40], ns = v[0x41];
                if (ns != 2 && 0x42u + nl * 2u <= vl && owner >= 24 && links_.size() < 0xFFFFFFF0u) {
                    Link L; L.parent = u64(v) & REF_MASK; L.rec = owner;
                    L.name.reserve(nl);
                    for (int c = 0; c < nl; ++c) L.name += (char16_t)u16(v + 0x42 + c * 2);
                    links_.push_back(std::move(L));
                }
            }
        } else if (type == 0xC0) {                              // $REPARSE_POINT
            recs_[(size_t)owner].flags |= 4;
        } else if (type == 0x80 && nameLen == 0) {   // unnamed $DATA
            Rec& R = recs_[(size_t)owner];
            if (!nonres) { if (resValue(a, len, vo, vl)) { R.size = vl; R.flags |= 8; } }
            else if (u64(a + 0x10) == 0) { R.size = u64(a + 0x30); R.flags |= 8; }
        }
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
        e.unsafe = !safeName(e.name);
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
        if (part == u"..") { err = "'..' is not allowed in a snapshot path"; return false; }   // sec fix 8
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
        uint32_t ao, used;
        if (!recBounds(p, recSize_, ao, used)) { err = "damaged MFT record"; return false; }
        uint32_t type = 0, len = 0, guard = 0;
        for (uint32_t off = ao; attrAt(p, used, off, type, len) && ++guard <= MAX_ATTRS_PER_REC; off += len) {
            const uint8_t* a = p + off;
            if (type == 0x80 && a[9] == 0) {
                uint16_t af = u16(a + 0x0C);
                if (af & 0x0001) { err = "unsupported: NTFS-compressed file"; return false; }
                if (af & 0x4000) { err = "unsupported: EFS-encrypted file"; return false; }
                if (!a[8]) {
                    uint32_t vo, vl;
                    if (!resValue(a, len, vo, vl)) { err = "corrupt resident data"; return false; }
                    resData.assign(a + vo, a + vo + vl); resident = true; have = true;
                } else {
                    uint64_t svcn = u64(a + 0x10);
                    if (svcn == 0) { dataSize = u64(a + 0x30); initSize = u64(a + 0x38); have = true; }
                    uint32_t ro = u16(a + 0x20);
                    RawRuns rr;
                    if (ro < 0x40 || ro > len || !decode(a + ro, a + len, svcn, rr)) { err = "corrupt data runs"; return false; }
                    if (runs.size() + rr.size() > MAX_RUNS_PER_FILE) { err = "corrupt data runs (too many)"; return false; }
                    for (auto& x : rr) runs.push_back({x.first, x.second.first, x.second.second});
                }
            }
        }
    }
    if (!have) { err = "file has no data attribute"; return false; }
    if (resident) return sink(resData.data(), resData.size());
    std::sort(runs.begin(), runs.end(), [](const Run& a, const Run& b) { return a.vcn < b.vcn; });
    uint64_t covered = 0;                                  // runs must not overlap; the file must fit inside them
    for (auto& r : runs) { if (r.vcn < covered) { err = "corrupt data runs (overlapping)"; return false; } covered = r.vcn + r.len; }
    if (initSize > dataSize) initSize = dataSize;
    if (dataSize > covered * bpc_) { err = "file size larger than its clusters (damaged or crafted)"; return false; }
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
        uint32_t ao, used;
        if (!recBounds(p, recSize_, ao, used)) { err = "damaged MFT record"; return false; }
        uint32_t type = 0, len = 0, guard = 0;
        for (uint32_t off = ao; attrAt(p, used, off, type, len) && ++guard <= MAX_ATTRS_PER_REC; off += len) {
            const uint8_t* a = p + off;
            if (type == 0x80 && a[9] == 0 && a[8]) {
                uint32_t ro = u16(a + 0x20);
                RawRuns rr;
                if (ro < 0x40 || ro > len || !decode(a + ro, a + len, u64(a + 0x10), rr)) { err = "corrupt data runs"; return false; }
                for (auto& x : rr) if (x.second.second >= 0 && x.second.first) out.push_back({(uint64_t)x.second.second, x.second.first});
            }
        }
    }
    return true;
}

} // namespace skntfs
