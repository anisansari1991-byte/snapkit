// SnapKit - minimal read-only NTFS parser for single file / folder restore from a snapshot image.
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch (no NTFS library).
// Portable C++ (builds on Linux too, for unit tests against mkntfs images).
//
// What it does: boot sector -> $MFT runs -> scans every FILE record once and builds the directory tree from
// $FILE_NAME attributes (parent reference), skipping DOS 8.3 names. File content comes from the unnamed
// $DATA attribute: resident data, non-resident runs (also split across extension records), sparse runs (zeros).
// Not supported (reported clearly): NTFS-compressed files, EFS-encrypted files, reparse points
// (symlinks / junctions / WOF-compressed system files / dedup), alternate data streams.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <functional>

namespace skntfs {

struct Reader {                     // random access to the raw volume (offset 0 = boot sector)
    virtual ~Reader() {}
    virtual bool read(uint64_t off, void* buf, size_t len) = 0;
    virtual uint64_t size() const { return 0; }   // sec fix 8: bytes readable (0 = unknown); bounds the boot sector's volume size
};

struct Entry {
    uint64_t rec = 0;
    std::u16string name;
    bool dir = false;
    bool reparse = false;
    uint64_t size = 0;
    uint64_t mtime = 0;             // 0.5c: last-write time (FILETIME) from $STANDARD_INFORMATION, 0 = unknown
    bool unsafe = false;            // sec fix 8 (H7): name is not a safe Windows file name (see safeName) - never written anywhere
};

// sec fix 8 (audit H7): a name from a snapshot may be written to disk only when this is true. Rejects: empty, longer
// than 255, "." / "..", control characters, \ / : * ? " < > |, a trailing dot or space, Windows device names
// (CON PRN AUX NUL COM0-9 LPT0-9 COM/LPT + superscript 1-3, CONIN$ CONOUT$ CLOCK$, also with an extension).
// why (optional) gets a short English reason.
bool safeName(const std::u16string& name, const char** why = nullptr);

class Volume {
public:
    bool open(Reader* r, std::string& err);
    // "" / "\" / "/" = root. Separators '\' or '/'. Case-insensitive (ASCII + Latin-1 folding).
    bool lookup(const std::u16string& path, uint64_t& rec, std::string& err) const;
    std::vector<Entry> children(uint64_t rec) const;          // sorted: folders first, then by name
    bool info(uint64_t rec, Entry& e) const;
    // streams the unnamed $DATA of a file into sink; false + err when unsupported / unreadable
    bool readFile(uint64_t rec, const std::function<bool(const uint8_t*, size_t)>& sink, std::string& err);
    // 0.5b exclude list: the cluster runs (lcn, count) of the unnamed $DATA of a file. Resident and sparse parts have none.
    // Works for compressed / encrypted / reparse files too (only the cluster positions are needed).
    bool extents(uint64_t rec, std::vector<std::pair<uint64_t, uint64_t>>& out, std::string& err);
    uint32_t clusterSize() const { return bpc_; }
    uint64_t totalClusters() const { return totClu_; }
    uint64_t recordCount() const { return nrec_; }
    static const uint64_t ROOT = 5;
private:
    struct Run { uint64_t vcn, len; int64_t lcn; };   // lcn < 0 = sparse
    struct Rec { uint8_t flags = 0; uint64_t size = 0; uint64_t mtime = 0; };  // flags: 1 in use, 2 dir, 4 reparse, 8 size known
    struct Link { uint64_t parent, rec; std::u16string name; };
    typedef std::vector<std::pair<uint64_t, std::pair<uint64_t, int64_t>>> RawRuns;
    bool decode(const uint8_t* p, const uint8_t* end, uint64_t vcn, RawRuns& out) const;   // sec fix 8: bounded mapping pairs
    bool readRecord(uint64_t i, std::vector<uint8_t>& buf);
    bool fixup(uint8_t* p) const;
    bool parseRecord(uint64_t i, const uint8_t* p);
    bool readClusters(uint64_t vcnStart, const std::vector<Run>& runs, uint64_t byteOff, uint8_t* out, size_t len);

    Reader* r_ = nullptr;
    uint32_t bps_ = 512, bpc_ = 4096, recSize_ = 1024;
    uint64_t mftLcn_ = 0, nrec_ = 0;
    uint64_t totClu_ = 0, maxVcn_ = 0;     // sec fix 8: clusters in the volume; highest vcn a run may reach (vcn * bpc fits 63 bits)
    std::vector<Run> mftRuns_;
    std::vector<Rec> recs_;
    std::vector<Link> links_;
    std::unordered_map<uint64_t, std::vector<uint32_t>> kids_;   // parent rec -> link indices
    std::unordered_map<uint64_t, std::vector<uint64_t>> ext_;    // base rec -> extension records
};

std::u16string foldCase(const std::u16string& s);
}
