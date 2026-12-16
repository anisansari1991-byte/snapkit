// sec fix 8 (H7): Linux harness for the NTFS reader (src/sk_ntfs.cpp), built with AddressSanitizer + UBSan by
// tests/unit/ntfs_test.sh. Developed by Anis Ansari - anis.ansari1991@gmail.com
//   ntfs_harness walk <image>         open + walk the whole tree from the root + read every file; prints one summary line
//                                     "OPEN-FAIL <reason>" or "OK dirs=.. files=.. unsafe=.. readerr=.. bytes=.. sum=.."
//   ntfs_harness cat <image> <path>   print the size and a checksum of one file ("CAT-FAIL <reason>" if refused)
//   ntfs_harness names <image>        every name in the tree, one per line: "SAFE <path>" / "UNSAFE <reason> <escaped path>"
//   ntfs_harness safename             built-in table test of skntfs::safeName
// Exit 0 whenever the program ends normally (refusals included); a crash / sanitizer report is the failure.
#include "../../src/sk_ntfs.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <set>

struct FileReader : skntfs::Reader {
    FILE* f = nullptr; uint64_t sz = 0;
    bool read(uint64_t off, void* buf, size_t len) override {
        if (off > sz || len > sz - off) return false;
        if (fseeko(f, (off_t)off, SEEK_SET)) return false;
        return fread(buf, 1, len, f) == len;
    }
    uint64_t size() const override { return sz; }
};
static std::string esc(const std::u16string& s) {
    std::string o;
    for (char16_t c : s) {
        if (c >= 0x20 && c < 0x7F && c != '%') o += (char)c;
        else { char b[8]; snprintf(b, sizeof b, "%%%04X", (unsigned)c); o += b; }
    }
    return o;
}
struct Walk {
    skntfs::Volume& v; uint64_t dirs = 0, files = 0, unsafe = 0, readerr = 0, bytes = 0, sum = 0, maxDepth = 0;
    bool listNames = false; std::set<uint64_t> seenDirs;
    explicit Walk(skntfs::Volume& vv) : v(vv) {}
    void go(uint64_t rec, const std::u16string& path, int depth) {
        if ((uint64_t)depth > maxDepth) maxDepth = depth;
        if (depth > 512) { printf("DEPTH-LIMIT\n"); return; }
        if (!seenDirs.insert(rec).second) { printf("LOOP at %s\n", esc(path).c_str()); return; }
        for (auto& c : v.children(rec)) {
            std::u16string p = path + u"\\" + c.name;
            const char* why = nullptr;
            bool ok = skntfs::safeName(c.name, &why);
            if (ok == c.unsafe) printf("MISMATCH unsafe flag %s\n", esc(p).c_str());
            if (!ok) { ++unsafe; if (listNames) printf("UNSAFE %s | %s\n", why, esc(p).c_str()); continue; }
            if (listNames) printf("SAFE %s\n", esc(p).c_str());
            if (c.dir) { ++dirs; if (!c.reparse) go(c.rec, p, depth + 1); continue; }
            ++files;
            std::string err; uint64_t n = 0;
            bool r = v.readFile(c.rec, [&](const uint8_t* d, size_t len) {
                for (size_t i = 0; i < len; ++i) sum = sum * 31 + d[i];
                n += len; return n <= (64ull << 20);           // never stream more than 64 MiB per file
            }, err);
            if (!r) ++readerr; else bytes += n;
            std::vector<std::pair<uint64_t, uint64_t>> ex; std::string e2; v.extents(c.rec, ex, e2);
        }
    }
};
static bool openImg(const char* path, FileReader& fr, skntfs::Volume& v) {
    fr.f = fopen(path, "rb");
    if (!fr.f) { printf("OPEN-FAIL cannot open file\n"); return false; }
    fseeko(fr.f, 0, SEEK_END); fr.sz = (uint64_t)ftello(fr.f);
    std::string err;
    if (!v.open(&fr, err)) { printf("OPEN-FAIL %s\n", err.c_str()); return false; }
    return true;
}
static int safenameTable() {
    struct T { const char16_t* n; bool ok; } t[] = {
        {u"good.txt", true}, {u"Report 2026.docx", true}, {u".gitignore", true}, {u"a..b", true}, {u"COM10", true}, {u"CONSOLE", true},
        {u"con", false}, {u"CON", false}, {u"con.txt", false}, {u"Con .txt", false}, {u"NUL", false}, {u"aux.tar.gz", false}, {u"PRN", false},
        {u"COM1", false}, {u"lpt9.log", false}, {u"COM0", false}, {u"LPT\u00B9", false}, {u"CONIN$", false}, {u"conout$.x", false}, {u"CLOCK$", false},
        {u"", false}, {u".", false}, {u"..", false}, {u"..\\..\\Windows\\x", false}, {u"C:\\x", false}, {u"C:", false}, {u"name:stream", false},
        {u"a/b", false}, {u"a\\b", false}, {u"x*y", false}, {u"q?", false}, {u"a\"b", false}, {u"<x>", false}, {u"p|q", false},
        {u"trail.", false}, {u"space ", false}, {u"line\nbreak", false}, {u"tab\tx", false}, {u"nul\x01", false},
    };
    int bad = 0;
    for (auto& x : t) {
        bool r = skntfs::safeName(x.n);
        if (r != x.ok) { printf("SAFENAME WRONG: %s -> %d\n", esc(x.n).c_str(), (int)r); ++bad; }
    }
    std::u16string l255(255, u'a'), l256(256, u'a');
    if (!skntfs::safeName(l255) || skntfs::safeName(l256)) { printf("SAFENAME WRONG: length limit\n"); ++bad; }
    printf("safename table: %d wrong\n", bad);
    return bad ? 1 : 0;
}
int main(int argc, char** argv) {
    if (argc >= 2 && !strcmp(argv[1], "safename")) return safenameTable();
    if (argc < 3) { fprintf(stderr, "usage: ntfs_harness walk|names|cat <image> [path]\n"); return 2; }
    FileReader fr; skntfs::Volume v;
    if (!openImg(argv[2], fr, v)) return 0;
    if (!strcmp(argv[1], "cat")) {
        if (argc < 4) return 2;
        std::string p = argv[3]; std::u16string up(p.begin(), p.end());
        uint64_t rec; std::string err;
        if (!v.lookup(up, rec, err)) { printf("CAT-FAIL %s\n", err.c_str()); return 0; }
        uint64_t n = 0, sum = 0;
        if (!v.readFile(rec, [&](const uint8_t* d, size_t len) { for (size_t i = 0; i < len; ++i) sum = sum * 31 + d[i]; n += len; return true; }, err)) {
            printf("CAT-FAIL %s\n", err.c_str()); return 0;
        }
        printf("CAT size=%llu sum=%llu\n", (unsigned long long)n, (unsigned long long)sum);
        return 0;
    }
    Walk w(v); w.listNames = !strcmp(argv[1], "names");
    w.go(skntfs::Volume::ROOT, u"", 0);
    printf("OK dirs=%llu files=%llu unsafe=%llu readerr=%llu bytes=%llu depth=%llu\n", (unsigned long long)w.dirs, (unsigned long long)w.files,
           (unsigned long long)w.unsafe, (unsigned long long)w.readerr, (unsigned long long)w.bytes, (unsigned long long)w.maxDepth);
    return 0;
}
