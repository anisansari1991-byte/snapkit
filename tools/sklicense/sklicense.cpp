// sklicense - SnapKit licence tool (VENDOR / DISTRIBUTOR ONLY, never shipped to customers, never in setup).
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch. Same formats as src/sk_lic.h.
// The Android distributor app (later) does the same steps on the phone; this tool is for Anis and for the automated tests.
//
//   sklicense genkey <private-key-file>                      new ECDSA P-256 key pair (master key once, offline; or a pack key)
//   sklicense pub    <private-key-file>                      print the public key (master: SK_LICENSE_PUBKEY for build.sh)
//   sklicense pack   --master <file> --packkey <file> --dist <id> --quota <N> --first <serial> [--last <serial>]
//                    [--device <16 hex>]                     master signs a credit pack for a distributor (prints SKPACK1-...)
//   sklicense key    --pack <pack file|text> --packkey <file> --serial <n> --request <request code>
//                    [--edition home|pro|business] [--features <hex>] [--expires YYYY-MM-DD]   (prints SK1-... activation key)
//   sklicense show   <key>                                   decode a key (no signature check)
//   sklicense manifest --key <update-key file> --version <x.y.z> --url <https://... or /v1/download/name> --file <SnapKitSetup.exe>
//                    [--min <x.y>] [--notes-en-file <utf-8 file>] [--notes-ar-file <utf-8 file>] [--out <file>]
//                    0.7 F2: signed update manifest (UPDATE key, offline on Anis's PC) - upload it to the server (server/README.md)
//   (the activation SERVER key and the UPDATE key are made with genkey too; "pub" prints their public halves for build.sh)
//   --force          (tests only) also make keys that SnapKit must refuse: serial outside the pack, pack key not certified
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include "../../src/sk_crypto.h"
#include "../../src/sk_lic.h"

static const char* KEY_MAGIC = "SKLIC-P256-PRIVATE-V1";
static std::string narrow(const wchar_t* w) { std::string s; for (; *w; ++w) s += (char)(*w < 128 ? *w : '?'); return s; }
static bool readFile(const std::string& path, std::string& out) {
    FILE* f = fopen(path.c_str(), "rb"); if (!f) return false;
    char buf[8192]; size_t n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f); buf[n] = 0; out = buf; return true;
}
static bool readKey(const std::string& path, uint8_t priv[96]) {
    std::string t;
    if (!readFile(path, t)) { fprintf(stderr, "cannot open key file %s\n", path.c_str()); return false; }
    if (t.compare(0, strlen(KEY_MAGIC), KEY_MAGIC) != 0) { fprintf(stderr, "%s is not a SnapKit licence key file\n", path.c_str()); return false; }
    std::vector<uint8_t> b;
    if (!skc::hexDec(t.substr(strlen(KEY_MAGIC)), b) || b.size() != 96) { fprintf(stderr, "damaged key file %s\n", path.c_str()); return false; }
    memcpy(priv, b.data(), 96); return true;
}
static uint16_t parseDay(const std::string& s) {      // YYYY-MM-DD -> days since 2026-01-01
    int y, m, d; if (sscanf(s.c_str(), "%d-%d-%d", &y, &m, &d) != 3) return 0;
    SYSTEMTIME st{}; st.wYear = (WORD)y; st.wMonth = (WORD)m; st.wDay = (WORD)d; FILETIME ft;
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    uint64_t u = ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) / 10000000ull) - 11644473600ull;
    uint32_t day = skl::dayOf(u); return (uint16_t)(day ? day : 1);
}

int wmain(int argc, wchar_t** argv) {
    fprintf(stderr, "sklicense - SnapKit licence tool (vendor / distributor only). Developed by Anis Ansari - anis.ansari1991@gmail.com\n");
    if (argc < 2) { fprintf(stderr, "usage: sklicense genkey|pub|pack|key|show|manifest ...\n"); return 1; }
    std::string cmd = narrow(argv[1]);
    std::vector<std::string> a; for (int i = 2; i < argc; ++i) a.push_back(narrow(argv[i]));
    auto opt = [&](const char* name) -> std::string { for (size_t i = 0; i + 1 < a.size(); ++i) if (a[i] == name) return a[i + 1]; return ""; };
    bool force = false; for (auto& x : a) if (x == "--force") force = true;
    if (cmd == "genkey") {
        if (a.empty()) return 1;
        if (GetFileAttributesA(a[0].c_str()) != INVALID_FILE_ATTRIBUTES) { fprintf(stderr, "%s already exists - not overwritten.\n", a[0].c_str()); return 1; }
        uint8_t priv[96]; if (!skc::ecdsaGenerate(priv)) { fprintf(stderr, "key generation failed\n"); return 2; }
        std::string out = std::string(KEY_MAGIC) + "\n" + skc::hexEnc(priv, 32) + "\n" + skc::hexEnc(priv + 32, 32) + "\n" + skc::hexEnc(priv + 64, 32) + "\n";
        FILE* f = fopen(a[0].c_str(), "wb"); if (!f) return 2; fwrite(out.data(), 1, out.size(), f); fclose(f);
        SecureZeroMemory(priv + 64, 32);
        printf("PUBLIC KEY: %s\n", skc::hexEnc(priv, 64).c_str());
        printf("Keep %s offline and never put it in git.\n", a[0].c_str());
        return 0;
    }
    if (cmd == "pub") { uint8_t p[96]; if (a.empty() || !readKey(a[0], p)) return 2; printf("%s\n", skc::hexEnc(p, 64).c_str()); SecureZeroMemory(p, 96); return 0; }
    if (cmd == "pack") {
        uint8_t mk[96], pk[96];
        if (!readKey(opt("--master"), mk) || !readKey(opt("--packkey"), pk)) return 2;
        skl::Pack p; p.dist = (uint32_t)strtoul(opt("--dist").c_str(), nullptr, 10); p.quota = (uint32_t)strtoul(opt("--quota").c_str(), nullptr, 10);
        p.first = (uint32_t)strtoul(opt("--first").c_str(), nullptr, 10);
        p.last = opt("--last").empty() ? p.first + p.quota - 1 : (uint32_t)strtoul(opt("--last").c_str(), nullptr, 10);
        std::vector<uint8_t> dev; if (!opt("--device").empty() && (!skc::hexDec(opt("--device"), dev) || dev.size() != 8)) { fprintf(stderr, "--device needs 16 hex digits\n"); return 1; }
        if (!dev.empty()) memcpy(p.device, dev.data(), 8);
        if (!p.quota || p.last < p.first || (uint64_t)p.last - p.first + 1 > p.quota) { fprintf(stderr, "quota / serial range do not fit\n"); return 1; }
        memcpy(p.pub, pk, 64);
        uint8_t h[32]; skl::packHashToSign(p, h);
        bool ok = skc::ecdsaSign(mk, h, p.sig); SecureZeroMemory(mk, 96); SecureZeroMemory(pk, 96);
        if (!ok) { fprintf(stderr, "signing failed\n"); return 2; }
        printf("%s\n", skl::packText(p).c_str());
        return 0;
    }
    if (cmd == "key") {
        std::string pt = opt("--pack"), ptext;
        if (!readFile(pt, ptext)) ptext = pt;
        skl::Pack p; if (!skl::packParse(ptext, p)) { fprintf(stderr, "not a SnapKit credit pack\n"); return 3; }
        uint8_t pk[96]; if (!readKey(opt("--packkey"), pk)) return 2;
        if (memcmp(pk, p.pub, 64) != 0 && !force) { fprintf(stderr, "this pack key does not belong to the credit pack\n"); return 3; }
        skl::Request r; int rr = skl::requestParse(opt("--request"), r);
        if (rr) { fprintf(stderr, rr == 2 ? "request code has a typo (checksum wrong)\n" : "this is not a SnapKit request code\n"); return 3; }
        skl::Key k; k.serial = (uint32_t)strtoul(opt("--serial").c_str(), nullptr, 10);
        if ((k.serial < p.first || k.serial > p.last) && !force) { fprintf(stderr, "serial %u is outside the pack (%u-%u)\n", k.serial, p.first, p.last); return 3; }
        std::string ed = opt("--edition"); k.edition = ed == "home" ? skl::ED_HOME : ed == "business" ? skl::ED_BUSINESS : skl::ED_PRO;
        if (!opt("--features").empty()) k.features = (uint16_t)strtoul(opt("--features").c_str(), nullptr, 16);
        if (!opt("--expires").empty()) { k.expiry = parseDay(opt("--expires")); if (!k.expiry) { fprintf(stderr, "--expires needs YYYY-MM-DD (2026 or later)\n"); return 1; } }
        memcpy(k.board, r.board, 8); memcpy(k.disk, r.disk, 4);
        uint8_t h[32]; skl::keyHashToSign(p, k, h);
        bool ok = skc::ecdsaSign(pk, h, k.sig); SecureZeroMemory(pk, 96);
        if (!ok) { fprintf(stderr, "signing failed\n"); return 2; }
        printf("%s\n", skl::licText(p, k).c_str());
        return 0;
    }
    if (cmd == "manifest") {
        uint8_t uk[96]; if (!readKey(opt("--key"), uk)) return 2;
        std::string ver = opt("--version"), url = opt("--url"), file = opt("--file");
        if (ver.empty() || url.empty() || file.empty()) { fprintf(stderr, "manifest needs --version, --url and --file\n"); return 1; }
        for (char c : ver) if (!(isalnum((unsigned char)c) || c == '.' || c == '-')) { fprintf(stderr, "bad --version\n"); return 1; }
        FILE* f = fopen(file.c_str(), "rb"); if (!f) { fprintf(stderr, "cannot open %s\n", file.c_str()); return 2; }
        skc::Sha256 h; std::vector<uint8_t> b(1 << 20); size_t n, size = 0;
        while ((n = fread(b.data(), 1, b.size(), f)) > 0) { h.update(b.data(), n); size += n; }
        fclose(f); uint8_t dg[32]; h.final(dg);
        auto oneLine = [&](const char* o) { std::string t, r; if (!opt(o).empty() && readFile(opt(o), t)) { if (t.size() >= 3 && (uint8_t)t[0] == 0xEF) t = t.substr(3); for (char c : t) r += (c == '\r' || c == '\n' || c == '\t') ? ' ' : c; } while (!r.empty() && r.back() == ' ') r.pop_back(); return r; };
        std::string body = "SKUPD1\nversion=" + ver + "\nurl=" + url + "\nsize=" + std::to_string(size) + "\nsha256=" + skc::hexEnc(dg, 32) + "\n";
        if (!opt("--min").empty()) body += "minver=" + opt("--min") + "\n";
        std::string ne = oneLine("--notes-en-file"), na = oneLine("--notes-ar-file");
        if (!ne.empty()) body += "notes_en=" + ne + "\n";
        if (!na.empty()) body += "notes_ar=" + na + "\n";
        skc::Sha256 m; const char* d = "SNAPKIT-UPDATE-1"; m.update(d, strlen(d)); m.update(body.data(), body.size()); uint8_t md[32]; m.final(md);
        uint8_t sig[64]; bool ok = skc::ecdsaSign(uk, md, sig); SecureZeroMemory(uk, 96);
        if (!ok) { fprintf(stderr, "signing failed\n"); return 2; }
        std::string out = body + "sig=" + skc::hexEnc(sig, 64) + "\n";
        if (!opt("--out").empty()) { FILE* o = fopen(opt("--out").c_str(), "wb"); if (!o) return 2; fwrite(out.data(), 1, out.size(), o); fclose(o); fprintf(stderr, "manifest written: %s\n", opt("--out").c_str()); }
        else fwrite(out.data(), 1, out.size(), stdout);
        return 0;
    }
    if (cmd == "show") {
        std::string t; for (auto& x : a) t += x;
        skl::Pack p; skl::Key k; if (!skl::licParse(t, p, k)) { fprintf(stderr, "not a SnapKit key\n"); return 3; }
        printf("distributor %u  pack %u-%u (quota %u)  serial %u  edition %s  features %04x  expiry day %u  board %s  disk %s\n", p.dist, p.first, p.last, p.quota, k.serial,
               skl::editionName(k.edition), k.features, k.expiry, skc::hexEnc(k.board, 8).c_str(), skc::hexEnc(k.disk, 4).c_str());
        return 0;
    }
    fprintf(stderr, "unknown command\n");
    return 1;
}
