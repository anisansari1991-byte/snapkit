// skreset - SnapKit password-reset signing tool (VENDOR ONLY, never shipped to customers).
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
//
//   skreset genkey <private-key-file>              make a new ECDSA P-256 key pair (do this once, offline)
//   skreset pub    <private-key-file>              print the public key for SK_RESET_PUBKEY_HEX
//   skreset sign   <request-code> --key <file>     turn a customer's request code into a reset code
//   skreset unlock <request-code> --key <file>     sec fix 3: unlock code for the command prompt of a PC's restore system
//                                                  (shown there when no restore password is set; domain SNAPKIT-PECMD-1)
//
// The customer runs 'snapkit reset-request', sends the request code, gets the reset code back and runs
// 'snapkit reset-apply <reset code>'. snapkit checks the signature with the public key built into it.
// Signature = ECDSA P-256 / SHA-256 (Windows CNG) over SHA-256("SNAPKIT-RESET-1" | request bytes).
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "../../src/sk_crypto.h"

static const char* KEY_MAGIC = "SKRESET-P256-PRIVATE-V1";

static std::string narrow(const wchar_t* w) { std::string s; for (; *w; ++w) s += (char)(*w < 128 ? *w : '?'); return s; }
static bool readKey(const wchar_t* path, uint8_t priv[96]) {
    FILE* f = _wfopen(path, L"rb");
    if (!f) { fwprintf(stderr, L"cannot open key file %ls\n", path); return false; }
    char buf[2048] = {0}; size_t n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f); buf[n] = 0;
    std::string t(buf);
    if (t.compare(0, strlen(KEY_MAGIC), KEY_MAGIC) != 0) { fwprintf(stderr, L"not a SnapKit reset key file\n"); return false; }
    std::vector<uint8_t> b;
    if (!skc::hexDec(t.substr(strlen(KEY_MAGIC)), b) || b.size() != 96) { fwprintf(stderr, L"damaged key file\n"); return false; }
    memcpy(priv, b.data(), 96);
    SecureZeroMemory(buf, sizeof(buf));
    return true;
}

int wmain(int argc, wchar_t** argv) {
    fwprintf(stderr, L"skreset - SnapKit reset tool (vendor only). Developed by Anis Ansari - anis.ansari1991@gmail.com\n");
    if (argc < 3) { fwprintf(stderr, L"usage: skreset genkey <file> | pub <file> | sign|unlock <request-code> --key <file>\n"); return 1; }
    std::wstring cmd = argv[1];
    if (cmd == L"genkey") {
        if (GetFileAttributesW(argv[2]) != INVALID_FILE_ATTRIBUTES) { fwprintf(stderr, L"%ls already exists - not overwritten.\n", argv[2]); return 1; }
        uint8_t priv[96];
        if (!skc::ecdsaGenerate(priv)) { fwprintf(stderr, L"key generation failed\n"); return 2; }
        std::string out = std::string(KEY_MAGIC) + "\n" + skc::hexEnc(priv, 32) + "\n" + skc::hexEnc(priv + 32, 32) + "\n" + skc::hexEnc(priv + 64, 32) + "\n";
        FILE* f = _wfopen(argv[2], L"wb");
        if (!f) { fwprintf(stderr, L"cannot write %ls\n", argv[2]); return 2; }
        fwrite(out.data(), 1, out.size(), f); fclose(f);
        SecureZeroMemory(priv + 64, 32);
        printf("PUBLIC KEY (for SK_RESET_PUBKEY_HEX): %s\n", skc::hexEnc(priv, 64).c_str());
        printf("Keep %s offline and never put it in git.\n", narrow(argv[2]).c_str());
        return 0;
    }
    if (cmd == L"pub") {
        uint8_t priv[96]; if (!readKey(argv[2], priv)) return 2;
        printf("%s\n", skc::hexEnc(priv, 64).c_str());
        return 0;
    }
    if (cmd == L"sign" || cmd == L"unlock") {
        bool unl = cmd == L"unlock";
        const wchar_t* keyFile = nullptr;
        for (int i = 3; i + 1 < argc; ++i) if (std::wstring(argv[i]) == L"--key") keyFile = argv[i + 1];
        if (!keyFile) { fwprintf(stderr, L"--key <file> is required\n"); return 1; }
        std::vector<uint8_t> req;
        if (!skc::base32Dec(narrow(argv[2]), req) || req.size() != 19 || req[0] != (unl ? 2 : 1)) { fwprintf(stderr, L"this is not a SnapKit request code\n"); return 3; }
        uint8_t h[32]; skc::sha256(req.data(), 17, h);
        if (h[0] != req[17] || h[1] != req[18]) { fwprintf(stderr, L"request code has a typo (checksum wrong)\n"); return 3; }
        uint8_t priv[96]; if (!readKey(keyFile, priv)) return 2;
        skc::Sha256 s; const char* dom = unl ? "SNAPKIT-PECMD-1" : "SNAPKIT-RESET-1"; s.update(dom, strlen(dom)); s.update(req.data(), 19); s.final(h);
        uint8_t sig[64];
        bool ok = skc::ecdsaSign(priv, h, sig);
        SecureZeroMemory(priv, sizeof(priv));
        if (!ok) { fwprintf(stderr, L"signing failed\n"); return 2; }
        printf("Install ID: %s\n", skc::hexEnc(req.data() + 1, 8).c_str());
        printf("%s code: %s\n", unl ? "Unlock" : "Reset", skc::group(skc::base32Enc(sig, 64)).c_str());
        return 0;
    }
    fwprintf(stderr, L"unknown command\n");
    return 1;
}
