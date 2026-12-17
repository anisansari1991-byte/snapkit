// SnapKit crypto helpers. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
#include "sk_crypto.h"
#include <cstring>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0)
#endif
#endif

namespace skc {

// ---------------------------------------------------------------- SHA-256 (FIPS 180-4)
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
static inline uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static void sha256Block(uint32_t h[8], const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = (uint32_t)p[i*4] << 24 | (uint32_t)p[i*4+1] << 16 | (uint32_t)p[i*4+2] << 8 | p[i*4+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ror(w[i-15], 7) ^ ror(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ror(w[i-2], 17) ^ ror(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}
void Sha256::init() {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(h, iv, sizeof(h)); len = 0; n = 0;
}
void Sha256::update(const void* data, size_t l) {
    const uint8_t* p = (const uint8_t*)data;
    len += l;
    while (l) {
        if (n == 0 && l >= 64) { sha256Block(h, p); p += 64; l -= 64; continue; }
        size_t k = 64 - n; if (k > l) k = l;
        memcpy(buf + n, p, k); n += k; p += k; l -= k;
        if (n == 64) { sha256Block(h, buf); n = 0; }
    }
}
void Sha256::final(uint8_t out[32]) {
    uint64_t bits = len * 8;
    uint8_t pad = 0x80; update(&pad, 1);
    uint8_t z = 0; while (n != 56) update(&z, 1);
    uint8_t lb[8]; for (int i = 0; i < 8; ++i) lb[i] = (uint8_t)(bits >> (56 - 8*i));
    update(lb, 8);
    for (int i = 0; i < 8; ++i) { out[i*4] = (uint8_t)(h[i] >> 24); out[i*4+1] = (uint8_t)(h[i] >> 16); out[i*4+2] = (uint8_t)(h[i] >> 8); out[i*4+3] = (uint8_t)h[i]; }
}
void sha256(const void* p, size_t len, uint8_t out[32]) { Sha256 s; s.update(p, len); s.final(out); }

void hmacSha256(const uint8_t* key, size_t klen, const void* msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64] = {0};
    if (klen > 64) sha256(key, klen, k); else memcpy(k, key, klen);
    uint8_t ip[64], op[64];
    for (int i = 0; i < 64; ++i) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    uint8_t inner[32];
    Sha256 s; s.update(ip, 64); s.update(msg, mlen); s.final(inner);
    Sha256 o; o.update(op, 64); o.update(inner, 32); o.final(out);
}
// PBKDF2 with the HMAC inner/outer states precomputed once (same result as the textbook loop, much faster)
void pbkdf2Own(const void* pw, size_t pwlen, const uint8_t* salt, size_t slen, uint32_t iters, uint8_t* out, size_t outlen) {
    uint8_t k[64] = {0};
    if (pwlen > 64) sha256(pw, pwlen, k); else if (pwlen) memcpy(k, pw, pwlen);
    uint8_t ip[64], op[64];
    for (int i = 0; i < 64; ++i) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    Sha256 si, so; si.update(ip, 64); so.update(op, 64);
    uint32_t block = 1;
    while (outlen) {
        uint8_t u[32], t[32], be[4] = {(uint8_t)(block >> 24), (uint8_t)(block >> 16), (uint8_t)(block >> 8), (uint8_t)block};
        Sha256 a = si; a.update(salt, slen); a.update(be, 4); uint8_t in[32]; a.final(in);
        Sha256 b = so; b.update(in, 32); b.final(u);
        memcpy(t, u, 32);
        for (uint32_t i = 1; i < iters; ++i) {
            Sha256 c = si; c.update(u, 32); c.final(in);
            Sha256 d = so; d.update(in, 32); d.final(u);
            for (int j = 0; j < 32; ++j) t[j] ^= u[j];
        }
        size_t take = outlen < 32 ? outlen : 32;
        memcpy(out, t, take); out += take; outlen -= take; ++block;
    }
}
bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) { uint8_t d = 0; for (size_t i = 0; i < n; ++i) d |= a[i] ^ b[i]; return d == 0; }

// ---------------------------------------------------------------- base32 / hex
static const char* B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
std::string base32Enc(const uint8_t* p, size_t n) {
    std::string s; uint32_t acc = 0; int bits = 0;
    for (size_t i = 0; i < n; ++i) { acc = (acc << 8) | p[i]; bits += 8; while (bits >= 5) { s += B32[(acc >> (bits - 5)) & 31]; bits -= 5; } }
    if (bits) s += B32[(acc << (5 - bits)) & 31];
    return s;
}
bool base32Dec(const std::string& s, std::vector<uint8_t>& out) {
    out.clear(); uint32_t acc = 0; int bits = 0;
    for (char c : s) {
        if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        if (c == '0') c = 'O'; else if (c == '1') c = 'I'; else if (c == '8') c = 'B';
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A'; else if (c >= '2' && c <= '7') v = c - '2' + 26; else return false;
        acc = (acc << 5) | (uint32_t)v; bits += 5;
        if (bits >= 8) { out.push_back((uint8_t)(acc >> (bits - 8))); bits -= 8; }
    }
    return true;
}
std::string group(const std::string& s, size_t every) {
    std::string r;
    for (size_t i = 0; i < s.size(); ++i) { if (i && i % every == 0) r += '-'; r += s[i]; }
    return r;
}
std::string hexEnc(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef"; std::string s;
    for (size_t i = 0; i < n; ++i) { s += H[p[i] >> 4]; s += H[p[i] & 15]; }
    return s;
}
bool hexDec(const std::string& s, std::vector<uint8_t>& out) {
    out.clear(); int hi = -1;
    for (char c : s) {
        int v;
        if (c >= '0' && c <= '9') v = c - '0'; else if (c >= 'a' && c <= 'f') v = c - 'a' + 10; else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else if (c == ' ' || c == ':' || c == '\r' || c == '\n' || c == '\t') continue; else return false;
        if (hi < 0) hi = v; else { out.push_back((uint8_t)(hi << 4 | v)); hi = -1; }
    }
    return hi < 0;
}

#ifdef _WIN32
// ---------------------------------------------------------------- CNG
bool randomBytes(void* p, size_t n) {
    return BCryptGenRandom(nullptr, (PUCHAR)p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == STATUS_SUCCESS;
}
typedef NTSTATUS (WINAPI *PFN_PBKDF2)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
bool pbkdf2(const void* pw, size_t pwlen, const uint8_t* salt, size_t slen, uint32_t iters, uint8_t* out, size_t outlen, bool* usedCng, bool forceOwn) {
    if (usedCng) *usedCng = false;
    if (!forceOwn) {
        HMODULE h = LoadLibraryW(L"bcrypt.dll");
        PFN_PBKDF2 f = h ? (PFN_PBKDF2)GetProcAddress(h, "BCryptDeriveKeyPBKDF2") : nullptr;
        BCRYPT_ALG_HANDLE alg = nullptr;
        if (f && BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) == STATUS_SUCCESS) {
            uint8_t dummy = 0;
            NTSTATUS st = f(alg, pwlen ? (PUCHAR)pw : &dummy, (ULONG)pwlen, (PUCHAR)salt, (ULONG)slen, iters, out, (ULONG)outlen, 0);
            BCryptCloseAlgorithmProvider(alg, 0);
            if (st == STATUS_SUCCESS) { if (usedCng) *usedCng = true; return true; }
        }
    }
    pbkdf2Own(pw, pwlen, salt, slen, iters, out, outlen);
    return true;
}

Gcm::~Gcm() {
    if (key_) BCryptDestroyKey((BCRYPT_KEY_HANDLE)key_);
    if (alg_) BCryptCloseAlgorithmProvider((BCRYPT_ALG_HANDLE)alg_, 0);
}
bool Gcm::setKey(const uint8_t key[32]) {
    if (key_) { BCryptDestroyKey((BCRYPT_KEY_HANDLE)key_); key_ = nullptr; }
    if (!alg_) {
        BCRYPT_ALG_HANDLE a = nullptr;
        if (BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) return false;
        if (BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != STATUS_SUCCESS) {
            BCryptCloseAlgorithmProvider(a, 0); return false;
        }
        alg_ = a;
    }
    DWORD objLen = 0, got = 0;
    if (BCryptGetProperty((BCRYPT_ALG_HANDLE)alg_, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &got, 0) != STATUS_SUCCESS) return false;
    obj_.assign(objLen, 0);
    BCRYPT_KEY_HANDLE k = nullptr;
    if (BCryptGenerateSymmetricKey((BCRYPT_ALG_HANDLE)alg_, &k, obj_.data(), objLen, (PUCHAR)key, 32, 0) != STATUS_SUCCESS) return false;
    key_ = k;
    return true;
}
static void gcmInfo(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO& ai, const uint8_t nonce[12], const void* aad, size_t aadLen, uint8_t* tag) {
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = (PUCHAR)nonce; ai.cbNonce = 12;
    ai.pbAuthData = (PUCHAR)aad; ai.cbAuthData = (ULONG)aadLen;
    ai.pbTag = tag; ai.cbTag = 16;
}
bool Gcm::encrypt(const uint8_t nonce[12], const void* aad, size_t aadLen, uint8_t* data, size_t len, uint8_t tag[16]) {
    if (!key_) return false;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; gcmInfo(ai, nonce, aad, aadLen, tag);
    ULONG out = 0; uint8_t dummy[16];
    return BCryptEncrypt((BCRYPT_KEY_HANDLE)key_, len ? data : dummy, (ULONG)len, &ai, nullptr, 0, len ? data : dummy, (ULONG)len, &out, 0) == STATUS_SUCCESS;
}
bool Gcm::decrypt(const uint8_t nonce[12], const void* aad, size_t aadLen, uint8_t* data, size_t len, const uint8_t tag[16]) {
    if (!key_) return false;
    uint8_t t[16]; memcpy(t, tag, 16);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; gcmInfo(ai, nonce, aad, aadLen, t);
    ULONG out = 0; uint8_t dummy[16];
    return BCryptDecrypt((BCRYPT_KEY_HANDLE)key_, len ? data : dummy, (ULONG)len, &ai, nullptr, 0, len ? data : dummy, (ULONG)len, &out, 0) == STATUS_SUCCESS;
}
bool wrapKey(const uint8_t kek[32], const uint8_t key[32], const char* aad, uint8_t out[60]) {
    Gcm g; if (!g.setKey(kek) || !randomBytes(out, 12)) return false;
    memcpy(out + 12, key, 32);
    return g.encrypt(out, aad, strlen(aad), out + 12, 32, out + 44);
}
bool unwrapKey(const uint8_t kek[32], const uint8_t in[60], const char* aad, uint8_t key[32]) {
    Gcm g; if (!g.setKey(kek)) return false;
    uint8_t tmp[32]; memcpy(tmp, in + 12, 32);
    if (!g.decrypt(in, aad, strlen(aad), tmp, 32, in + 44)) return false;
    memcpy(key, tmp, 32);
    return true;
}

// ---------------------------------------------------------------- ECDSA P-256
static bool importEcc(BCRYPT_ALG_HANDLE alg, const uint8_t* xyd, bool priv, BCRYPT_KEY_HANDLE* k) {
    std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + (priv ? 96 : 64));
    auto* h = (BCRYPT_ECCKEY_BLOB*)blob.data();
    h->dwMagic = priv ? BCRYPT_ECDSA_PRIVATE_P256_MAGIC : BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    h->cbKey = 32;
    memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), xyd, priv ? 96 : 64);
    return BCryptImportKeyPair(alg, nullptr, priv ? BCRYPT_ECCPRIVATE_BLOB : BCRYPT_ECCPUBLIC_BLOB, k, blob.data(), (ULONG)blob.size(), 0) == STATUS_SUCCESS;
}
bool ecdsaVerify(const uint8_t pub[64], const uint8_t hash[32], const uint8_t sig[64]) {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE k = nullptr; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) return false;
    if (importEcc(alg, pub, false, &k)) {
        ok = BCryptVerifySignature(k, nullptr, (PUCHAR)hash, 32, (PUCHAR)sig, 64, 0) == STATUS_SUCCESS;
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}
bool ecdsaSign(const uint8_t priv[96], const uint8_t hash[32], uint8_t sig[64]) {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE k = nullptr; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) return false;
    if (importEcc(alg, priv, true, &k)) {
        ULONG got = 0;
        ok = BCryptSignHash(k, nullptr, (PUCHAR)hash, 32, sig, 64, &got, 0) == STATUS_SUCCESS && got == 64;
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}
bool ecdsaGenerate(uint8_t priv[96]) {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE k = nullptr; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) return false;
    if (BCryptGenerateKeyPair(alg, &k, 256, 0) == STATUS_SUCCESS && BCryptFinalizeKeyPair(k, 0) == STATUS_SUCCESS) {
        uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 96]; ULONG got = 0;
        if (BCryptExportKey(k, nullptr, BCRYPT_ECCPRIVATE_BLOB, blob, sizeof(blob), &got, 0) == STATUS_SUCCESS && got == sizeof(blob)) {
            memcpy(priv, blob + sizeof(BCRYPT_ECCKEY_BLOB), 96); ok = true;
        }
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// ---------------------------------------------------------------- ECDH P-256 (sec fix 14)
Ecdh::~Ecdh() {
    if (key_) BCryptDestroyKey((BCRYPT_KEY_HANDLE)key_);
    if (alg_) BCryptCloseAlgorithmProvider((BCRYPT_ALG_HANDLE)alg_, 0);
}
bool Ecdh::generate(uint8_t pub[64]) {
    if (key_) { BCryptDestroyKey((BCRYPT_KEY_HANDLE)key_); key_ = nullptr; }
    if (!alg_ && BCryptOpenAlgorithmProvider((BCRYPT_ALG_HANDLE*)&alg_, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) != STATUS_SUCCESS) { alg_ = nullptr; return false; }
    BCRYPT_KEY_HANDLE k = nullptr;
    if (BCryptGenerateKeyPair((BCRYPT_ALG_HANDLE)alg_, &k, 256, 0) != STATUS_SUCCESS) return false;
    if (BCryptFinalizeKeyPair(k, 0) != STATUS_SUCCESS) { BCryptDestroyKey(k); return false; }
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64]; ULONG got = 0;
    if (BCryptExportKey(k, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &got, 0) != STATUS_SUCCESS || got != sizeof(blob)) { BCryptDestroyKey(k); return false; }
    memcpy(pub, blob + sizeof(BCRYPT_ECCKEY_BLOB), 64);
    key_ = k; return true;
}
bool Ecdh::agree(const uint8_t peer[64], uint8_t out[32]) {
    if (!key_ || !alg_) return false;
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB* h = (BCRYPT_ECCKEY_BLOB*)blob; h->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC; h->cbKey = 32;
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB), peer, 64);
    BCRYPT_KEY_HANDLE pk = nullptr; BCRYPT_SECRET_HANDLE sec = nullptr; bool ok = false;
    if (BCryptImportKeyPair((BCRYPT_ALG_HANDLE)alg_, nullptr, BCRYPT_ECCPUBLIC_BLOB, &pk, blob, sizeof(blob), 0) != STATUS_SUCCESS) return false;
    if (BCryptSecretAgreement((BCRYPT_KEY_HANDLE)key_, pk, &sec, 0) == STATUS_SUCCESS) {
        BCryptBuffer b{ (ULONG)((wcslen(BCRYPT_SHA256_ALGORITHM) + 1) * sizeof(wchar_t)), KDF_HASH_ALGORITHM, (PVOID)BCRYPT_SHA256_ALGORITHM };
        BCryptBufferDesc d{ BCRYPTBUFFER_VERSION, 1, &b }; ULONG got = 0;
        ok = BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &d, out, 32, &got, 0) == STATUS_SUCCESS && got == 32;
        BCryptDestroySecret(sec);
    }
    BCryptDestroyKey(pk);
    return ok;
}

// ---------------------------------------------------------------- DPAPI
// sec fix 1 (C1): machine-scope DPAPI alone lets ANY program on the PC unwrap a blob. New blobs are
//   "SKP2" | CryptProtectData(machine scope, entropy = 32-byte per-PC key)
// and the per-PC key lives in %ProgramData%\SnapKit\machine.key, a folder only SYSTEM + Administrators can open.
// The engine supplies that key through dpapiSetEntropy(). Old blobs (raw machine DPAPI, no entropy) are still read,
// so nothing written by 0.3-0.7 is lost; the engine re-wraps them in the new form at start.
static DpapiEntropyFn g_dpEnt = nullptr;
static const uint8_t SKP2[4] = {'S', 'K', 'P', '2'};
void dpapiSetEntropy(DpapiEntropyFn f) { g_dpEnt = f; }
static bool dpProt(const uint8_t* p, size_t n, const std::vector<uint8_t>* ent, std::vector<uint8_t>& out) {
    DATA_BLOB i{(DWORD)n, (BYTE*)p}, o{0, nullptr}, e{0, nullptr};
    if (ent) { e.cbData = (DWORD)ent->size(); e.pbData = (BYTE*)ent->data(); }
    if (!CryptProtectData(&i, L"SnapKit secret", ent ? &e : nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &o)) return false;
    out.assign(o.pbData, o.pbData + o.cbData); LocalFree(o.pbData);
    return true;
}
static bool dpUnprot(const uint8_t* p, size_t n, const std::vector<uint8_t>* ent, std::vector<uint8_t>& out) {
    DATA_BLOB i{(DWORD)n, (BYTE*)p}, o{0, nullptr}, e{0, nullptr};
    if (ent) { e.cbData = (DWORD)ent->size(); e.pbData = (BYTE*)ent->data(); }
    if (!CryptUnprotectData(&i, nullptr, ent ? &e : nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &o)) return false;
    out.assign(o.pbData, o.pbData + o.cbData); SecureZeroMemory(o.pbData, o.cbData); LocalFree(o.pbData);
    return true;
}
bool dpapiProtectRaw(const std::vector<uint8_t>& in, std::vector<uint8_t>& out) { return dpProt(in.data(), in.size(), nullptr, out); }
bool dpapiUnprotectRaw(const std::vector<uint8_t>& in, std::vector<uint8_t>& out) { return dpUnprot(in.data(), in.size(), nullptr, out); }
bool dpapiIsNew(const std::vector<uint8_t>& blob) { return blob.size() > 4 && memcmp(blob.data(), SKP2, 4) == 0; }
bool dpapiIsRaw(const std::vector<uint8_t>& blob) {        // DPAPI blob header: version 1 + provider {df9d8cd0-1501-11d1-8c7a-00c04fc297eb}
    static const uint8_t h[20] = {1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb};
    return blob.size() > 20 && memcmp(blob.data(), h, 20) == 0;
}
bool dpapiProtect(const std::vector<uint8_t>& in, std::vector<uint8_t>& out) {
    std::vector<uint8_t> ent, b;
    if (g_dpEnt && g_dpEnt(ent, true) && ent.size() == 32) {
        bool ok = dpProt(in.data(), in.size(), &ent, b);
        SecureZeroMemory(ent.data(), ent.size());
        if (!ok) return false;
        out.assign(SKP2, SKP2 + 4); out.insert(out.end(), b.begin(), b.end());
        return true;
    }
    return dpProt(in.data(), in.size(), nullptr, out);          // no per-PC key (WinPE / not elevated): old form
}
bool dpapiUnprotect(const std::vector<uint8_t>& in, std::vector<uint8_t>& out) {
    if (dpapiIsNew(in)) {
        std::vector<uint8_t> ent;
        if (!g_dpEnt || !g_dpEnt(ent, false) || ent.size() != 32) return false;
        bool ok = dpUnprot(in.data() + 4, in.size() - 4, &ent, out);
        SecureZeroMemory(ent.data(), ent.size());
        return ok;
    }
    return dpUnprot(in.data(), in.size(), nullptr, out);         // written by SnapKit 0.3 - 0.7 (machine scope only)
}
#endif

} // namespace skc
