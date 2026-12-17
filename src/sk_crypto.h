// SnapKit crypto helpers. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
// Portable part: SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, base32, hex (also builds on Linux for unit tests).
// Windows part: CNG (bcrypt.dll) random, PBKDF2 (BCryptDeriveKeyPBKDF2 loaded at runtime), AES-256-GCM,
// ECDSA P-256 sign/verify, DPAPI machine-scope protect. Every CNG call used here exists on Windows 7.
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace skc {

struct Sha256 {
    uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n;
    Sha256() { init(); }
    void init();
    void update(const void* p, size_t len);
    void final(uint8_t out[32]);
};
void sha256(const void* p, size_t len, uint8_t out[32]);
void hmacSha256(const uint8_t* key, size_t klen, const void* msg, size_t mlen, uint8_t out[32]);
void pbkdf2Own(const void* pw, size_t pwlen, const uint8_t* salt, size_t slen, uint32_t iters, uint8_t* out, size_t outlen);
bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n);

std::string base32Enc(const uint8_t* p, size_t n);               // RFC 4648 alphabet A-Z 2-7, no padding
bool base32Dec(const std::string& s, std::vector<uint8_t>& out);   // ignores '-' and spaces, case-insensitive, 0->O 1->I 8->B
std::string group(const std::string& s, size_t every = 5);         // "ABCDE-FGHIJ-..."
std::string hexEnc(const uint8_t* p, size_t n);
bool hexDec(const std::string& s, std::vector<uint8_t>& out);

#ifdef _WIN32
bool randomBytes(void* p, size_t n);
// PBKDF2-HMAC-SHA256. Uses CNG BCryptDeriveKeyPBKDF2 when present (Win7+), otherwise the own implementation.
// usedCng (optional) tells which one ran.
bool pbkdf2(const void* pw, size_t pwlen, const uint8_t* salt, size_t slen, uint32_t iters, uint8_t* out, size_t outlen, bool* usedCng = nullptr, bool forceOwn = false);

class Gcm {                         // AES-256-GCM, 12-byte nonce, 16-byte tag
public:
    Gcm() {}
    ~Gcm();
    bool setKey(const uint8_t key[32]);
    bool encrypt(const uint8_t nonce[12], const void* aad, size_t aadLen, uint8_t* data, size_t len, uint8_t tag[16]);
    bool decrypt(const uint8_t nonce[12], const void* aad, size_t aadLen, uint8_t* data, size_t len, const uint8_t tag[16]);
private:
    void* alg_ = nullptr; void* key_ = nullptr; std::vector<uint8_t> obj_;
    Gcm(const Gcm&) = delete; Gcm& operator=(const Gcm&) = delete;
};
// wrap/unwrap a 32-byte key: out = nonce(12) | ct(32) | tag(16)
bool wrapKey(const uint8_t kek[32], const uint8_t key[32], const char* aad, uint8_t out[60]);
bool unwrapKey(const uint8_t kek[32], const uint8_t in[60], const char* aad, uint8_t key[32]);

// ECDSA P-256 over SHA-256. pub = X(32)|Y(32); priv = X|Y|d (96). sig = r(32)|s(32).
bool ecdsaVerify(const uint8_t pub[64], const uint8_t hash[32], const uint8_t sig[64]);
bool ecdsaSign(const uint8_t priv[96], const uint8_t hash[32], uint8_t sig[64]);
bool ecdsaGenerate(uint8_t priv[96]);
// sec fix 14 (audit M2): ephemeral ECDH P-256 (Windows CNG). generate() makes a fresh key pair and gives the public
// point X|Y; agree() checks the peer's point (CNG refuses points not on the curve) and gives SHA-256 of the shared
// secret (BCRYPT_KDF_HASH, works on Windows 7). The private key never leaves CNG and dies with the object.
class Ecdh {
public:
    Ecdh() = default; ~Ecdh(); Ecdh(const Ecdh&) = delete; Ecdh& operator=(const Ecdh&) = delete;
    bool generate(uint8_t pub[64]);
    bool agree(const uint8_t peer[64], uint8_t out[32]);
private:
    void* alg_ = nullptr; void* key_ = nullptr;
};

// DPAPI, local-machine scope + a per-PC entropy key kept in an admin-only folder (sec fix 1). Not usable from WinPE.
// dpapiProtect writes "SKP2"|blob when the entropy provider gives a key, else the old raw form.
// dpapiUnprotect reads both (raw = written by SnapKit 0.3 - 0.7). *Raw = machine scope, no entropy (machine.key itself).
typedef bool (*DpapiEntropyFn)(std::vector<uint8_t>& key32, bool create);
void dpapiSetEntropy(DpapiEntropyFn f);
bool dpapiProtect(const std::vector<uint8_t>& in, std::vector<uint8_t>& out);
bool dpapiUnprotect(const std::vector<uint8_t>& in, std::vector<uint8_t>& out);
bool dpapiProtectRaw(const std::vector<uint8_t>& in, std::vector<uint8_t>& out);
bool dpapiUnprotectRaw(const std::vector<uint8_t>& in, std::vector<uint8_t>& out);
bool dpapiIsNew(const std::vector<uint8_t>& blob);
bool dpapiIsRaw(const std::vector<uint8_t>& blob);
#endif

} // namespace skc
