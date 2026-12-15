// SnapKit licence formats (shared by the engine and the vendor / distributor tool). Developed by Anis Ansari
// (anis.ansari1991@gmail.com). Written from scratch. ECDSA P-256 / SHA-256 through Windows CNG (sk_crypto).
//
// Chain of trust:  MASTER key (Anis; only its PUBLIC half is built into SnapKit)
//                    -> signs a CREDIT PACK (distributor id, quota N, serial range, distributor device id, pack public key)
//                       -> the pack key (made on the distributor's device) signs ACTIVATION KEYS
//                          (serial, edition, features, optional expiry, PC binding = motherboard hash + disk hash)
// SnapKit checks master -> pack -> key, the serial inside the pack's range, the expiry and the motherboard.
//
// Binary layouts (little endian):
//   pack  (153): ver=1 | dist u32 | quota u32 | first u32 | last u32 | device[8] | packPub[64] | masterSig[64]
//   key    (85): serial u32 | edition u8 | features u16 | expiryDay u16 (0 = never) | board[8] | disk[4] | packSig[64]
//   licence text: "SK1-" + base32( 'L' | pack | key )   (239 bytes -> 383 characters, grouped by 5)
//   request code: base32( ver=2 | board[8] | disk[4] | check[2] )  -> 24 characters
// Signed hashes:
//   master signs SHA-256("SNAPKIT-PACK-1" | pack[0..89))
//   pack key signs SHA-256("SNAPKIT-KEY-1" | SHA-256(pack 153 bytes) | key[0..21))
// Day numbers count from 2026-01-01 (UTC).
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include "sk_crypto.h"

namespace skl {

static const size_t PACK_BODY = 89, PACK_LEN = 153, KEY_BODY = 21, KEY_LEN = 85, LIC_LEN = 1 + PACK_LEN + KEY_LEN, REQ_LEN = 15;
static const uint64_t DAY0_UNIX = 1767225600ull;   // 2026-01-01 00:00 UTC

enum Edition : uint8_t { ED_HOME = 1, ED_PRO = 2, ED_BUSINESS = 3 };
// feature bits carried by a key (snapshots + restore come with every valid key)
enum Feature : uint16_t { F_CLOUD = 1, F_LAN = 2, F_TELEGRAM = 4, F_SHIELD = 8, F_DATASHIFT = 16, F_CLONE = 32, F_WATCH = 64, F_HWFIX = 128, F_ALL = 0xFFFF };

struct Pack { uint8_t ver = 1; uint32_t dist = 0, quota = 0, first = 0, last = 0; uint8_t device[8] = {0}; uint8_t pub[64] = {0}; uint8_t sig[64] = {0}; };
struct Key  { uint32_t serial = 0; uint8_t edition = ED_PRO; uint16_t features = F_ALL, expiry = 0; uint8_t board[8] = {0}; uint8_t disk[4] = {0}; uint8_t sig[64] = {0}; };
struct Request { uint8_t board[8] = {0}; uint8_t disk[4] = {0}; };

inline void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
inline uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline uint32_t get32(const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

inline void packBytes(const Pack& k, uint8_t out[PACK_LEN]) {
    out[0] = k.ver; put32(out + 1, k.dist); put32(out + 5, k.quota); put32(out + 9, k.first); put32(out + 13, k.last);
    memcpy(out + 17, k.device, 8); memcpy(out + 25, k.pub, 64); memcpy(out + 89, k.sig, 64);
}
inline void packFrom(const uint8_t* in, Pack& k) {
    k.ver = in[0]; k.dist = get32(in + 1); k.quota = get32(in + 5); k.first = get32(in + 9); k.last = get32(in + 13);
    memcpy(k.device, in + 17, 8); memcpy(k.pub, in + 25, 64); memcpy(k.sig, in + 89, 64);
}
inline void keyBytes(const Key& k, uint8_t out[KEY_LEN]) {
    put32(out, k.serial); out[4] = k.edition; put16(out + 5, k.features); put16(out + 7, k.expiry);
    memcpy(out + 9, k.board, 8); memcpy(out + 17, k.disk, 4); memcpy(out + 21, k.sig, 64);
}
inline void keyFrom(const uint8_t* in, Key& k) {
    k.serial = get32(in); k.edition = in[4]; k.features = get16(in + 5); k.expiry = get16(in + 7);
    memcpy(k.board, in + 9, 8); memcpy(k.disk, in + 17, 4); memcpy(k.sig, in + 21, 64);
}
inline void packHashToSign(const Pack& p, uint8_t h[32]) {
    uint8_t b[PACK_LEN]; packBytes(p, b);
    skc::Sha256 s; const char* d = "SNAPKIT-PACK-1"; s.update(d, strlen(d)); s.update(b, PACK_BODY); s.final(h);
}
inline void keyHashToSign(const Pack& p, const Key& k, uint8_t h[32]) {
    uint8_t pb[PACK_LEN], kb[KEY_LEN], ph[32]; packBytes(p, pb); keyBytes(k, kb); skc::sha256(pb, PACK_LEN, ph);
    skc::Sha256 s; const char* d = "SNAPKIT-KEY-1"; s.update(d, strlen(d)); s.update(ph, 32); s.update(kb, KEY_BODY); s.final(h);
}
inline std::string cleanText(const std::string& t) {           // drops spaces, tabs, new lines, dashes and the SK1 prefix
    std::string s;
    for (char c : t) if (c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '-') s += c;
    if (s.size() > 3 && (s[0] == 'S' || s[0] == 's') && (s[1] == 'K' || s[1] == 'k') && s[2] == '1') s = s.substr(3);
    return s;
}
inline std::string licText(const Pack& p, const Key& k) {
    uint8_t b[LIC_LEN]; b[0] = 'L'; packBytes(p, b + 1); keyBytes(k, b + 1 + PACK_LEN);
    return "SK1-" + skc::group(skc::base32Enc(b, LIC_LEN));
}
inline bool licParse(const std::string& text, Pack& p, Key& k) {
    std::vector<uint8_t> b;
    if (!skc::base32Dec(cleanText(text), b) || b.size() != LIC_LEN || b[0] != 'L') return false;
    packFrom(b.data() + 1, p); keyFrom(b.data() + 1 + PACK_LEN, k);
    return p.ver == 1;
}
inline std::string packText(const Pack& p) { uint8_t b[PACK_LEN]; packBytes(p, b); return "SKPACK1-" + skc::group(skc::base32Enc(b, PACK_LEN)); }
inline bool packParse(const std::string& text, Pack& p) {
    std::string s; for (char c : text) if (c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '-') s += c;
    if (s.compare(0, 7, "SKPACK1") == 0) s = s.substr(7);
    std::vector<uint8_t> b;
    if (!skc::base32Dec(s, b) || b.size() != PACK_LEN) return false;
    packFrom(b.data(), p); return p.ver == 1;
}
inline std::string requestText(const Request& r) {
    uint8_t b[REQ_LEN]; b[0] = 2; memcpy(b + 1, r.board, 8); memcpy(b + 9, r.disk, 4);
    uint8_t h[32]; skc::sha256(b, 13, h); b[13] = h[0]; b[14] = h[1];
    return skc::group(skc::base32Enc(b, REQ_LEN));
}
// 0 ok, 1 not a request code, 2 typo (checksum)
inline int requestParse(const std::string& text, Request& r) {
    std::vector<uint8_t> b;
    if (!skc::base32Dec(text, b) || b.size() != REQ_LEN || b[0] != 2) return 1;
    uint8_t h[32]; skc::sha256(b.data(), 13, h);
    if (h[0] != b[13] || h[1] != b[14]) return 2;
    memcpy(r.board, b.data() + 1, 8); memcpy(r.disk, b.data() + 9, 4);
    return 0;
}
inline uint32_t dayOf(uint64_t unixSec) { return unixSec <= DAY0_UNIX ? 0 : (uint32_t)((unixSec - DAY0_UNIX) / 86400); }
inline const char* editionName(uint8_t e) { return e == ED_HOME ? "Home" : e == ED_PRO ? "Pro" : e == ED_BUSINESS ? "Business" : "Custom"; }

} // namespace skl
