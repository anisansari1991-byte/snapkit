// 0.7 F3 Linux cross-check: reads licence keys made by the phone code (android/, through skcore-cli.jar) with the REAL
// engine format code (src/sk_lic.h + src/sk_crypto.cpp) and checks both signatures with OpenSSL, like SnapKit does with
// CNG: master -> pack -> key, pack range, serial in range, PC binding = the request code.
// usage: lic_java_check <master pub hex> <licence text> <request code>   -> prints OK / BAD <why>, exit 0 / 1
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include "../../src/sk_lic.h"

static bool verify(const uint8_t pub[64], const uint8_t h[32], const uint8_t sig[64]) {
    EC_KEY* k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM* x = BN_bin2bn(pub, 32, nullptr); BIGNUM* y = BN_bin2bn(pub + 32, 32, nullptr);
    bool ok = EC_KEY_set_public_key_affine_coordinates(k, x, y) == 1;
    ECDSA_SIG* s = ECDSA_SIG_new();
    ECDSA_SIG_set0(s, BN_bin2bn(sig, 32, nullptr), BN_bin2bn(sig + 32, 32, nullptr));
    ok = ok && ECDSA_do_verify(h, 32, s, k) == 1;
    ECDSA_SIG_free(s); BN_free(x); BN_free(y); EC_KEY_free(k);
    return ok;
}
int main(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "usage\n"); return 2; }
    std::vector<uint8_t> mp;
    if (!skc::hexDec(argv[1], mp) || mp.size() != 64) { printf("BAD master key\n"); return 1; }
    skl::Pack p; skl::Key k; skl::Request r;
    if (!skl::licParse(argv[2], p, k)) { printf("BAD not a licence\n"); return 1; }
    if (skl::requestParse(argv[3], r) != 0) { printf("BAD request code\n"); return 1; }
    uint8_t h[32];
    skl::packHashToSign(p, h);
    if (!verify(mp.data(), h, p.sig)) { printf("BAD pack signature (master)\n"); return 1; }
    skl::keyHashToSign(p, k, h);
    if (!verify(p.pub, h, k.sig)) { printf("BAD key signature (pack key)\n"); return 1; }
    if (p.last < p.first || (uint64_t)p.last - p.first + 1 > p.quota) { printf("BAD pack range\n"); return 1; }
    if (k.serial < p.first || k.serial > p.last) { printf("BAD serial outside pack\n"); return 1; }
    if (memcmp(k.board, r.board, 8) != 0 || memcmp(k.disk, r.disk, 4) != 0) { printf("BAD other PC\n"); return 1; }
    printf("OK distributor %u serial %u edition %s expiry %u\n", p.dist, k.serial, skl::editionName(k.edition), k.expiry);
    return 0;
}
