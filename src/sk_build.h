// SnapKit build kind - Developed by Anis Ansari (anis.ansari1991@gmail.com).
// sec fix 4 (security audit 2026-12-15, H4): a build is EITHER a TEST build or a RELEASE build, chosen explicitly.
//   ./build.sh            (or ./build.sh test)  -> -DSK_CI_TEST_KEYS : TEST keys from tests/keys, test switches on,
//                                                   "TEST BUILD" shown in about / version / GUI title / boot screen / setup
//   ./build.sh release                         -> -DSK_RELEASE      : every REAL public key must be given (build.sh stops
//                                                   first; this header and sk_pubkey.h / sk_lic_pub.h stop the compiler too)
// A file compiled with neither (or both) of the two defines does not compile, so no build can silently fall back to the
// TEST keys whose private halves are in the repo.
#pragma once
#if defined(SK_RELEASE) && defined(SK_CI_TEST_KEYS)
#error "SnapKit: SK_RELEASE and SK_CI_TEST_KEYS together - a release build must never contain the TEST keys"
#endif
#if !defined(SK_RELEASE) && !defined(SK_CI_TEST_KEYS)
#error "SnapKit: choose the build kind: ./build.sh (TEST build, -DSK_CI_TEST_KEYS) or ./build.sh release (-DSK_RELEASE + real public keys)"
#endif
#ifdef SK_CI_TEST_KEYS
#define SK_BUILD_IS_TEST 1
#define SK_BUILD_TAG_W L" TEST BUILD"      // appended to the version everywhere it is shown; release builds show nothing extra
#else
#define SK_BUILD_IS_TEST 0
#define SK_BUILD_TAG_W L""
#endif

// The public halves of the TEST keys in tests/keys (CI only). Release builds compare against them at compile time
// (static_assert below / in sk_pubkey.h, sk_lic_pub.h) and never emit them; build.sh also scans the release binaries.
#define SK_TEST_RESET_PUBKEY_HEX  "db17634a393b27fa9e4137640b9fde35705dde7b4e970b367f521dc52b90c36d9b62d735452d8a5a04cf9f5dc7b70dd8ab11644f9a1a06fa36f4811185fc92e2"
#define SK_TEST_LIC_PUBKEY_HEX    "1e495c36b5880ef14b6b8808c0de0bcbf2321f91c6e907c56609fba31be651b1364b7246d9406260d170b24da2497b2ce1942c36807ac24c08ffbbfb7937f464"
#define SK_TEST_ONLINE_PUBKEY_HEX "c9bab2adb98e9b60ba2dc7cc797e79025162d4587ce7c21f37f8d5610e3fdfce90313a50a477dac1ce50cd71e9cfa8a232421839dca5d619ac5faf039dcd155c"
#define SK_TEST_UPDATE_PUBKEY_HEX "0a3459afed6751296e48a759b8328b3a7d81600583530ff205cc1dc3510e368e32bf7a293087a59f024ecc6e986fd503578fc52ad59f00f0ee9acd47ef98ccde"

#ifdef __cplusplus
namespace skbuild {
constexpr char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
constexpr bool sameText(const char* a, const char* b) { return lower(*a) == lower(*b) && (*a == 0 || sameText(a + 1, b + 1)); }   // hex: case-insensitive
constexpr bool isHexChar(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
constexpr bool allHex(const char* s, int n) { return n == 0 ? *s == 0 : (isHexChar(*s) && allHex(s + 1, n - 1)); }
constexpr bool isPubHex(const char* s) { return allHex(s, 128); }       // ECDSA P-256 X|Y = exactly 128 hex characters
constexpr bool isTestKey(const char* s) {
    return sameText(s, SK_TEST_RESET_PUBKEY_HEX) || sameText(s, SK_TEST_LIC_PUBKEY_HEX) ||
           sameText(s, SK_TEST_ONLINE_PUBKEY_HEX) || sameText(s, SK_TEST_UPDATE_PUBKEY_HEX);
}
}
// usage (release builds): SK_RELEASE_KEY_CHECK(SK_RESET_PUBKEY_HEX, "reset")
#define SK_RELEASE_KEY_CHECK(K, NAME) \
    static_assert(skbuild::isPubHex(K), "SnapKit release: the " NAME " public key must be exactly 128 hex characters"); \
    static_assert(!skbuild::isTestKey(K), "SnapKit release: the " NAME " public key is a TEST key from tests/keys")
#endif
