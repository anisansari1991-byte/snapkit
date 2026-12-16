// SnapKit password-reset / technician-unlock verification key (ECDSA P-256, X|Y as hex). Developed by Anis Ansari.
// sec fix 4 (H4): TEST builds (-DSK_CI_TEST_KEYS, ./build.sh) use the TEST key whose private half is
// tests/keys/test-reset-private.txt. RELEASE builds (-DSK_RELEASE, ./build.sh release) MUST pass the real key
// (build.sh: SK_RESET_PUBKEY=<128 hex>); without it, or with a TEST key, the build stops here.
#pragma once
#include "sk_build.h"
#ifndef SK_RESET_PUBKEY_HEX
#  if SK_BUILD_IS_TEST
#    define SK_RESET_PUBKEY_HEX SK_TEST_RESET_PUBKEY_HEX
#  else
#    error "SnapKit release: the real reset public key is missing (SK_RESET_PUBKEY=<128 hex> ./build.sh release)"
#  endif
#endif
#if !SK_BUILD_IS_TEST
SK_RELEASE_KEY_CHECK(SK_RESET_PUBKEY_HEX, "reset");
#endif
#define SK_RESET_PUBKEY_IS_TEST SK_BUILD_IS_TEST
