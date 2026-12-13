// SnapKit password-reset verification key (ECDSA P-256, X|Y as hex). Developed by Anis Ansari.
// Build-time constant: release builds pass -DSK_RESET_PUBKEY_HEX="<real public key>" (build.sh: SK_RESET_PUBKEY=...).
// The default below is the TEST key whose private half is tests/keys/test-reset-private.txt (CI only).
#pragma once
#ifndef SK_RESET_PUBKEY_HEX
#define SK_RESET_PUBKEY_HEX "db17634a393b27fa9e4137640b9fde35705dde7b4e970b367f521dc52b90c36d9b62d735452d8a5a04cf9f5dc7b70dd8ab11644f9a1a06fa36f4811185fc92e2"
#define SK_RESET_PUBKEY_IS_TEST 1
#else
#define SK_RESET_PUBKEY_IS_TEST 0
#endif
