# TEST reset key (CI only)

`test-reset-private.txt` is a throw-away ECDSA P-256 key used ONLY by the automated tests to sign
password-reset codes with `tools/skreset`. Its public half is the default `SK_RESET_PUBKEY_HEX` in
`src/sk_pubkey.h`, so CI builds accept codes signed with it.

The REAL vendor key is never generated in this repository. Anis generates it offline with
`skreset genkey <file>`, keeps the private file off GitHub, and builds release engines with
`-DSK_RESET_PUBKEY_HEX="<public hex printed by genkey>"` (see build.sh, `SK_RESET_PUBKEY`).
