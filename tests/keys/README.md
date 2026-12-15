# TEST reset key (CI only)

`test-reset-private.txt` is a throw-away ECDSA P-256 key used ONLY by the automated tests to sign
password-reset codes with `tools/skreset`. Its public half is the default `SK_RESET_PUBKEY_HEX` in
`src/sk_pubkey.h`, so CI builds accept codes signed with it.

The REAL vendor key is never generated in this repository. Anis generates it offline with
`skreset genkey <file>`, keeps the private file off GitHub, and builds release engines with
`-DSK_RESET_PUBKEY_HEX="<public hex printed by genkey>"` (see build.sh, `SK_RESET_PUBKEY`).

# TEST licence master key (CI only, 0.7)

`test-license-master-private.txt` is a throw-away ECDSA P-256 key used ONLY by `tests/t07_license.ps1` to sign test
credit packs with `tools/sklicense`. Its public half is the default `SK_LIC_MASTER_PUBKEY_HEX` in `src/sk_lic_pub.h`.
A build with this TEST key also honours test-only switches (fake clock, fake motherboard / disk, CI bypass), so such a
build must never be shipped.

The REAL master key is never generated here. Anis generates it offline (later with the Android distributor app, or
`sklicense genkey <file>` on his own PC), keeps the private file off GitHub and out of the workspace, and builds release
engines with `SK_LICENSE_PUBKEY=<public hex> ./build.sh`. SnapKit, setup and the boot screen contain only the PUBLIC key;
a test (`t07_license.ps1`, section 1) checks that no private key material is in any shipped exe.

# TEST online server key + TEST update key (CI only, 0.7 F2)

`test-online-server-private.txt` signs the answers of the LOCAL test activation server (`server/dev/local.mjs`, started
by `tests/t07_online.ps1`); `test-update-private.txt` signs test update manifests (`sklicense manifest`). Their public
halves are the defaults `SK_ONLINE_PUBKEY_HEX` / `SK_UPDATE_PUBKEY_HEX` in `src/sk_lic_pub.h`. The Cloudflare server
refuses these test public keys (`configured: false`). The REAL server and update keys are made by Anis with
`sklicense genkey` on his own PC (server/README.md) and never enter git or the workspace.
