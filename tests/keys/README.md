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

# Release builds never use these keys (sec fix 4, audit H4, 2026-12-16)

`./build.sh` (= `./build.sh test`) compiles with `-DSK_CI_TEST_KEYS`: the TEST public keys above (kept in `src/sk_build.h`),
the test-only switches, and a visible "TEST BUILD" marker. `./build.sh release` compiles with `-DSK_RELEASE` and stops
before compiling unless all four REAL public keys are supplied, none is a TEST key, all four are different and each is
128 hex characters. The headers refuse the same cases (`#error` / `static_assert`), a source file built with neither or
both defines does not compile, and `tools/sk_keyscan.py` fails the release build (and deletes its exes) if a TEST key or
the TEST marker is found in any release exe.

How Anis supplies the real PUBLIC keys at release time (the key pairs are not generated yet):
1. On his own offline PC: `skreset genkey reset.key`, `sklicense genkey master.key`, `sklicense genkey server.key`,
   `sklicense genkey update.key` (private files stay on that PC / offline backup - never in git, the workspace or Drive).
2. Print each PUBLIC half (`skreset pub reset.key`, `sklicense pub <file>`) into a file OUTSIDE the repo, e.g.
   `~/snapkit-release-keys.env`:
   ```
   SK_RESET_PUBKEY=<128 hex>
   SK_LICENSE_PUBKEY=<128 hex>
   SK_ONLINE_PUBKEY=<128 hex>
   SK_UPDATE_PUBKEY=<128 hex>
   SK_ONLINE_URL=https://snapkit-activation.<account>.workers.dev   (optional)
   ```
3. `SK_RELEASE_KEYS_FILE=~/snapkit-release-keys.env ./build.sh release` (or the same names as environment variables).
   The build refuses a keys file inside the repo or one that contains a private key.

# Android apps (0.7 F3)

The CI builds of the Key Maker app carry the TEST licence master PUBLIC key (from `src/sk_build.h`) and show "TEST BUILD".
`tests/unit/apk_check.sh` and `tests/t07_apk.ps1` import `test-license-master-private.txt` into the Master app code
(skcore-cli.jar) to sign test credit packs. The APK signing keystore is NOT here: it lives only outside git (owner backup)
and, when set, in the GitHub Actions secrets SK_APK_KEYSTORE_B64 / SK_APK_KEYSTORE_PASS.
