# SnapKit Android apps (0.7 F3)

Two small apps, plain Java, no Gradle, minSdk 21 (Android 5.0), targetSdk 34. English + Arabic (button at the top, right-to-left
in Arabic). Credit on every screen: "Developed by Anis Ansari - anis.ansari1991@gmail.com".

| App | Package | Who | What |
|---|---|---|---|
| SnapKit Master | com.snapkit.master | Anis only | PIN lock; master key (create / restore backup / import an `sklicense genkey` file), kept encrypted; credit packs for distributors; licence keys of his own (distributor 1, serials 1-99 999); encrypted backup; master PUBLIC key to copy. Screenshots blocked. |
| SnapKit Key Maker | com.snapkit.keygen | distributors | PIN lock; "Get credits" code for Anis; adds the signed credit pack; makes at most N licence keys (distributor number + serial in each); history. |

## How credits work
1. Distributor: Key Maker -> **Get credits** -> sends the `SKPREQ1-...` code (phone id + a pack public key made on that phone; the private half never leaves it).
2. Anis: Master -> **Make a credit pack** -> pastes the code, distributor number, number of keys, first serial (suggested, never overlapping) -> sends back `SKPACK1-...`.
3. Distributor: Key Maker -> **Add a credit pack**. Accepted only if signed by the master key built into the app, made for this phone and for the code it asked for.
4. Customer: SnapKit -> Activate... shows a request code. Distributor (or Anis): **Make a licence key** -> `SK1-...` key -> customer pastes it. The same customer code again shows the same key (no credit used).

Formats = `src/sk_lic.h` (the Windows engine checks master -> pack -> key, serial range, motherboard).

## Protection of the keys and the counter
- Data key sealed with PBKDF2-HMAC-SHA256(PIN, 200 000 rounds) + AES-256-GCM; 5 wrong PINs -> growing wait.
- State (keys, packs, counter, history) in 3 copies (app files, no-backup files, preferences), each sealed and wrapped with a
  fresh Android Keystore AES key per save (Android 6+); the old key is deleted. Changed copy -> refused; older copy put back
  -> refused; data copied to another phone -> refused. `allowBackup=false`.
- Android 5 / 5.1: no Keystore AES keys -> PIN protection only; a full file rollback there is not detected (the app says so).
- ECDSA P-256 with RFC 6979 deterministic signatures (own BigInteger code, checked against the RFC test vectors); every
  signature is verified before it is shown.

## Build (CI android job, or any Linux PC with a JDK + Android SDK command-line tools)
```
ANDROID_JAR=$SDK/platforms/android-34/android.jar BUILD_TOOLS=$SDK/build-tools/34.0.0 \
SK_APK_KEYSTORE=/path/snapkit-apk-signing.p12 SK_APK_KEYSTORE_PASS=... \
SK_LICENSE_PUBKEY=<real master public key, 128 hex> bash android/build.sh out-android
```
Without `SK_LICENSE_PUBKEY` the Key Maker accepts only packs of the CI TEST master key and shows "TEST BUILD".
Without the keystore a throw-away key signs the APKs (phones then cannot update them later: always sign real APKs with the
ONE fixed keystore - the Android id the Key Maker binds packs to also depends on the signing key on Android 8+).

Release order: install the Master app -> create the master key -> back it up -> copy the public key -> build the SnapKit
release (`SK_LICENSE_PUBKEY=... ./build.sh release`) and the Key Maker with the same public key.

Tests: `tests/unit/apk_check.sh` (Linux: self-test + keys read by the C++ format code and OpenSSL), `tests/unit/apk_inspect.sh`
(APK contents), `tests/t07_apk.ps1` (Windows: phone keys activate in the engine, quota, tamper / rollback).
`android/tools` (skcore-cli.jar) is test tooling only and never goes into an APK.
