// SnapKit licensing build constants. Developed by Anis Ansari (anis.ansari1991@gmail.com).
//
// MASTER public key (ECDSA P-256, X|Y hex). Release builds pass the REAL one:  SK_LICENSE_PUBKEY=<128 hex> ./build.sh
// The default below is the TEST master key whose private half is tests/keys/test-license-master-private.txt (CI only).
// A TEST build also honours the test-only switches (fake clock, fake motherboard/disk, test bypass); a release build ignores them.
#pragma once
#ifndef SK_LIC_MASTER_PUBKEY_HEX
#define SK_LIC_MASTER_PUBKEY_HEX "1e495c36b5880ef14b6b8808c0de0bcbf2321f91c6e907c56609fba31be651b1364b7246d9406260d170b24da2497b2ce1942c36807ac24c08ffbbfb7937f464"
#define SK_LIC_MASTER_IS_TEST 1
#else
#define SK_LIC_MASTER_IS_TEST 0
#endif

// ---- trial (decided by Anis 2026-12-15 14:22): 15 full days, no snapshot cap, then EVERYTHING stops until a key is activated.
// Change here (or -DSK_TRIAL_DAYS=.. / -DSK_TRIAL_MAX_SNAPS=..) - nothing else needs to change.
#ifndef SK_TRIAL_DAYS
#define SK_TRIAL_DAYS 15
#endif
#ifndef SK_TRIAL_MAX_SNAPS
#define SK_TRIAL_MAX_SNAPS 0        // 0 = unlimited snapshots during the trial (the switch: 2 = at most 2 snapshots in total)
#endif
#ifndef SK_TRIAL_MAX_SNAP_MB
#define SK_TRIAL_MAX_SNAP_MB 0      // 0 = no size cap; N = refuse a trial snapshot of a drive with more than N MB of used data
#endif

// ---- 0.7 F2: online activation + auto update (Anis 2026-12-15)
// SERVER key: signs the activation server's answers (its private half is a Cloudflare secret, SERVER_PRIVKEY).
// UPDATE key: signs update manifests OFFLINE on Anis's PC (sklicense manifest); the server only stores them.
// Release builds pass the REAL public keys and the server address:
//   SK_ONLINE_PUBKEY=<128 hex> SK_UPDATE_PUBKEY=<128 hex> SK_ONLINE_URL=https://snapkit-activation.<account>.workers.dev ./build.sh
// Defaults below = TEST keys (tests/keys/test-online-server-private.txt, test-update-private.txt) and no server address
// (then SnapKit uses offline activation only, unless the setting onlineapi=<url> is set - the tests use a local mock).
#ifndef SK_ONLINE_PUBKEY_HEX
#define SK_ONLINE_PUBKEY_HEX "c9bab2adb98e9b60ba2dc7cc797e79025162d4587ce7c21f37f8d5610e3fdfce90313a50a477dac1ce50cd71e9cfa8a232421839dca5d619ac5faf039dcd155c"
#endif
#ifndef SK_UPDATE_PUBKEY_HEX
#define SK_UPDATE_PUBKEY_HEX "0a3459afed6751296e48a759b8328b3a7d81600583530ff205cc1dc3510e368e32bf7a293087a59f024ecc6e986fd503578fc52ad59f00f0ee9acd47ef98ccde"
#endif
#ifndef SK_ONLINE_URL_STR
#define SK_ONLINE_URL_STR ""
#endif
