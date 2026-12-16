// SnapKit licensing build constants. Developed by Anis Ansari (anis.ansari1991@gmail.com).
//
// MASTER public key (ECDSA P-256, X|Y hex).
// sec fix 4 (H4): TEST builds (-DSK_CI_TEST_KEYS, ./build.sh) use the TEST master key whose private half is
// tests/keys/test-license-master-private.txt and honour the test-only switches (fake clock, fake motherboard/disk, test
// bypass). RELEASE builds (-DSK_RELEASE, ./build.sh release) MUST pass the real key (SK_LICENSE_PUBKEY=<128 hex>);
// without it, or with a TEST key, the build stops here. Release builds ignore every test-only switch.
#pragma once
#include "sk_build.h"
#ifndef SK_LIC_MASTER_PUBKEY_HEX
#  if SK_BUILD_IS_TEST
#    define SK_LIC_MASTER_PUBKEY_HEX SK_TEST_LIC_PUBKEY_HEX
#  else
#    error "SnapKit release: the real licence master public key is missing (SK_LICENSE_PUBKEY=<128 hex> ./build.sh release)"
#  endif
#endif
#define SK_LIC_MASTER_IS_TEST SK_BUILD_IS_TEST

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
// sec fix 4 (H4): RELEASE builds MUST pass both REAL public keys (the server address stays optional):
//   SK_ONLINE_PUBKEY=<128 hex> SK_UPDATE_PUBKEY=<128 hex> [SK_ONLINE_URL=https://snapkit-activation.<account>.workers.dev] ./build.sh release
// TEST builds default to the TEST keys (tests/keys/test-online-server-private.txt, test-update-private.txt) and no server
// address (then SnapKit uses offline activation only, unless the setting onlineapi=<url> is set - the tests use a local mock).
#ifndef SK_ONLINE_PUBKEY_HEX
#  if SK_BUILD_IS_TEST
#    define SK_ONLINE_PUBKEY_HEX SK_TEST_ONLINE_PUBKEY_HEX
#  else
#    error "SnapKit release: the real online activation server public key is missing (SK_ONLINE_PUBKEY=<128 hex> ./build.sh release)"
#  endif
#endif
#ifndef SK_UPDATE_PUBKEY_HEX
#  if SK_BUILD_IS_TEST
#    define SK_UPDATE_PUBKEY_HEX SK_TEST_UPDATE_PUBKEY_HEX
#  else
#    error "SnapKit release: the real update manifest public key is missing (SK_UPDATE_PUBKEY=<128 hex> ./build.sh release)"
#  endif
#endif
#if !SK_BUILD_IS_TEST
SK_RELEASE_KEY_CHECK(SK_LIC_MASTER_PUBKEY_HEX, "licence master");
SK_RELEASE_KEY_CHECK(SK_ONLINE_PUBKEY_HEX, "online activation server");
SK_RELEASE_KEY_CHECK(SK_UPDATE_PUBKEY_HEX, "update manifest");
#endif
#ifndef SK_ONLINE_URL_STR
#define SK_ONLINE_URL_STR ""
#endif
