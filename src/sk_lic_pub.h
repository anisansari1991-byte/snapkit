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
