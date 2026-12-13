# SnapKit 0.5a
Developed by Anis Ansari - anis.ansari1991@gmail.com

## New in 0.5a
- **GUI `SnapKit.exe`** (Win32, no third-party code): list snapshots from every store, create (pick drives, label,
  encrypt), verify, delete, restore (data drives directly; the Windows drive via a one-time boot into SnapKit Restore),
  browse files + extract, label, lock/unlock, password (set / remove / forgotten-password reset), stores & disks, About.
  **English and Arabic**, switched live in the same window; Arabic is a mirrored right-to-left layout (WS_EX_LAYOUTRTL).
  Footer and About show "Developed by Anis Ansari" and anis.ansari1991@gmail.com. `SnapKit.exe --selftest` checks it headless.
- **Restore password** (`snapkit password set|clear|check|status`): needed for restore and delete in the CLI, the GUI,
  and the WinPE restore menu / rescue.cmd. Stored only as PBKDF2-SHA256 (150,000 rounds, Windows CNG
  BCryptDeriveKeyPBKDF2 loaded at runtime, own PBKDF2 fallback) in `%ProgramData%\SnapKit\auth.dat`, with a copy in each store.
- **Password reset by challenge-response**: `snapkit reset-request` prints a request code (install ID + random nonce +
  checksum, base32). Anis signs it with the vendor-only tool `tools/skreset` (private key never in git), the customer runs
  `snapkit reset-apply <code> [--new <pw>]`. Codes are single-use and bound to that request.
  **Choice: ECDSA P-256 via Windows CNG** (present on Windows 7, no own big-number code to get wrong) instead of Ed25519.
  The public key is the build-time constant `SK_RESET_PUBKEY_HEX` (`src/sk_pubkey.h`, or `SK_RESET_PUBKEY=... ./build.sh`).
  The repository only contains a TEST key pair (`tests/keys`) for CI.
- **AES-256-GCM encrypted snapshots** (`create --encrypt`, `store-init X: --encrypt`, `store-encrypt on|off`): random data
  key per snapshot -> wrapped by a master key -> wrapped by the restore-password key AND by a per-PC recovery key
  (DPAPI, local machine). So a password reset keeps every snapshot readable. Every stored chunk is encrypted and
  authenticated (record header = additional data). 0.4 images still read.
- **Single file / folder restore**: `snapkit files <#> [path]`, `snapkit extract <#> <path> <dest>`. Own read-only NTFS
  reader (MFT scan, resident and non-resident data, fragmented and sparse files). NTFS-compressed, EFS, reparse points
  (links, WOF/dedup files) are reported as unsupported and skipped.
- **Label and lock**: `snapkit label <#> "text"`, `snapkit lock|unlock <#>`. Locked snapshots are never removed by
  rotation or `delete` (and are read-only on disk).
- `create --novss`: snapshot a data drive by locking it instead of VSS (WinPE, 32-bit engine on 64-bit Windows).
- CI compiles everything from source (`build.sh`, mingw-w64, x86 + x64) and tests those throw-away builds.
  Files in `bin/` are the old signed 0.4 release and are not used by the tests.

## Earlier notes (0.2 - 0.4)

## Easiest install (new in 0.2): SnapKitSetup.exe
1. Copy **bin/SnapKitSetup.exe** to the PC (or VM). Right-click it and choose **Run as administrator**.
2. Answer 3 questions: the drive (C), the GB for the hidden store (30), and the daily snapshot time (13:00 or N). Type **YES**.
3. Setup builds the restore system on its own from that PC's built-in **Windows Recovery image (winre.wim)** using Windows' own DISM. **No ADK needed.**
   - If a PC has no winre.wim (some OEMs remove it), put an ADK-built `boot.wim` + `boot.sdi` next to SnapKitSetup.exe; setup will use them.
4. Done: hidden partition, "SnapKit Restore" boot entry, first snapshot, daily task, certificate trusted.


A driver-free snapshot and restore tool for Windows 7, 8, 8.1, 10 and 11, in both 32 and 64 bit.
It needs no kernel driver, so no EV certificate. Every tool used is free.

## How it works
1. **Snapshot**: `snapkit create C:` uses Windows VSS to freeze C: and copies the used parts of the drive, compressed, to a hidden partition called **SNAPSTORE**. The newest 5 are kept; older ones are deleted automatically when space runs out.
2. **Restore**: at every boot, Windows shows a **"SnapKit Restore"** menu for 5 seconds. It starts a small WinPE system from the hidden partition. Pick a snapshot number and the whole drive goes back to that point. This works even if Windows itself is corrupted.

## Folder contents
| Path | What it is |
|---|---|
| src/snapkit.cpp | Full C++ source code |
| src/setup.cpp, setup.rc, setup.manifest | Source of SnapKitSetup.exe |
| bin/SnapKitSetup.exe | One-file installer (all files embedded) |
| bin/snapkit64.exe, bin/snapkit32.exe | Ready builds, signed with the SnapKit certificate |
| scripts/install.cmd | Creates the hidden partition, adds the boot menu entry, takes the first snapshot |
| scripts/snapshot-now.cmd | Takes a snapshot now |
| scripts/schedule-daily.cmd | Takes an automatic snapshot every day |
| scripts/trust-cert.cmd | Makes a PC trust the SnapKit certificate |
| scripts/uninstall.cmd | Removes the boot entry and the scheduled task |
| winpe/build-winpe.cmd, restore-menu.cmd | Build the restore system (boot.wim) |
| cert/SnapKit.pfx | Signing certificate with its private key. The password is kept separately; never share it. |
| cert/SnapKit.cer | Public certificate, for trusting it on PCs |
| build.sh | Builds from source on Linux with free mingw-w64 |

## Step 1: Build the restore system once, on your own PC
1. Install these from Microsoft for free: **Windows ADK** and the **Windows PE add-on**.
   For 32-bit, use the ADK for Windows 10 version 2004.
2. Open "Deployment and Imaging Tools Environment" as Administrator.
3. Run `winpe\build-winpe.cmd amd64` (or `x86`). This creates `dist\amd64\boot.wim` and `boot.sdi`.

## Step 2: Install on a PC (TEST IN A VIRTUALBOX VM FIRST)
1. Copy these into one folder: `bin\snapkit32.exe`, `bin\snapkit64.exe`, `scripts\*.cmd`, and from dist, `boot.wim` and `boot.sdi`. Use the boot.wim that matches the PC's Windows bitness.
2. Open cmd as Administrator and run `install.cmd C 150`. This takes 150 GB from C: for the hidden partition.
3. Optional: `trust-cert.cmd` and `schedule-daily.cmd 13:00`.

## Daily use
- `snapkit64 create C: --desc "before update"`: take a snapshot
- `snapkit64 list`: see snapshots
- `snapkit64 verify 2`: check snapshot #2
- To restore: restart the PC, choose **SnapKit Restore**, type the number, then type YES.
- To snapshot D: or E: as well: `snapkit64 create D:`

## About the signature
- The exe files are signed with a **free self-signed** certificate. On PCs where you run trust-cert.cmd, the publisher shows as "SnapKit (Anis Ansari)".
- On other PCs, Windows will show "Unknown publisher" but the program still runs, because it isn't a driver.
- A paid certificate is only needed if you sell it publicly and want SmartScreen to show no warning. That's optional.

## Limits in this version (Phase 0)
- Each snapshot is a full image. Incremental snapshots (changed data only) come in Phase 1.
- Restore takes a few minutes. It is not instant like Eazy Fix.
- NTFS only. BitLocker must be suspended before install.
- On old MBR disks, a maximum of 4 primary partitions.
- **Tested only by compiling. Test it on a VM before using it on a real PC.**
