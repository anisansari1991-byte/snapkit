# SnapKit 0.5b
Developed by Anis Ansari - anis.ansari1991@gmail.com

## New in 0.7: activation keys + 15-day trial

- **Trial:** 15 full days from install. Then everything that uses snapshots stops (new snapshots, restore, restore deleted
  files, all extra features) until a key is activated. Nothing is ever deleted or changed: activating a key unlocks the
  existing snapshots again - also when the snapshot disk is moved to another PC that gets its own key.
  Uninstalling and installing again never restarts the 15 days (the trial record is kept in several places outside the
  program folder, sealed to this PC's motherboard). Setting the PC clock back stops SnapKit until the date is right.
- **Activate:** SnapKit window -> **Activate...** (English + Arabic): shows days left, this PC's **request code** (copy button)
  and a box for the key. Or setup asks for the key at the end; or `snapkit license request` / `snapkit license activate <key>`.
- **Keys are bound to the motherboard** (SMBIOS system UUID + board serial; boards with blank "To be filled by O.E.M."
  serials use the board model + CPU id). The Windows disk is also recorded, but a new disk / SSD clone keeps the licence.
  A new motherboard needs a new key (the Activate screen shows the new request code).
- Keys are offline and signed (ECDSA P-256): Anis's master key signs a distributor's credit pack (distributor id, quota,
  serial range, distributor device), the distributor's pack key signs each customer key. SnapKit checks
  master -> pack -> key, the serial range and the optional expiry date. Only the master PUBLIC key is inside SnapKit.
- CLI: `snapkit license status [--tsv] | activate <key|file> | request | remove | machine`. Exit codes: 80 trial ended,
  81 clock set back, 82 invalid / changed key, 83 serial outside the pack, 84 key expired, 85 key for another PC
  (motherboard), 86 trial snapshot limit (switch, off by default), 87 SnapKit program file changed (reinstall).
- Mass deploy: `LicenseKey=` in snapkit-deploy.ini (one key per PC, since keys are PC-bound).

## New in 0.6: simple restore screen at boot (picture screen instead of the text menu)
"SnapKit Restore" (boot menu entry, Rescue USB, boot hotkey, boot-fail rescue) now opens a simple screen with big buttons,
made for people who are not technical:
- **Restore my PC** - choose the drive's snapshot by date in plain words, confirm, type the restore password (if set),
  a progress bar shows the percent and the time left, then **Restart**.
- **Restore deleted files / copy files to USB** - bring back only the files that are missing now (nothing is overwritten),
  or copy Desktop / Documents / Pictures ... from a snapshot to a USB drive.
- **Fix for new PC** - after restoring onto different hardware (disk drivers, start-up files).
- **Rescue onto new disk** - put a snapshot onto a new / replaced disk (type ERASE to confirm).
- **For technicians** (command prompt), Restart, Turn off, and an English / Arabic button (Arabic = right-to-left).
  Security fix 3: the command prompt opens only after the restore password, or - when none is set - a technician unlock
  code: the screen shows a request code, Anis signs it with `skreset unlock <request code> --key <file>`, and the code
  works once. The text menu has the same gate (`snapkit boot-unlock gate`), and everything typed in it is read and checked
  by the engine (`snapkit menu-ask`), never by cmd. The restore system uses only snapshot stores registered to this PC
  (`store.sig`, signed with this PC's key that setup puts into the restore image); a USB stick or disk with a fake
  `auth.dat` is ignored. `snapkit store-register <X:>` registers an older extra store; `snapkit pc-key status` shows them.
  Security fix 5 (sealed snapshots): every snapshot carries a seal (record table + chunk-map hash + HMAC by this PC's key,
  and by the snapshot's own key when it is encrypted). A snapshot changed outside SnapKit is refused everywhere (exit 47).
  One without this PC's seal (made by an older SnapKit, or a plain snapshot made on another PC) shows "not sealed": the
  screen and the text menu ask before using it (window app: a Yes/No question that seals it with `snapkit trust <#>`;
  command line: `--trust-unverified` once, or `snapkit trust <#|all> --yes`). Encrypted snapshots are checked with their
  own key on any PC that can open them, so a disk moved to a new PC or a password reset needs no extra step.
Mouse or keyboard (Tab, Enter, Esc = back); works from 640x480 up. Win32 + GDI only (skboot.exe), so it starts on the
WinRE images of Windows 7 to 11, 32 and 64 bit. Setup copies this PC's own Arabic-capable fonts into the restore image,
so Arabic never shows as boxes; if no such font is found, the Arabic button is switched off.
If the screen cannot start, the old text menu opens automatically (winpe\restore-start.cmd). Credit line on screen:
"Developed by Anis Ansari - anis.ansari1991@gmail.com". `SnapKitSetup.exe /buildimage <folder>` only builds the restore
image (boot.wim + boot.sdi) from this PC's WinRE.

## New in 0.6: Office console - all SnapKit PCs of the office in one place (LAN only)

One PC (the office console) sees and manages every SnapKit PC on the office network. No internet, no cloud, no server.

In the app: main window -> "Office PCs..."
1. On each PC once: "Office PCs..." -> "This PC: allow a console". It shows a pairing code (like ABCD-EFGH) for 10 minutes.
2. On the console PC: "Find PCs" -> select the PC -> "Add selected PC..." -> type that code. (Or "Add PC (code)" with its name or address.)
3. The list then shows every PC: name, address, online/offline, last snapshot, number of snapshots, shield on/off,
   disk health, alerts and what it is working on. Buttons: Take snapshot now, View snapshots, Restore... (asks for a
   yes and the restore password of THAT PC), Alerts and health, Health report (PDF), Remove PC, Refresh.

Command line (for scripts):
```
snapkit agent on | off | status | pair | unpair [console|all]        (this PC; setup turns the agent on)
snapkit console scan | pair <name|address> <code> | list | status [pc] [--tsv]
snapkit console snapshot <pc> [C: ...] | snapshots <pc> | restore <pc> <#> [--target X:] [--yes]   (password: --password / SK_PASSWORD / typed)
snapkit console alerts <pc> [N] | health <pc> | report <pc> <file.pdf> [--lang ar] | remove <pc>
```
How it is protected:
- The agent runs inside a light boot task ("SnapKit LAN Agent", SYSTEM, idle priority, no driver). Discovery: UDP 47610.
  Commands: TCP 47611. Setup adds Windows Firewall rules for these ports on Private + Domain networks only (never
  Public), for the local subnet only.
- Pairing: the code is shown only on that PC, works once, for 10 minutes, 5 tries. It never crosses the network: both
  PCs prove it with HMAC-SHA256 over PBKDF2 (100,000 rounds) and fresh random numbers, then keep the same 32-byte key,
  encrypted with Windows DPAPI.
- Every command: new random numbers from both PCs -> a fresh session key -> AES-256-GCM (Windows CNG) on every message.
  A message from a PC without the key, or a changed / replayed message, is refused before anything runs.
- A remote restore always needs the restore password of that PC (a PC without one refuses remote restore). The Windows
  drive cannot be restored while Windows runs: that PC then opens SnapKit Restore at its next restart.
- Every pairing, refused code, remote snapshot and restore is written to the audit log of that PC.

## New in 0.6: encrypted copy to your OWN Google Drive (optional)

SnapKit can keep an encrypted copy (AES-256-GCM, Windows CNG) of your snapshots in your own Google Drive. Nothing is paid and
no SnapKit server is used: you make a free Google OAuth client yourself, once.

**Make the free Google OAuth client (about 5 minutes):**
1. Open https://console.cloud.google.com/ with your Google account, create a project (any name, e.g. "SnapKit Backup").
2. APIs & Services -> Library -> search "Google Drive API" -> Enable.
3. Google Auth Platform (OAuth consent screen) -> Get started: app name "SnapKit", your email, audience **External**, finish.
4. Data access -> Add scope `https://www.googleapis.com/auth/drive.file` (SnapKit sees ONLY the files it made itself).
5. Audience -> **Publish app** (status "In production"). Important: in "Testing" status Google expires the sign-in after
   7 days. `drive.file` is a non-sensitive scope, so no Google review is needed; Google may still show "unverified app"
   on the consent page - choose Advanced -> continue (it is your own app).
6. Clients -> Create client -> type **Desktop app** -> copy the client id (`...apps.googleusercontent.com`) and the secret.
   (For `--device` sign-in on a PC without a browser, make a client of type **TVs and Limited Input devices** instead.)

**Use it:**
```
snapkit cloud connect --client-id <id> --client-secret <secret>   (browser opens; or add --device for a code)
snapkit cloud password            (cloud password, 8+ characters: opens the copies on a NEW PC - keep it safe)
snapkit cloud upload latest       (newest snapshot of every drive; or a snapshot number from 'snapkit list')
snapkit cloud list | download <#> [--store X:] | prune [--keep N] | delete <#> | status | disconnect
snapkit cloud keep 3              (copies kept per drive)      snapkit cloud auto on   (upload after the daily snapshot)
snapkit cloud metered allow|pause (default: pause on mobile data / metered Wi-Fi)
```
GUI: Protection -> "Google Drive copy..." (English / Arabic). Everything is on one simple screen: "How do I get this key?"
(step-by-step help for the free Google key), "Sign in with browser" or "Sign in with a code (phone)", the cloud password,
keep-N, automatic upload and metered on/off (Save), and the list of copies in your Drive with "Upload now",
"Download (to restore)" and "Delete". After a download the snapshot is in the main list; press Restore there.

- Uploads run at low priority, pause on battery power and on a metered connection, and continue after an interruption
  (power cut, no internet) from the byte Google already has. Incremental snapshots take their parents along.
- Download puts the snapshot back into the local store (decrypted, checked with AES-GCM + SHA-256, then verified);
  restore it like any other snapshot.
- On a new PC: connect the same Google account, then `cloud download` asks for the cloud password (or the restore
  password, if one was set when the copy was made).
- Visible in Google Drive (not encrypted): file name, PC name, drive letter, date, snapshot label. The data is encrypted.
- The Google sign-in (refresh token), client id/secret and the cloud key are stored encrypted with Windows DPAPI.
- Windows 7: WinHTTP needs update **KB3140245** (+ Microsoft's "Easy fix" registry setting) for TLS 1.2, otherwise
  Google refuses the connection (same as Telegram alerts).

## New in 0.5b (space, speed and stores)
Built one feature at a time; each one has its own CI tests (`tests/t05b_<feature>.ps1`) and was green before the next.
- **zstd compression** (`--level fast|balanced|max` = zstd 1 / 7 / 12, `snapkit config level`). zstd 1.5.7 is the only
  third-party code (BSD licence, vendored unchanged in `third_party/zstd`, see `snapkit licenses`). New image format v3
  with a chunk map (XXH64 + CRC per 1 MiB chunk). 0.4 / 0.5a images (LZNT1) are still read, verified and restored.
- **Exclude list** (`snapkit exclude list|add|remove|defaults|clear`): *Skip* = not saved (pagefile, hiberfil, swapfile,
  Temp, Recycle Bin, Windows Update downloads, browser caches by default), *Keep* = never rolled back by a restore
  (`restore --no-keep` overrides). A snapshot store on a protected drive is skipped and kept automatically.
- **Incremental snapshots**: the first snapshot of a drive is full, later ones store only changed chunks
  (`--full`, `config incremental on|off`, `config fullevery N`). Deleting a snapshot merges what its newer snapshot
  still needs into it, so a chain never breaks. `list` shows the Type (full / inc<parent#> / full* = older format).
- **Smart retention (GFS)** when no `--keep` is given: 7 daily, 4 weekly, 12 monthly (`snapkit retention gfs D W M`,
  `retention keep N`, `snapkit prune [--dry-run]`). Locked snapshots are always kept.
- **Weekly auto-verify**: `snapkit verify-all [--log] [--notify]`, `verify-log`, and `snapkit schedule ...` registers
  Task Scheduler tasks (SYSTEM, priority 7, not on battery): daily snapshot, weekly verify, daily disk health check.
- **Light on the PC**: `--background` = idle CPU + background I/O priority, one compression thread, and the snapshot
  pauses while the laptop runs on battery.
- **Store per drive / cross-store**: `snapkit store-map C: <store>`, `store-init X: --for C:`, `store-plan [--init] [--apply]`.
  On a PC with two disks setup offers cross-store by default (C: snapshots on disk 2, D: snapshots on disk 1),
  or both on one disk, or a third disk / USB.
- **Store move + low-space alert**: `snapkit store-move <from> <to> [--keep-old]` copies and verifies every snapshot,
  switches the default store / map, then frees the old store. `snapkit space` and every new snapshot warn when a store
  runs low (alerts.log + a message box) with advice: move the store, delete old snapshots, or use Max compression.
- **NAS / network store**: `snapkit nas-add \\server\share\folder [--user U] [--default] [--for C:]` (password saved
  with DPAPI, machine scope), `nas-list`, `nas-remove`. NAS snapshots are listed, verified and restored like any other.
- **Disk Health Guard**: `snapkit health [--notify] [--log]` reads SMART (ATA) and the NVMe health log with Windows' own
  IOCTLs (no driver) and warns before a disk fails (exit 32 warning, 33 failing).
- **GUI**: compression level, full / background options, Type column, Settings (exclude list, retention, compression,
  incremental, schedules), Disk health, Stores (move, add NAS, cross-store plan, space, disks). English + Arabic, live
  switch, right-to-left layout for Arabic.
- **Setup / scripts**: cross-store question on 2-disk PCs, weekly verify + health tasks, `schedule-daily.cmd` uses the
  low-priority task, `uninstall.cmd` removes every SnapKit task.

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
  The public key is the build-time constant `SK_RESET_PUBKEY_HEX` (`src/sk_pubkey.h`; release: `SK_RESET_PUBKEY=... ./build.sh release`).
  The repository only contains a TEST key pair (`tests/keys`) for CI.
- **AES-256-GCM encrypted snapshots** (`create --encrypt`, `store-init X: --encrypt`, `store-encrypt on|off`): random data
  key per snapshot -> wrapped by a master key -> wrapped by the restore-password key AND by a per-PC recovery key
  (DPAPI, local machine). So a password reset keeps every snapshot readable. Every stored chunk is encrypted and
  authenticated (record header = additional data). 0.4 images still read.
- **Single file / folder restore**: `snapkit files <#> [path]`, `snapkit extract <#> <path> <dest>`. Own read-only NTFS
  reader (MFT scan, resident and non-resident data, fragmented and sparse files). NTFS-compressed, EFS, reparse points
  (links, WOF/dedup files) are reported as unsupported and skipped.
  Safety (sec fix 8): a file name from a snapshot that is not a valid Windows name (`..`, `C:\x`, `name:stream`, `CON`,
  control characters, trailing dot / space ...) is never written - it is shown as "unsafe name" and refused. Restore,
  restore deleted files, data shift and cloud download never write through a junction / symbolic link / hard link and
  re-check every new file's real location, so nothing lands outside the folder you chose. Exit code **59** = some items
  were refused for this reason (the rest was restored); a damaged or crafted file system inside a snapshot = exit 49.
- **Label and lock**: `snapkit label <#> "text"`, `snapkit lock|unlock <#>`. Locked snapshots are never removed by
  rotation or `delete` (and are read-only on disk).
- `create --novss`: snapshot a data drive by locking it instead of VSS (WinPE, 32-bit engine on 64-bit Windows).
- CI compiles everything from source (`build.sh`, mingw-w64, x86 + x64) and tests those throw-away builds.
- **Release vs TEST builds (sec fix 4, audit H4)**: `./build.sh` is a TEST build (TEST keys from `tests/keys`, test-only
  switches on, "TEST BUILD" in about / --version / GUI title + About / boot screen / setup banner). `./build.sh release`
  needs all four REAL public keys (`SK_RESET_PUBKEY`, `SK_LICENSE_PUBKEY`, `SK_ONLINE_PUBKEY`, `SK_UPDATE_PUBKEY`; optional
  `SK_ONLINE_URL=https://...`) from the environment or a keys file outside the repo (`SK_RELEASE_KEYS_FILE`), and stops
  before compiling if one is missing, is a TEST key, is reused or is malformed. The compiler (`src/sk_build.h`) refuses the
  same cases, and every release exe is scanned for TEST keys afterwards. Only public keys ever go to the build.
  Files in `bin/` are the old signed 0.4 release and are not used by the tests.

## Earlier notes (0.2 - 0.4)

## Easiest install (new in 0.2): SnapKitSetup.exe
1. Copy **bin/SnapKitSetup.exe** to the PC (or VM). Right-click it and choose **Run as administrator**.
2. Answer 3 questions: the drive (C), the GB for the hidden store (30), and the daily snapshot time (default 20:00, any HH:MM, or N; days with no changes are skipped automatically). Type **YES**.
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
| scripts/uninstall.cmd | Removes the boot entry and the scheduled task |
| winpe/build-winpe.cmd, restore-start.cmd, restore-menu.cmd | Build the restore system (boot.wim); simple screen (skboot.exe) with the text menu as fallback |
| cert/SnapKit.cer | Public part of the SnapKit signing certificate (the PFX with the private key is never in this repo). SnapKit no longer asks Windows to trust it. |
| build.sh | Builds from source on Linux with free mingw-w64 |

## Step 1: Build the restore system once, on your own PC
1. Install these from Microsoft for free: **Windows ADK** and the **Windows PE add-on**.
   For 32-bit, use the ADK for Windows 10 version 2004.
2. Open "Deployment and Imaging Tools Environment" as Administrator.
3. Run `winpe\build-winpe.cmd amd64` (or `x86`). This creates `dist\amd64\boot.wim` and `boot.sdi`.

## Step 2: Install on a PC (TEST IN A VIRTUALBOX VM FIRST)
1. Copy these into one folder: `bin\snapkit32.exe`, `bin\snapkit64.exe`, `scripts\*.cmd`, and from dist, `boot.wim` and `boot.sdi`. Use the boot.wim that matches the PC's Windows bitness.
2. Open cmd as Administrator and run `install.cmd C 150`. This takes 150 GB from C: for the hidden partition.
3. Optional: `schedule-daily.cmd 20:00` (default 20:00).

## Daily use
- `snapkit64 create C: --desc "before update"`: take a snapshot
- `snapkit64 list`: see snapshots
- `snapkit64 verify 2`: check snapshot #2
- To restore: restart the PC, choose **SnapKit Restore**, type the number, then type YES.
- To snapshot D: or E: as well: `snapkit64 create D:`

## Updates and the restore system (sec fix 9)
- `SnapKitSetup /update` (automatic updates) replaces the program files AND brings the **SnapKit Restore** system (the
  image the boot entry starts, `sources\boot.wim` on the hidden SnapKit partition) up to the new engine, boot screen and
  menus, so the protection added in later versions is also there at start-up. It copies the image, changes the copy,
  checks it, then swaps it in; if anything fails, the previous image stays (byte-identical) and keeps working, and setup
  exits with **14** (program updated, restore system not). The boot entry is never changed.
- `SnapKitSetup /refreshimage [/dir folder] [/log file]`: only the restore system (technician retry after a 14).
- After an update the window app says so once (English or Arabic). **Make the Rescue USB again** after an update:
  an old Rescue USB still restores, but carries the old restore system.
- `sources\snapkit-image.txt` next to boot.wim (and `Windows\System32\snapkit-image.txt` inside it) records the version
  and file hashes; the update uses it to skip the image when it is already current.

## About the signature
- The exe files are signed with a **free self-signed** certificate. Windows shows "Unknown publisher" (and SmartScreen may warn on download); the program still runs, because it isn't a driver.
- **SnapKit never makes Windows trust this certificate** (security audit H5, sec fix 7). Older versions added it to the Root and TrustedPublisher stores; setup, `SnapKitSetup /update` and `uninstall.cmd` now remove exactly that certificate (`snapkit cert-clean`, other certificates are never touched). Updates are checked with SnapKit's own separate update key, not with Windows trust.
- The only real fix for "Unknown publisher" is a certificate from a public certificate authority (paid). With zero budget: keep the self-signed one and accept the warning.
- Keep the PFX (private key) and its password in two different places, never in this repo, never shared.

## Limits in this version (Phase 0)
- Each snapshot is a full image. Incremental snapshots (changed data only) come in Phase 1.
- Restore takes a few minutes. It is not instant like Eazy Fix.
- NTFS only. BitLocker must be suspended before install.
- On old MBR disks, a maximum of 4 primary partitions.
- **Tested only by compiling. Test it on a VM before using it on a real PC.**
