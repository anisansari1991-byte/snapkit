#!/bin/bash
# SnapKit build - Developed by Anis Ansari - anis.ansari1991@gmail.com
# Cross-build on Linux with free tools:  sudo apt install g++-mingw-w64
# (On Windows the same g++ lines work in free MSYS2 / mingw-w64.)
# Output goes to out/ (git-ignored). CI builds from source and throws the binaries away; nothing is signed here.
#
# sec fix 4 (security audit 2026-12-15, H4) - TWO explicit build kinds, never a silent fallback:
#   ./build.sh            (same as ./build.sh test)  TEST build for CI and the developer: TEST public keys from tests/keys
#                         (their private halves are in the repo), test-only switches on, "TEST BUILD" shown in about /
#                         --version / GUI title + About / boot screen title / setup banner. NEVER ship a TEST build.
#                         Refuses to run when a real key variable is set (use ./build.sh release for that).
#   ./build.sh release    RELEASE build: stops BEFORE compiling unless all four REAL public keys are given, each exactly
#                         128 hex characters (ECDSA P-256 X|Y), none of them a TEST key and all four different:
#     SK_RESET_PUBKEY    password reset + technician unlock key   (skreset genkey / pub)
#     SK_LICENSE_PUBKEY  licence MASTER key                        (sklicense genkey / pub)
#     SK_ONLINE_PUBKEY   online activation server answers key      (sklicense genkey; private half = Cloudflare secret)
#     SK_UPDATE_PUBKEY   update manifest key                       (sklicense genkey; signs manifests offline)
#     SK_ONLINE_URL      optional, https://... activation server (empty = offline activation only)
#   The keys come from the environment or from a file OUTSIDE the repo: SK_RELEASE_KEYS_FILE=/path/snapkit-release-keys.env
#   with lines NAME=<hex> (only the five names above; public keys only - a file containing a private key is refused).
#   The compiler checks the same rules again (src/sk_build.h, #error / static_assert), and after the build every exe is
#   scanned (tools/sk_keyscan.py): a TEST public key or the TEST marker in any release exe deletes the outputs and fails.
#   OUT=<dir> picks the output folder (default out/).
set -e
cd "$(dirname "$0")"
OUT=${OUT:-out}
KIND=${1:-${SK_BUILD:-test}}
KEYNAMES="SK_RESET_PUBKEY SK_LICENSE_PUBKEY SK_ONLINE_PUBKEY SK_UPDATE_PUBKEY"
case "$KIND" in
test)
  for n in $KEYNAMES SK_RELEASE_KEYS_FILE; do
    eval v=\${$n:-}
    if [ -n "$v" ]; then echo "BUILD STOPPED: $n is set but this is a TEST build. Real keys go only into: ./build.sh release" >&2; exit 2; fi
  done
  BUILDDEF="-DSK_CI_TEST_KEYS"; KEYDEF=""
  [ -n "$SK_ONLINE_URL" ] && KEYDEF="-DSK_ONLINE_URL_STR=\"$SK_ONLINE_URL\""
  echo "NOTE: TEST build (TEST keys from tests/keys, test switches on, shows TEST BUILD) - never ship this build";;
release)
  if [ -n "$SK_RELEASE_KEYS_FILE" ]; then
    [ -f "$SK_RELEASE_KEYS_FILE" ] || { echo "BUILD STOPPED: SK_RELEASE_KEYS_FILE $SK_RELEASE_KEYS_FILE not found" >&2; exit 2; }
    kf=$(cd "$(dirname "$SK_RELEASE_KEYS_FILE")" && pwd -P)/$(basename "$SK_RELEASE_KEYS_FILE"); here=$(pwd -P)
    case "$kf" in "$here"/*) echo "BUILD STOPPED: the release keys file must be OUTSIDE the repository ($kf)" >&2; exit 2;; esac
    if grep -qiE 'PRIVATE|BEGIN .*KEY' "$SK_RELEASE_KEYS_FILE"; then echo "BUILD STOPPED: $SK_RELEASE_KEYS_FILE looks like it holds a PRIVATE key - public keys only" >&2; exit 2; fi
    while IFS='=' read -r k v; do
      k=$(echo "$k" | tr -d ' \r'); v=$(echo "$v" | tr -d ' "\r')
      case "$k" in ''|'#'*) continue;; SK_RESET_PUBKEY|SK_LICENSE_PUBKEY|SK_ONLINE_PUBKEY|SK_UPDATE_PUBKEY|SK_ONLINE_URL) eval "$k=\$v";;
        *) echo "BUILD STOPPED: unknown name '$k' in $SK_RELEASE_KEYS_FILE" >&2; exit 2;; esac
    done < "$SK_RELEASE_KEYS_FILE"
  fi
  TESTKEYS=$(sed -nE 's/^#define SK_TEST_[A-Z]+_PUBKEY_HEX +"([0-9a-fA-F]{128})".*/\1/p' src/sk_build.h | tr 'A-F' 'a-f')
  [ "$(echo "$TESTKEYS" | wc -l)" -eq 4 ] || { echo "BUILD STOPPED: cannot read the TEST keys from src/sk_build.h" >&2; exit 2; }
  bad=0; seen=""; KEYDEF=""
  for n in $KEYNAMES; do
    eval v=\${$n:-}; v=$(echo "$v" | tr 'A-F' 'a-f')
    if [ -z "$v" ]; then echo "RELEASE KEY MISSING: $n (the real public key is not supplied)" >&2; bad=1; continue; fi
    if ! echo "$v" | grep -qE '^[0-9a-f]{128}$'; then echo "RELEASE KEY INVALID: $n must be exactly 128 hex characters (got ${#v})" >&2; bad=1; continue; fi
    if echo "$TESTKEYS" | grep -qx "$v"; then echo "RELEASE KEY IS A TEST KEY: $n is one of the TEST keys from tests/keys" >&2; bad=1; continue; fi
    if echo "$seen" | grep -qx "$v"; then echo "RELEASE KEY REUSED: $n is the same as another key - every purpose needs its own key" >&2; bad=1; continue; fi
    seen="$seen
$v"
    case $n in SK_RESET_PUBKEY) d=SK_RESET_PUBKEY_HEX;; SK_LICENSE_PUBKEY) d=SK_LIC_MASTER_PUBKEY_HEX;; SK_ONLINE_PUBKEY) d=SK_ONLINE_PUBKEY_HEX;; SK_UPDATE_PUBKEY) d=SK_UPDATE_PUBKEY_HEX;; esac
    KEYDEF="$KEYDEF -D$d=\"$v\""
  done
  if [ -n "$SK_ONLINE_URL" ]; then
    case "$SK_ONLINE_URL" in https://*) KEYDEF="$KEYDEF -DSK_ONLINE_URL_STR=\"$SK_ONLINE_URL\"";; *) echo "RELEASE URL INVALID: SK_ONLINE_URL must start with https://" >&2; bad=1;; esac
  fi
  if [ $bad -ne 0 ]; then echo "BUILD STOPPED: release build refused - see above. Nothing was compiled. (How to supply the keys: build.sh header, tests/keys/README.md)" >&2; exit 2; fi
  BUILDDEF="-DSK_RELEASE"
  echo "RELEASE build: 4 real public keys checked (not TEST, all different)${SK_ONLINE_URL:+, server $SK_ONLINE_URL}";;
*) echo "usage: ./build.sh [test|release]" >&2; exit 2;;
esac
mkdir -p "$OUT"
CXXFLAGS="-std=c++17 -O2 -municode -static -s -Wall -D_WIN32_WINNT=0x0601 $BUILDDEF"
# zstd 1.5.7 (BSD, vendored unchanged in third_party/zstd): built per arch, single-threaded, no assembler (Win7 + mingw)
ZSRC="third_party/zstd/lib/common/*.c third_party/zstd/lib/compress/*.c third_party/zstd/lib/decompress/*.c"
# sec fix 7 (H5): "snapkit cert-clean" removes exactly the old SnapKit certificate from Windows trust stores; the
# thumbprint compiled into the engine must be the SHA-1 of cert/SnapKit.cer (the certificate older setups trusted)
CERT_SHA1=$(sha1sum cert/SnapKit.cer | cut -c1-40 | tr a-f A-F)
grep -q "SK_OLDCERT_THUMB = L\"$CERT_SHA1\"" src/snapkit.cpp || { echo "BUILD STOPPED: SK_OLDCERT_THUMB in src/snapkit.cpp is not the SHA-1 of cert/SnapKit.cer ($CERT_SHA1)" >&2; exit 2; }
if grep -rqiE 'certutil[^\r\n]*-addstore|Import-Certificate|CertAddEncodedCertificateToStore' scripts winpe src; then
  echo "BUILD STOPPED: something shipped adds a certificate to a Windows store (sec fix 7)" >&2; exit 2
fi
for t in x86_64:64 i686:32; do
  a=${t%%:*}; b=${t##*:}
  zd=zstd_obj$b; rm -rf $zd; mkdir -p $zd
  for c in $ZSRC; do $a-w64-mingw32-gcc -O2 -DZSTD_DISABLE_ASM -DXXH_NAMESPACE=ZSTD_ -D_WIN32_WINNT=0x0601 -c "$c" -o "$zd/$(basename "$c" .c).o" & done; wait
  $a-w64-mingw32-ar rcs libzstd$b.a $zd/*.o; rm -rf $zd
  (cd src && $a-w64-mingw32-windres snapkit.rc -O coff -o ../sk_res$b.o && $a-w64-mingw32-windres gui.rc -O coff -o ../gui_res$b.o && $a-w64-mingw32-windres bootgui.rc -O coff -o ../boot_res$b.o)
  # engine (CLI): VSS + volume bitmap + zstd (LZNT1 read-only) + AES-GCM/ECDSA/PBKDF2 (CNG) + NTFS reader
  $a-w64-mingw32-g++ $CXXFLAGS $KEYDEF -DXXH_NAMESPACE=ZSTD_ src/snapkit.cpp src/sk_crypto.cpp src/sk_ntfs.cpp src/sk_smart.cpp src/sk_pdf.cpp sk_res$b.o libzstd$b.a -o "$OUT/snapkit$b.exe" \
     -lole32 -loleaut32 -luuid -lbcrypt -lcrypt32 -lmpr -lwtsapi32 -lwinhttp -lws2_32 -lnetapi32
  # GUI (Win32): SnapKit.exe = 64-bit, SnapKit-x86.exe = 32-bit (not "SnapKit32": Windows names ignore case and snapkit32.exe is the engine)
  g=SnapKit; [ "$b" = 32 ] && g=SnapKit-x86
  $a-w64-mingw32-g++ $CXXFLAGS -mwindows src/gui.cpp gui_res$b.o -o "$OUT/$g.exe" -lcomctl32 -lshell32 -lole32 -luuid -lbcrypt
  # boot restore screen (WinPE / WinRE): kernel32 + user32 + gdi32 only, no common controls / .NET
  $a-w64-mingw32-g++ $CXXFLAGS -mwindows src/bootgui.cpp boot_res$b.o -o "$OUT/skboot$b.exe"
  rm -f sk_res$b.o gui_res$b.o boot_res$b.o libzstd$b.a
done
# self-repair (2026-12-24): both engines carry the build id + the hash of every other program file (window app, boot
# screens, scripts), so a sealed copy can be checked without any new key; then the engine's own build stamp (0.7
# anti-tamper, covers the table too). Sign AFTER this step (both hashes leave out the signature).
BUILDID=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
python3 tools/stamp_filetab.py "$BUILDID" "$OUT/snapkit64.exe" "$OUT/snapkit32.exe" -- \
  "SnapKit.exe=$OUT/SnapKit-x86.exe" "SnapKit-x64.exe=$OUT/SnapKit.exe" "skboot32.exe=$OUT/skboot32.exe" "skboot64.exe=$OUT/skboot64.exe" \
  "snapshot-now.cmd=scripts/snapshot-now.cmd" "schedule-daily.cmd=scripts/schedule-daily.cmd" "uninstall.cmd=scripts/uninstall.cmd" \
  "make-rescue-usb.cmd=scripts/make-rescue-usb.cmd" "restore-menu.cmd=winpe/restore-menu.cmd" "rescue.cmd=winpe/rescue.cmd" "restore-start.cmd=winpe/restore-start.cmd"
for b in 64 32; do python3 tools/stamp_selfhash.py "$OUT/snapkit$b.exe"; done
# vendor-only reset signing tool (never shipped to customers)
x86_64-w64-mingw32-g++ $CXXFLAGS tools/skreset/skreset.cpp src/sk_crypto.cpp -o "$OUT/skreset.exe" -lbcrypt -lcrypt32
# vendor / distributor licence tool (credit packs + activation keys; never shipped to customers, not in setup)
x86_64-w64-mingw32-g++ $CXXFLAGS tools/sklicense/sklicense.cpp src/sk_crypto.cpp -o "$OUT/sklicense.exe" -lbcrypt -lcrypt32
# One-file installer (32-bit, runs on 32 and 64-bit Windows); embeds the engines, the 32-bit GUI, the boot screens and the scripts
# sec fix 4: embed the engines / GUI / boot screens from THIS build's $OUT (setup.rc names ../out/; a release build into
# another folder must never pick up TEST binaries left in out/)
OUTABS=$(cd "$OUT" && pwd -P)
sed "s#\"\.\./out/#\"$OUTABS/#g" src/setup.rc > src/setup_build.rc
(cd src && i686-w64-mingw32-windres setup_build.rc -O coff -o ../setup_res.o); rm -f src/setup_build.rc
# sec fix 2: setup checks every unpacked file (SHA-256 from sk_crypto) and the owner of boot.wim next to it (netapi32);
# fix restore-image 2: secur32 = signed-in accounts (LsaEnumerateLogonSessions) for the image owner check
i686-w64-mingw32-g++ $CXXFLAGS src/setup.cpp src/sk_crypto.cpp setup_res.o -o "$OUT/SnapKitSetup.exe" -ladvapi32 -lbcrypt -lcrypt32 -lnetapi32 -lsecur32 -lcomdlg32 -lgdi32 -lole32 -luuid -lshell32
rm -f setup_res.o
# sec fix 4: a release exe must not carry a TEST key or the TEST marker; a test engine must carry the marker
if [ "$KIND" = release ]; then
  if ! python3 tools/sk_keyscan.py release "$OUT"/snapkit64.exe "$OUT"/snapkit32.exe "$OUT"/SnapKit.exe "$OUT"/SnapKit-x86.exe "$OUT"/skboot64.exe "$OUT"/skboot32.exe "$OUT"/SnapKitSetup.exe; then
    rm -f "$OUT"/*.exe; echo "BUILD STOPPED: release binaries failed the key scan and were deleted" >&2; exit 3
  fi
else
  python3 tools/sk_keyscan.py test "$OUT"/snapkit64.exe "$OUT"/SnapKit.exe "$OUT"/SnapKitSetup.exe
fi
ls -la "$OUT"
