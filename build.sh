#!/bin/sh
# SnapKit build - Developed by Anis Ansari - anis.ansari1991@gmail.com
# Cross-build on Linux with free tools:  sudo apt install g++-mingw-w64
# (On Windows the same g++ lines work in free MSYS2 / mingw-w64.)
# Output goes to out/ (git-ignored). CI builds from source and throws the binaries away; nothing is signed here.
#   SK_RESET_PUBKEY=<128 hex chars>  build with the REAL password-reset public key (default: TEST key, see tests/keys)
#   SK_LICENSE_PUBKEY=<128 hex chars> build with the REAL licence MASTER public key (default: TEST key = test-only switches on)
#   SK_ONLINE_PUBKEY / SK_UPDATE_PUBKEY=<128 hex>, SK_ONLINE_URL=https://...  0.7 F2 online activation + update (default: TEST keys, no server)
set -e
cd "$(dirname "$0")"
OUT=${OUT:-out}; mkdir -p "$OUT"
CXXFLAGS="-std=c++17 -O2 -municode -static -s -Wall -D_WIN32_WINNT=0x0601"
KEYDEF=""
[ -n "$SK_RESET_PUBKEY" ] && KEYDEF="-DSK_RESET_PUBKEY_HEX=\"$SK_RESET_PUBKEY\""
[ -n "$SK_LICENSE_PUBKEY" ] && KEYDEF="$KEYDEF -DSK_LIC_MASTER_PUBKEY_HEX=\"$SK_LICENSE_PUBKEY\""
[ -z "$SK_LICENSE_PUBKEY" ] && echo "NOTE: TEST licence master key (CI build) - never ship this build"
# 0.7 F2: online activation server answers key, update manifest key, server address (defaults: TEST keys, no server)
[ -n "$SK_ONLINE_PUBKEY" ] && KEYDEF="$KEYDEF -DSK_ONLINE_PUBKEY_HEX=\"$SK_ONLINE_PUBKEY\""
[ -n "$SK_UPDATE_PUBKEY" ] && KEYDEF="$KEYDEF -DSK_UPDATE_PUBKEY_HEX=\"$SK_UPDATE_PUBKEY\""
[ -n "$SK_ONLINE_URL" ] && KEYDEF="$KEYDEF -DSK_ONLINE_URL_STR=\"$SK_ONLINE_URL\""
# zstd 1.5.7 (BSD, vendored unchanged in third_party/zstd): built per arch, single-threaded, no assembler (Win7 + mingw)
ZSRC="third_party/zstd/lib/common/*.c third_party/zstd/lib/compress/*.c third_party/zstd/lib/decompress/*.c"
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
  $a-w64-mingw32-g++ $CXXFLAGS -mwindows src/gui.cpp gui_res$b.o -o "$OUT/$g.exe" -lcomctl32 -lshell32 -lole32 -luuid
  # boot restore screen (WinPE / WinRE): kernel32 + user32 + gdi32 only, no common controls / .NET
  $a-w64-mingw32-g++ $CXXFLAGS -mwindows src/bootgui.cpp boot_res$b.o -o "$OUT/skboot$b.exe"
  rm -f sk_res$b.o gui_res$b.o boot_res$b.o libzstd$b.a
  # 0.7 anti-tamper: stamp the engine's own SHA-256 (checked at run time; sign AFTER this step)
  python3 tools/stamp_selfhash.py "$OUT/snapkit$b.exe"
done
# vendor-only reset signing tool (never shipped to customers)
x86_64-w64-mingw32-g++ $CXXFLAGS tools/skreset/skreset.cpp src/sk_crypto.cpp -o "$OUT/skreset.exe" -lbcrypt -lcrypt32
# vendor / distributor licence tool (credit packs + activation keys; never shipped to customers, not in setup)
x86_64-w64-mingw32-g++ $CXXFLAGS tools/sklicense/sklicense.cpp src/sk_crypto.cpp -o "$OUT/sklicense.exe" -lbcrypt -lcrypt32
# One-file installer (32-bit, runs on 32 and 64-bit Windows); embeds the engines, the 32-bit GUI, the boot screens and the scripts
(cd src && i686-w64-mingw32-windres setup.rc -O coff -o ../setup_res.o)
# sec fix 2: setup checks every unpacked file (SHA-256 from sk_crypto) and the owner of boot.wim next to it (netapi32)
i686-w64-mingw32-g++ $CXXFLAGS src/setup.cpp src/sk_crypto.cpp setup_res.o -o "$OUT/SnapKitSetup.exe" -ladvapi32 -lbcrypt -lcrypt32 -lnetapi32
rm -f setup_res.o
ls -la "$OUT"
