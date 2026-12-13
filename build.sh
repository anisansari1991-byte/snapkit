#!/bin/sh
# SnapKit build - Developed by Anis Ansari - anis.ansari1991@gmail.com
# Cross-build on Linux with free tools:  sudo apt install g++-mingw-w64
# (On Windows the same g++ lines work in free MSYS2 / mingw-w64.)
# Output goes to out/ (git-ignored). CI builds from source and throws the binaries away; nothing is signed here.
#   SK_RESET_PUBKEY=<128 hex chars>  build with the REAL password-reset public key (default: TEST key, see tests/keys)
set -e
cd "$(dirname "$0")"
OUT=${OUT:-out}; mkdir -p "$OUT"
CXXFLAGS="-std=c++17 -O2 -municode -static -s -Wall -D_WIN32_WINNT=0x0601"
KEYDEF=""
[ -n "$SK_RESET_PUBKEY" ] && KEYDEF="-DSK_RESET_PUBKEY_HEX=\"$SK_RESET_PUBKEY\""
for t in x86_64:64 i686:32; do
  a=${t%%:*}; b=${t##*:}
  (cd src && $a-w64-mingw32-windres snapkit.rc -O coff -o ../sk_res$b.o && $a-w64-mingw32-windres gui.rc -O coff -o ../gui_res$b.o)
  # engine (CLI): VSS + volume bitmap + LZNT1 + AES-GCM/ECDSA/PBKDF2 (CNG) + NTFS reader
  $a-w64-mingw32-g++ $CXXFLAGS $KEYDEF src/snapkit.cpp src/sk_crypto.cpp src/sk_ntfs.cpp sk_res$b.o -o "$OUT/snapkit$b.exe" \
     -lole32 -loleaut32 -luuid -lbcrypt -lcrypt32
  # GUI (Win32): SnapKit.exe = 64-bit, SnapKit-x86.exe = 32-bit (not "SnapKit32": Windows names ignore case and snapkit32.exe is the engine)
  g=SnapKit; [ "$b" = 32 ] && g=SnapKit-x86
  $a-w64-mingw32-g++ $CXXFLAGS -mwindows src/gui.cpp gui_res$b.o -o "$OUT/$g.exe" -lcomctl32 -lshell32 -lole32 -luuid
  rm -f sk_res$b.o gui_res$b.o
done
# vendor-only reset signing tool (never shipped to customers)
x86_64-w64-mingw32-g++ $CXXFLAGS tools/skreset/skreset.cpp src/sk_crypto.cpp -o "$OUT/skreset.exe" -lbcrypt -lcrypt32
# One-file installer (32-bit, runs on 32 and 64-bit Windows); embeds the engines, the 32-bit GUI and the scripts
(cd src && i686-w64-mingw32-windres setup.rc -O coff -o ../setup_res.o)
i686-w64-mingw32-g++ $CXXFLAGS src/setup.cpp setup_res.o -o "$OUT/SnapKitSetup.exe" -ladvapi32
rm -f setup_res.o
ls -la "$OUT"
