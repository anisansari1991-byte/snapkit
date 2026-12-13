#!/bin/sh
# Cross-build on Linux (free): sudo apt install g++-mingw-w64 osslsigncode
# On Windows you can also build with free MSYS2/mingw-w64 using the same g++ line.
set -e
cd "$(dirname "$0")"; mkdir -p bin
for t in x86_64:64 i686:32; do
  a=${t%%:*}; b=${t##*:}
  (cd src && $a-w64-mingw32-windres snapkit.rc -O coff -o ../sk_res$b.o)
  $a-w64-mingw32-g++ -std=c++17 -O2 -municode -static -s -Wall -D_WIN32_WINNT=0x0601 \
     src/snapkit.cpp sk_res$b.o -o bin/snapkit$b.exe -lole32 -loleaut32 -luuid
  rm -f sk_res$b.o
done
# One-file installer (32-bit, runs on 32 and 64-bit Windows)
(cd src && i686-w64-mingw32-windres setup.rc -O coff -o ../setup_res.o)
i686-w64-mingw32-g++ -std=c++17 -O2 -municode -static -s -Wall -D_WIN32_WINNT=0x0601 src/setup.cpp setup_res.o -o bin/SnapKitSetup.exe -ladvapi32
rm -f setup_res.o
# NOTE: sign snapkit32/64 BEFORE building setup so the embedded copies are signed.
# Optional signing:  SIGN_PFX=cert/SnapKit.pfx SIGN_PASS=... ./build.sh
if [ -n "$SIGN_PFX" ]; then
  for f in bin/snapkit32.exe bin/snapkit64.exe bin/SnapKitSetup.exe; do
    osslsigncode sign -pkcs12 "$SIGN_PFX" -pass "$SIGN_PASS" -n "SnapKit" -h sha256 \
      -t http://timestamp.digicert.com -in "$f" -out "$f.signed" && mv "$f.signed" "$f"
  done
fi
echo built: bin/snapkit32.exe bin/snapkit64.exe bin/SnapKitSetup.exe
