#!/bin/bash
# sec fix 8 (H7): Linux unit test of the NTFS reader (CI build job, no Windows minutes). Developed by Anis Ansari -
# anis.ansari1991@gmail.com. Builds tests/unit/ntfs_harness.cpp + src/sk_ntfs.cpp with AddressSanitizer + UBSan
# (any out-of-bounds read, overflow or undefined shift aborts the run) and checks:
#   - safeName table; the normal image (tests/fixtures/ntfs/base.img.gz) still opens, every file reads with the right bytes
#   - the hostile-name image: every bad name is flagged unsafe, the good files next to them are safe
#   - every crafted structure from tests/unit/ntfs_mut.py: "openfail" cases refused at open, "walk" cases end normally
#   - 400 random MFT corruptions (fixed seeds): no crash, no hang
set -u
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0; pass=0
ok()  { pass=$((pass+1)); echo "PASS $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }
g++ -std=c++17 -O1 -g -Wall -fsanitize=address,undefined -fno-sanitize-recover=all ntfs_harness.cpp ../../src/sk_ntfs.cpp -o "$T/nh" || { echo "FAIL build"; exit 1; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=0 UBSAN_OPTIONS=print_stacktrace=1
gunzip -c ../fixtures/ntfs/base.img.gz > "$T/base.img"; gunzip -c ../fixtures/ntfs/names.img.gz > "$T/names.img"
run() { timeout 60 "$T/nh" "$@" 2>&1; }
sum() { python3 -c "
import sys
s=0
for b in bytes(eval(sys.argv[1])): s=(s*31+b)&((1<<64)-1)
print(s)" "$1"; }   # checksum of the expected bytes (python expression), same formula as the harness

out=$(run safename); [ $? -eq 0 ] && echo "$out" | grep -q "0 wrong" && ok "safeName table" || bad "safeName table: $out"

out=$(run walk "$T/base.img"); rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "^OK dirs=13 files=47 unsafe=0 readerr=0 bytes=700501 depth=8$" && ok "normal image: whole tree reads ($out)" || bad "normal image walk rc=$rc: $out"
exp=$(sum "((i*7+3)&255 for i in range(300000))")
out=$(run cat "$T/base.img" 'Users\anis\Documents\Reports\big.bin'); [ "$out" = "CAT size=300000 sum=$exp" ] && ok "non-resident file bytes" || bad "big.bin: $out (want $exp)"
exp=$(sum "((i*13+1)&255 for i in range(200000))")
out=$(run cat "$T/base.img" 'data\frag.bin');  [ "$out" = "CAT size=200000 sum=$exp" ] && ok "fragmented file bytes" || bad "frag.bin: $out (want $exp)"
out=$(run cat "$T/base.img" 'data\frag2.bin'); [ "$out" = "CAT size=200000 sum=$exp" ] && ok "fragmented file 2 bytes" || bad "frag2.bin: $out"
exp=$(sum "b'hello from the snapshot\r\n'")
out=$(run cat "$T/base.img" 'users/ANIS/documents/hello.txt'); [ "$out" = "CAT size=25 sum=$exp" ] && ok "resident file bytes (case-insensitive path)" || bad "hello.txt: $out"
out=$(run cat "$T/base.img" 'Users\anis\..\anis\Documents\hello.txt'); echo "$out" | grep -q "CAT-FAIL '..' is not allowed" && ok "lookup refuses '..'" || bad "lookup ..: $out"

out=$(run names "$T/names.img"); rc=$?
nu=$(echo "$out" | grep -c '^UNSAFE'); ns=$(echo "$out" | grep -c '^SAFE')
[ $rc -eq 0 ] && [ "$nu" -eq 18 ] && ok "hostile names: 18 flagged unsafe" || bad "hostile names unsafe=$nu rc=$rc"
for p in '\good.txt' '\folder\inner.txt' '\Users\anis\Documents\doc.txt'; do
  echo "$out" | grep -qxF "SAFE $p" && ok "good file next to bad names is safe: $p" || bad "good file not listed safe: $p"
done
for w in '\..\..\Windows\x' '\C:\x' '\name:stream' '\CON' '\con.txt' '\LPT1' '\NUL .txt' '\trail.' '\space ' '\x*y' '\q?' '\COM1.log' \
         '\folder\a\b' '\..\evil' '\..' '\.' '\Users\anis\Documents\..\..\..\Windows\planted.dll' '\line%000Abreak'; do
  echo "$out" | grep '^UNSAFE' | grep -qF "| $w" && ok "unsafe: $w" || bad "not flagged unsafe: $w"
done

while read -r c e; do
  python3 ntfs_mut.py make "$T/base.img" "$T/c.img" "$c" || { bad "mutator $c"; continue; }
  out=$(run walk "$T/c.img"); rc=$?
  last=$(echo "$out" | tail -1)
  if [ $rc -ne 0 ] || echo "$out" | grep -q "runtime error\|AddressSanitizer\|LOOP\|MISMATCH\|DEPTH-LIMIT"; then bad "crafted $c: rc=$rc $(echo "$out" | grep -m1 'runtime error\|ERROR\|LOOP\|MISMATCH\|DEPTH')"; continue; fi
  case "$e" in
    openfail) echo "$last" | grep -q '^OPEN-FAIL' && ok "crafted $c refused: ${last#OPEN-FAIL }" || bad "crafted $c not refused: $last";;
    walk)     echo "$last" | grep -qE '^(OK|OPEN-FAIL)' && ok "crafted $c handled: $last" || bad "crafted $c: $last";;
  esac
done < <(python3 ntfs_mut.py list)

fz=0
for s in $(seq 1 300); do
  python3 ntfs_mut.py fuzz "$T/base.img" "$T/f.img" "$s"
  out=$(run walk "$T/f.img"); rc=$?
  if [ $rc -ne 0 ] || echo "$out" | grep -q "runtime error\|AddressSanitizer\|LOOP\|MISMATCH"; then fz=$((fz+1)); echo "  fuzz seed $s: rc=$rc $(echo "$out" | grep -m1 'runtime error\|ERROR\|LOOP\|MISMATCH')"; fi
done
for s in $(seq 1001 1100); do
  python3 ntfs_mut.py fuzz "$T/names.img" "$T/f.img" "$s"
  out=$(run walk "$T/f.img"); rc=$?
  if [ $rc -ne 0 ] || echo "$out" | grep -q "runtime error\|AddressSanitizer\|LOOP\|MISMATCH"; then fz=$((fz+1)); echo "  fuzz seed $s: rc=$rc"; fi
done
[ $fz -eq 0 ] && ok "400 random MFT corruptions: no crash, no hang" || bad "$fz random corruptions crashed / hung"

echo "NTFS reader unit test: $pass passed, $fail failed"
[ $fail -eq 0 ]
