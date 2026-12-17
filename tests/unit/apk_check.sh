#!/bin/bash
# 0.7 F3 Linux checks for the Android licence code (CI android job): skcore-cli selftest + keys made by the phone code
# read by the real engine format code (sk_lic.h) and verified with OpenSSL. Prints PASS/FAIL lines and "Failures: X of N".
# usage: tests/unit/apk_check.sh <skcore-cli.jar>        Developed by Anis Ansari (anis.ansari1991@gmail.com).
set -u
cd "$(dirname "$0")/../.."
JAR=$1; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
n=0; f=0
res() { n=$((n+1)); if [ "$1" = 0 ]; then echo "PASS  $2"; else f=$((f+1)); echo "==> FAIL  $2 ${3:-}"; fi; }
java -jar "$JAR" selftest > "$T/self.txt"; rc=$?
cat "$T/self.txt"
res $rc "skcore-cli selftest ($(grep -o 'Failures: .*' "$T/self.txt"))"
g++ -std=c++17 -O1 -Wall -Wno-deprecated-declarations tests/unit/lic_java_check.cpp src/sk_crypto.cpp -lcrypto -o "$T/chk" 2>"$T/cc.txt"
res $? "C++ checker (src/sk_lic.h + OpenSSL) builds" "$(head -5 "$T/cc.txt")"
CLI="java -jar $JAR"
MPUB=$(sed -nE 's/.*define SK_TEST_LIC_PUBKEY_HEX +"([0-9a-f]{128})".*/\1/p' src/sk_build.h)
$CLI master-setup --phone "$T/m" --pin 246810 --import tests/keys/test-license-master-private.txt > "$T/o" 2>&1
grep -q "PUBLIC KEY: $MPUB" "$T/o"; res $? "master app code: TEST master key imported, public key = engine's TEST key"
$CLI dist-setup --phone "$T/d" --pin 135790 --android-id ci-phone-1 > /dev/null 2>&1
PREQ=$($CLI dist-request --phone "$T/d" --pin 135790)
PACK=$($CLI master-pack --phone "$T/m" --pin 246810 --preq "$PREQ" --dist 21 --quota 2 --first 400000 | grep '^SKPACK1-')
$CLI dist-import --phone "$T/d" --pin 135790 --pack "$PACK" > "$T/o" 2>&1
grep -q "added 2 keys, serials 400000-400001, distributor 21" "$T/o"; res $? "distributor code: pack for 2 keys added" "$(cat "$T/o")"
mkreq() { python3 - "$1" <<'PY'
import sys, hashlib, base64
s = int(sys.argv[1]); b = bytes([2]) + bytes((s * 7 + i) & 255 for i in range(8)) + bytes((s + i) & 255 for i in range(4))
b += hashlib.sha256(b).digest()[:2]
t = base64.b32encode(b).decode().rstrip('='); print('-'.join(t[i:i+5] for i in range(0, len(t), 5)))
PY
}
R1=$(mkreq 1); R2=$(mkreq 2); R3=$(mkreq 3)
K1=$($CLI dist-key --phone "$T/d" --pin 135790 --request "$R1" | grep '^SK1-')
K2=$($CLI dist-key --phone "$T/d" --pin 135790 --request "$R2" --edition home --expires 2027-06-30 | grep '^SK1-')
$CLI dist-key --phone "$T/d" --pin 135790 --request "$R3" > "$T/o" 2>&1; rc=$?
res $([ $rc = 10 ] && echo 0 || echo 1) "distributor code: 3rd key refused, quota 2 used up (exit 10)" "$(cat "$T/o")"
O1=$("$T/chk" "$MPUB" "$K1" "$R1"); O2=$("$T/chk" "$MPUB" "$K2" "$R2")
res $([ "$O1" = "OK distributor 21 serial 400000 edition Pro expiry 0" ] && echo 0 || echo 1) "engine format code + OpenSSL accept phone key 1 (distributor 21, serial 400000, Pro)" "$O1"
res $([ "$O2" = "OK distributor 21 serial 400001 edition Home expiry 545" ] && echo 0 || echo 1) "engine format code + OpenSSL accept phone key 2 (serial 400001, Home, ends 2027-06-30)" "$O2"
O3=$("$T/chk" "$MPUB" "$K1" "$R2")
res $([ "$O3" = "BAD other PC" ] && echo 0 || echo 1) "phone key 1 refused for another PC's request code" "$O3"
BADK=$(python3 -c "
import sys;k=sys.argv[1];i=len(k)-10
while k[i]=='-': i-=1
print(k[:i]+('A' if k[i]!='A' else 'B')+k[i+1:])" "$K1")
O4=$("$T/chk" "$MPUB" "$BADK" "$R1")
res $([ "$O4" = "BAD key signature (pack key)" ] && echo 0 || echo 1) "phone key with one changed character refused" "$O4"
MK=$($CLI master-key --phone "$T/m" --pin 246810 --request "$R3" --edition business | grep '^SK1-')
O5=$("$T/chk" "$MPUB" "$MK" "$R3")
res $([ "$O5" = "OK distributor 1 serial 1 edition Business expiry 0" ] && echo 0 || echo 1) "master app code: own key accepted (distributor 1, serial 1, Business)" "$O5"
echo "Failures: $f of $n"
[ $f = 0 ]
