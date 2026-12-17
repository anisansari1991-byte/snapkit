#!/bin/bash
# 0.7 F3: checks the two built APKs (CI android job): package / minSdk 21 / targetSdk 34 / label, signature verifies
# (v1 + v2 schemes for Android 5+), classes.dex holds no private key material (TEST master private scalar, hex or raw) and
# no test-only classes, the Key Maker carries the master PUBLIC key it was built with. Prints "Failures: X of N".
# usage: tests/unit/apk_inspect.sh <dir with the APKs> <build-tools dir>     Developed by Anis Ansari (anis.ansari1991@gmail.com).
set -u
cd "$(dirname "$0")/../.."
D=$1; BT=$2; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
n=0; f=0
res() { n=$((n+1)); if [ "$1" = 0 ]; then echo "PASS  $2"; else f=$((f+1)); echo "==> FAIL  $2 ${3:-}"; fi; }
DPRIV=$(sed -n 4p tests/keys/test-license-master-private.txt | tr -d '\r\n')
MPUB=$(sed -nE 's/.*define SK_TEST_LIC_PUBKEY_HEX +"([0-9a-f]{128})".*/\1/p' src/sk_build.h)
for app in Master:com.snapkit.master KeyMaker:com.snapkit.keygen; do
    name=${app%%:*}; pkg=${app#*:}
    apk=$(ls "$(cd "$D" && pwd)"/SnapKit-$name-*.apk 2>/dev/null | head -1)
    [ -n "$apk" ]; res $? "$name APK built ($(basename "${apk:-none}"), $(stat -c %s "${apk:-/dev/null}") bytes)"
    [ -n "$apk" ] || continue
    "$BT/aapt2" dump badging "$apk" > "$T/b.txt" 2>&1
    grep -q "package: name='$pkg' versionCode='7' versionName='0.7'" "$T/b.txt" && grep -qE "^(min)?[sS]dkVersion:'21'" "$T/b.txt" && grep -q "targetSdkVersion:'34'" "$T/b.txt" \
        && grep -q "launchable-activity: name='$pkg.MainActivity'" "$T/b.txt" && ! grep -q "uses-permission" "$T/b.txt"
    res $? "$name: package $pkg 0.7, minSdk 21, targetSdk 34, launcher activity, no permissions" "$(grep -iE "sdkVersion|launchable|uses-permission" "$T/b.txt" | head -6 | tr '\n' ' ')"
    "$BT/apksigner" verify --verbose --min-sdk-version 21 "$apk" > "$T/v.txt" 2>&1 && grep -q "v1 scheme (JAR signing): true" "$T/v.txt" && grep -q "v2 scheme (APK Signature Scheme v2): true" "$T/v.txt"
    res $? "$name: signature verifies (v1 + v2, Android 5 and newer)" "$(head -6 "$T/v.txt" | tr '\n' ' ')"
    rm -rf "$T/x"; mkdir "$T/x"; (cd "$T/x" && unzip -q "$apk" classes.dex)
    python3 - "$T/x/classes.dex" "$DPRIV" > "$T/k.txt" <<'PY'
import sys
b = open(sys.argv[1], 'rb').read(); d = sys.argv[2]
bad = d.encode() in b or d.upper().encode() in b or bytes.fromhex(d) in b or b'com/snapkit/tool' in b or b'SelfTest' in b
print('LEAK' if bad else 'CLEAN')
PY
    grep -q CLEAN "$T/k.txt"; res $? "$name: no private key material and no test classes in classes.dex"
    if [ $name = KeyMaker ]; then grep -qa "$MPUB" "$T/x/classes.dex"; res $? "KeyMaker: carries the master PUBLIC key it accepts packs from (TEST key in CI)"; fi
done
echo "Failures: $f of $n"
[ $f = 0 ]
