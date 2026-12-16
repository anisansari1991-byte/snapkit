#!/bin/bash
# sec fix 4 (security audit 2026-12-15, H4): build-script checks, run on the Linux CI build job after the normal TEST build
# (out/). Developed by Anis Ansari - anis.ansari1991@gmail.com
#   1. ./build.sh release WITHOUT real keys fails before compiling (each missing key named) - also one key missing,
#      a TEST key, a reused key, a bad length, a keys file inside the repo, a keys file holding a private key
#   2. the compiler refuses on its own: -DSK_RELEASE without keys (#error), with a TEST key (static_assert),
#      both SK_RELEASE and SK_CI_TEST_KEYS (#error), neither (#error)
#   3. a real TEST build refuses a real key variable (it must say "release")
#   4. ./build.sh release with DUMMY non-test public keys (from a keys file outside the repo) succeeds into out-release/,
#      and no exe there carries a TEST key or the TEST BUILD marker
#   5. the TEST build in out/ reports the TEST BUILD marker
# Prints "PASS/FAIL <name>" lines and "Failures: X of N"; exit 1 when anything failed.
# The DUMMY keys below are NOT keys anyone holds: 128 hex characters that are not even points on the curve, so nothing can
# ever be signed for them. They only prove the build accepts four distinct non-test values.
cd "$(dirname "$0")/../.."
pass=0; fail=0
res() { if [ "$2" = 0 ]; then echo "==> PASS : $1"; pass=$((pass+1)); else echo "==> FAIL : $1  $3"; fail=$((fail+1)); fi; }
D1=$(printf 'd1%.0s' $(seq 64)); D2=$(printf 'd2%.0s' $(seq 64)); D3=$(printf 'd3%.0s' $(seq 64)); D4=$(printf 'd4%.0s' $(seq 64))
TRESET=$(sed -nE 's/^#define SK_TEST_RESET_PUBKEY_HEX +"([0-9a-f]{128})".*/\1/p' src/sk_build.h)
TLIC=$(sed -nE 's/^#define SK_TEST_LIC_PUBKEY_HEX +"([0-9a-f]{128})".*/\1/p' src/sk_build.h)
clean() { env -u SK_RESET_PUBKEY -u SK_LICENSE_PUBKEY -u SK_ONLINE_PUBKEY -u SK_UPDATE_PUBKEY -u SK_ONLINE_URL -u SK_RELEASE_KEYS_FILE -u SK_BUILD "$@"; }
# expect_refused <name> <grep pattern> -- env assignments...   (release build must stop with exit 2 and compile nothing)
expect_refused() {
  local name=$1 pat=$2; shift 2
  local o=/tmp/skrel-$$.log; rm -rf out-refused
  clean OUT=out-refused "$@" ./build.sh release > "$o" 2>&1; local rc=$?
  local made=0; ls out-refused/*.exe >/dev/null 2>&1 && made=1
  if [ $rc -eq 2 ] && [ $made -eq 0 ] && grep -qE "$pat" "$o"; then res "$name" 0; else res "$name" 1 "(exit $rc, exes made=$made)"; sed 's/^/    | /' "$o" | tail -8; fi
  rm -rf out-refused "$o"
}
# ---- 1. build.sh refuses
expect_refused 'release build WITHOUT real keys fails (all 4 named, nothing compiled)' 'RELEASE KEY MISSING: SK_UPDATE_PUBKEY'
o=$(clean OUT=out-refused ./build.sh release 2>&1); n=$(echo "$o" | grep -c 'RELEASE KEY MISSING'); rm -rf out-refused
res 'release build without keys names every missing key (reset, licence, online, update)' $([ "$n" -eq 4 ] && echo 0 || echo 1) "(named $n)"
expect_refused 'release build with one key missing (update) fails' 'RELEASE KEY MISSING: SK_UPDATE_PUBKEY' SK_RESET_PUBKEY=$D1 SK_LICENSE_PUBKEY=$D2 SK_ONLINE_PUBKEY=$D3
expect_refused 'release build with the TEST reset key fails' 'RELEASE KEY IS A TEST KEY: SK_RESET_PUBKEY' SK_RESET_PUBKEY=$TRESET SK_LICENSE_PUBKEY=$D2 SK_ONLINE_PUBKEY=$D3 SK_UPDATE_PUBKEY=$D4
expect_refused 'release build with the TEST licence key (upper case) fails' 'RELEASE KEY IS A TEST KEY: SK_LICENSE_PUBKEY' SK_RESET_PUBKEY=$D1 SK_LICENSE_PUBKEY=$(echo $TLIC | tr a-f A-F) SK_ONLINE_PUBKEY=$D3 SK_UPDATE_PUBKEY=$D4
expect_refused 'release build with one key used twice fails' 'RELEASE KEY REUSED: SK_UPDATE_PUBKEY' SK_RESET_PUBKEY=$D1 SK_LICENSE_PUBKEY=$D2 SK_ONLINE_PUBKEY=$D3 SK_UPDATE_PUBKEY=$D3
expect_refused 'release build with a short key fails' 'RELEASE KEY INVALID: SK_ONLINE_PUBKEY' SK_RESET_PUBKEY=$D1 SK_LICENSE_PUBKEY=$D2 SK_ONLINE_PUBKEY=abcd SK_UPDATE_PUBKEY=$D4
expect_refused 'release build with an http:// server address fails' 'RELEASE URL INVALID' SK_RESET_PUBKEY=$D1 SK_LICENSE_PUBKEY=$D2 SK_ONLINE_PUBKEY=$D3 SK_UPDATE_PUBKEY=$D4 SK_ONLINE_URL=http://x.example
printf 'SK_RESET_PUBKEY=%s\nSK_LICENSE_PUBKEY=%s\nSK_ONLINE_PUBKEY=%s\nSK_UPDATE_PUBKEY=%s\n' $D1 $D2 $D3 $D4 > tests/build/in-repo-keys.env
expect_refused 'release keys file INSIDE the repo is refused' 'must be OUTSIDE the repository' SK_RELEASE_KEYS_FILE=tests/build/in-repo-keys.env
rm -f tests/build/in-repo-keys.env
KD=$(mktemp -d); printf 'SKRESET-P256-PRIVATE\nSK_RESET_PUBKEY=%s\n' $D1 > "$KD/priv.env"
expect_refused 'release keys file holding a PRIVATE key is refused' 'looks like it holds a PRIVATE key' SK_RELEASE_KEYS_FILE=$KD/priv.env
# ---- 2. the compiler refuses on its own (a build that goes around build.sh)
cc() { echo '#include "sk_pubkey.h"
#include "sk_lic_pub.h"
int main(){return 0;}' > /tmp/skk-$$.cpp; x86_64-w64-mingw32-g++ -std=c++17 -fsyntax-only -Isrc "$@" /tmp/skk-$$.cpp > /tmp/skk-$$.log 2>&1; local rc=$?; rm -f /tmp/skk-$$.cpp; return $rc; }
cce() { local name=$1 pat=$2; shift 2; cc "$@"; local rc=$?; if [ $rc -ne 0 ] && grep -qE "$pat" /tmp/skk-$$.log; then res "$name" 0; else res "$name" 1 "(rc $rc)"; tail -4 /tmp/skk-$$.log | sed 's/^/    | /'; fi; }
KDEF() { echo "-DSK_RESET_PUBKEY_HEX=\"$1\" -DSK_LIC_MASTER_PUBKEY_HEX=\"$2\" -DSK_ONLINE_PUBKEY_HEX=\"$3\" -DSK_UPDATE_PUBKEY_HEX=\"$4\""; }
cce 'compiler: -DSK_RELEASE without keys stops (#error reset key missing)' 'real reset public key is missing' -DSK_RELEASE
cce 'compiler: -DSK_RELEASE with a TEST key stops (static_assert)' 'is a TEST key' -DSK_RELEASE $(KDEF $TRESET $D2 $D3 $D4)
cce 'compiler: -DSK_RELEASE with a short key stops (static_assert)' 'exactly 128 hex' -DSK_RELEASE $(KDEF $D1 abc $D3 $D4)
cce 'compiler: SK_RELEASE + SK_CI_TEST_KEYS together stops' 'must never contain the TEST keys' -DSK_RELEASE -DSK_CI_TEST_KEYS
cce 'compiler: neither build kind given stops' 'choose the build kind'
cc -DSK_RELEASE $(KDEF $D1 $D2 $D3 $D4); res 'compiler: -DSK_RELEASE with 4 dummy non-test keys compiles' $? ; rm -f /tmp/skk-$$.log
# ---- 3. a TEST build refuses a real key variable
o=$(clean SK_RESET_PUBKEY=$D1 OUT=out-refused ./build.sh 2>&1); rc=$?; rm -rf out-refused
res 'TEST build with a real key variable set stops (points to ./build.sh release)' $([ $rc -eq 2 ] && echo "$o" | grep -q 'build.sh release' && echo 0 || echo 1) "(exit $rc)"
# ---- 4. release build with dummy keys (keys file outside the repo) succeeds
printf '# SnapKit release public keys (DUMMY for CI)\nSK_RESET_PUBKEY=%s\nSK_LICENSE_PUBKEY=%s\nSK_ONLINE_PUBKEY="%s"\nSK_UPDATE_PUBKEY = %s\n' $D1 $D2 $D3 $D4 > "$KD/keys.env"
rm -rf out-release
clean OUT=out-release SK_RELEASE_KEYS_FILE="$KD/keys.env" ./build.sh release > /tmp/skrel-ok.log 2>&1; rc=$?
tail -14 /tmp/skrel-ok.log | sed 's/^/    | /'
n=$(ls out-release/*.exe 2>/dev/null | wc -l)
res 'release build with 4 dummy non-test public keys succeeds (all exes made)' $([ $rc -eq 0 ] && [ "$n" -ge 9 ] && echo 0 || echo 1) "(exit $rc, $n exes)"
grep -q 'release key scan: 7 file(s), 0 problem(s)' /tmp/skrel-ok.log; res 'release exes carry no TEST key / TEST marker (build-time scan)' $?
python3 tools/sk_keyscan.py release out-release/snapkit64.exe out-release/snapkit32.exe out-release/SnapKit.exe out-release/SnapKit-x86.exe out-release/skboot64.exe out-release/skboot32.exe out-release/SnapKitSetup.exe >/dev/null
res 'release exes re-scanned: no TEST key, no TEST BUILD marker' $?
grep -aq "$D1" out-release/snapkit64.exe && grep -aq "$D2" out-release/snapkit64.exe && grep -aq "$D3" out-release/snapkit64.exe && grep -aq "$D4" out-release/snapkit64.exe
res 'release engine carries the 4 supplied public keys' $?
cmp -s <(python3 - <<'PY'
import re
d=open('out-release/SnapKitSetup.exe','rb').read(); e=open('out-release/snapkit64.exe','rb').read()
print(e in d)
PY
) <(echo True); res 'release setup embeds the release engine from out-release (not out/)' $?
rm -rf "$KD"
# ---- 5. the TEST build reports TEST
python3 tools/sk_keyscan.py test out/snapkit64.exe out/snapkit32.exe out/SnapKit.exe out/SnapKit-x86.exe out/skboot64.exe out/skboot32.exe out/SnapKitSetup.exe >/dev/null
res 'TEST build exes carry the TEST BUILD marker (engine, GUI, boot screen, setup)' $?
grep -aq "$TRESET" out/snapkit64.exe; res 'TEST engine carries the TEST reset key (CI tests can sign codes)' $?
echo "Failures: $fail of $((pass+fail))"
[ $fail -eq 0 ]
