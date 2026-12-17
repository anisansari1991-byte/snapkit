#!/bin/bash
# CI test selection (saves GitHub Actions minutes). Prints "full=0|1" and "only=<names>" for $GITHUB_OUTPUT.
# Rules (push):
#   [full] in any pushed commit message         -> whole suite
#   [test:a,b] tag                              -> those tests (t05b_a / t05c_a / t06_a ... names)
#   "0.5b|0.5c|0.6 feature N[ fix|test fix]: "  -> that feature's test file
#   "sec fix N: " (security fixes)              -> tests/tsecN_*.ps1
#                                                  sec fix 4 (H4 release key check) -> tsec4_keys: also the Linux build-script
#                                                  check tests/build/release-key-check.sh + dummy-key release build (workflow)
#                                                  sec fix 5 (H2 sealed snapshot header + index) -> tsec5_hdrauth
#                                                  (old-format test files t05b_zstd / t05c_delta changed with it in an
#                                                  earlier commit of the same push, so they are not selected)
#                                                  sec fix 6 (H6 parser bounds, crafted .ski files) -> tsec6_bounds; the same
#                                                  head commit also changes tsec5_hdrauth.ps1 (third PC key), so the
#                                                  changed-test rule below adds sec5_hdrauth -> build + smoke + sec6 + sec5
#                                                  sec fix 7 (H5 certificate trust) -> tsec7_cert + t07_online (update
#                                                  signature checks still work; /update now also runs cert-clean)
#                                                  sec fix 8 (H7 + M4 NTFS reader bounds + safe names / no writes through
#                                                  links) -> tsec8_ntfs (normal extract / restore-deleted / data shift checks
#                                                  are inside it; the core extract tests need the core sections, not run).
#                                                  The Linux NTFS reader unit test (tests/unit/ntfs_test.sh, ASan + UBSan,
#                                                  crafted + fuzzed images) runs in the build job on every push.
#                                                  sec fix 9 (SnapKitSetup /update refreshes the restore image) ->
#                                                  tsec9_update_image only (real install + old-style image + failure
#                                                  injection + refresh; t07_online / tsec7_cert also run /update but are
#                                                  not selected: test folder without boot entry / tiny image).
#                                                  sec fix 10 (GUI "Trust this backup drive" = store-register) ->
#                                                  tfix_storereg_gui (selftest sec10 lines + GUI hook on a folder store).
#                                                  sec fix 11 (WinRE fallback chain in SnapKitSetup) -> tsec11_winre only
#                                                  sec fix 12 (shield: suspect by files touched, Microsoft-signed only on
#                                                  strong evidence) -> tsec12_shield only (t05c_shield needs the core sections)
#                                                  sec fix 13 (M1 LAN agent off by default, private networks, limits,
#                                                  quiet discovery) -> tsec13_lan only (t06_console expectations updated,
#                                                  not run: about 6 more Windows minutes; the head commit must not touch
#                                                  tests/t06_console.ps1, or the changed-test rule below selects it too)
#                                                  sec fix 14 (M2 ECDH pairing + forward-secret sessions, SKLAN2) ->
#                                                  tsec14_pair only (t06_console updated in an earlier commit of the push)
#                                                  sec fix 15 (M3 console powers: stores of that PC only, restore
#                                                  password lockout) -> tsec15_console only
#                                                  sec fix 16 (M5 password / PIN strength, PBKDF2 600k) -> tsec16_pwstrength
#                                                  only (t05c_telegram + core reset step updated in an earlier commit, not run)
#                                                  sec fix 17 (M6 reset codes cannot be replayed) -> tsec17_reset only
#                                                  sec fix 28 (MSI installs paused again: msiexec / wusa from System32)
#                                                  -> tsec28_msi only (tsec25_watch unchanged, not run)
#   "0.7 feature 3: " (Android apps)           -> t07_apk (T07[2]); the workflow's android job runs only when apk is
#                                                  selected (or [full]): builds both APKs + skcore-cli.jar, Linux checks
#                                                  tests/unit/apk_check.sh, then the Windows test cross-checks with the engine
#                                                  (changes under android/ alone select it too)
#   "gui pass N: " (GUI completeness pass)      -> tgui_pass only (build + smoke incl. both GUIs' --selftest + the guiN lines)
#   "vss fix" (VSS snapshot-set fixes)          -> tests/tvss_*.ps1 + t06_clone (+ build + smoke)
#   changed tests/t05b_X.ps1 / t05c_X / t06_X / tsecN_X -> that test
#   nothing matched                             -> build + Windows smoke check only
# workflow_dispatch: input full=true -> whole suite; input only=a,b -> those tests.
# MSGS is the HEAD commit message only (github.event.head_commit.message).
# usage: ci-select.sh  (reads EVENT, MSGS, BEFORE, AFTER, IN_FULL, IN_ONLY from the environment)
cd "$(dirname "$0")/.."
# names = the text between "@(" and the FIRST ")" (sec fix 5: the comment after the list has brackets too; the old greedy
# match took words of the comment as test names and ended the last name with ")")
list() { grep -E "^\\\$$1 = @\(" tests/run-tests.ps1 | head -1 | sed -E "s/^[^(]*@\(([^)]*)\).*/\1/; s/'//g; s/,/ /g"; }
T05B_NUM=(x zstd exclude incremental gfs verify background storemap move nas health)   # 0.5b F1..F10 (PLAN.md table)
read -ra T05C <<< "$(list T05C)"
read -ra T06 <<< "$(list T06)"
read -ra T07 <<< "$(list T07)"
read -ra TSEC <<< "$(list TSEC)"   # security fixes: sec1_acl, ... ("sec fix N: " in the head commit -> every secN_* test)
full=0; names=""
add() { for n in "$@"; do [ -n "$n" ] && case " $names " in *" $n "*) ;; *) names="$names $n";; esac; done; }
if [ "$EVENT" = "workflow_dispatch" ]; then
  [ "$IN_FULL" = "true" ] && full=1
  add $(echo "$IN_ONLY" | tr ',;' '  ')
else
  echo "$MSGS" | grep -qiF '[full]' && full=1
  for t in $(echo "$MSGS" | grep -oiE '\[test:[^]]*\]' | sed -E 's/^\[test://I; s/\]$//' | tr ',;' '  '); do add "$t"; done
  while read -r ver n; do
    [ -z "$ver" ] && continue
    case "$ver" in
      0.5b) add "${T05B_NUM[$n]}";;
      0.5c) add "${T05C[$((n-1))]}";;
      0.6)  add "${T06[$((n-1))]}";;
      0.7)  add "${T07[$((n-1))]}";;
    esac
  done < <(echo "$MSGS" | grep -oiE '(^|[^0-9.])(0\.5b|0\.5c|0\.6|0\.7) feature [0-9]+' | sed -E 's/^[^0-9]*//; s/ feature / /I')
  for sn in $(echo "$MSGS" | grep -oiE '(^|[^a-z])sec fix [0-9]+' | grep -oE '[0-9]+$'); do   # sn: add() uses $n itself
    for t in "${TSEC[@]}"; do case "$t" in sec${sn}_*) add "$t";; esac; done
    [ "$sn" = 10 ] && add fix_storereg_gui   # sec fix 10: GUI button for store-register -> tests/tfix_storereg_gui.ps1 only
    [ "$sn" = 7 ] && add online   # sec fix 7: SnapKitSetup /update + signed update manifest checks (t07_online)
  done
  echo "$MSGS" | grep -qiE '(^|[^a-z])gui pass [0-9]+' && add gui_pass   # GUI completeness pass -> tests/tgui_pass.ps1 only
  if echo "$MSGS" | grep -qiE '(^|[^a-z])vss fix'; then
    for t in "${TSEC[@]}"; do case "$t" in vss_*) add "$t";; esac; done
    add clone   # disk clone builds its VSS set with the same guarded code
  fi
  # test files changed by the head commit only (not the whole push range)
  if git cat-file -e "$AFTER~1^{commit}" 2>/dev/null; then
    git diff --name-only "$AFTER~1" "$AFTER" | grep -qE '^android/|^tests/unit/(apk_check\.sh|lic_java_check\.cpp)$' && add apk
    add $(git diff --name-only "$AFTER~1" "$AFTER" | sed -nE 's#^tests/t0(5b|5c|6|7)_([A-Za-z0-9-]+)\.ps1$#\2#p')
    add $(git diff --name-only "$AFTER~1" "$AFTER" | sed -nE 's#^tests/t((sec[0-9]+|vss|fix|gui)_[A-Za-z0-9-]+)\.ps1$#\1#p')
  fi
fi
names=$(echo $names | tr ' ' ',')
echo "full=$full"
echo "only=$names"
