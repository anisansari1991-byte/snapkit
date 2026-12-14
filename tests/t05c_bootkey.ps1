# ---------------------------------------------------------------- 0.5c feature 6: boot hotkey (bcdedit, BIOS + UEFI Boot Manager)
Log "---- 0.5c: boot hotkey ----"
function BcdVal($id, $name) { $o = (Run 'bcdedit.exe' @('/enum', $id, '/v')).out; foreach ($l in ($o -split "`n")) { if ($l -match "^\s*$([regex]::Escape($name))\s+(.+)$") { return $Matches[1].Trim() } }; return '' }
$c = Run 'bcdedit.exe' @('/copy','{current}','/d','SnapKit Restore TEST'); $g = if ($c.out -match '(\{[0-9a-fA-F-]{36}\})') { $Matches[1] } else { $null }
Result 'boot-key: test boot entry made (stands in for the SnapKit Restore entry)' ($g -ne $null) "$g"
$to0 = BcdVal '{bootmgr}' 'timeout'; $menu0 = BcdVal '{bootmgr}' 'displaybootmenu'
$r = Run $sk @('boot-key','status','--entry',$g); Result 'boot-key status: OFF at first (exit 1)' ($r.code -eq 1 -and $r.out -match 'OFF')
$r = Run $sk @('boot-key','on','--entry',$g,'--key','F9'); Result 'boot-key on --key F9 refused (only F11 / F12 are documented)' ($r.code -eq 1)
$r = Run $sk @('boot-key','on','--entry','{00000000-0000-0000-0000-000000000001}'); Result 'boot-key on with a missing entry refused' ($r.code -eq 4)
$r = Run $sk @('boot-key','on','--entry',$g)
$bm = (Run 'bcdedit.exe' @('/enum','{bootmgr}','/v')).out
Result 'boot-key on: {bootmgr} customactions F11 (0x1000085000001) -> 0x5400000f, custom:5400000f = SnapKit entry' ($r.code -eq 0 -and $bm -match '0x1000085000001' -and $bm -match '0x5400000f' -and (BcdVal '{bootmgr}' 'custom:5400000f') -eq $g) ($bm -replace "`n", ' | ')
$r = Run $sk @('boot-key','status','--entry',$g); Result 'boot-key status: ON - press F11 (exit 0)' ($r.code -eq 0 -and $r.out -match 'ON - press F11')
$r = Run $sk @('boot-key','on','--entry',$g,'--key','F12','--menu','5')
Result 'boot-key on --key F12 --menu 5: F12 code + boot menu shown 5 s' ($r.code -eq 0 -and (Run 'bcdedit.exe' @('/enum','{bootmgr}','/v')).out -match '0x1000086000001' -and (BcdVal '{bootmgr}' 'timeout') -eq '5' -and (BcdVal '{bootmgr}' 'displaybootmenu') -match 'Yes')
$r = Run $sk @('boot-key','off','--entry',$g)
Result 'boot-key off: customactions + custom element removed' ($r.code -eq 0 -and (BcdVal '{bootmgr}' 'customactions') -eq '' -and (BcdVal '{bootmgr}' 'custom:5400000f') -eq '')
Result 'boot-key off: boot menu timeout + display put back exactly' ((BcdVal '{bootmgr}' 'timeout') -eq $to0 -and (BcdVal '{bootmgr}' 'displaybootmenu') -eq $menu0) "timeout $to0 -> $(BcdVal '{bootmgr}' 'timeout'), menu '$menu0' -> '$(BcdVal '{bootmgr}' 'displaybootmenu')'"
$a = Run $sk @('audit','6','--tsv'); Result 'boot-key on / off recorded in the audit log' ($a.out -match "`tsettings`tok`tboot-key on" -and $a.out -match "`tsettings`tok`tboot-key off")
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-bootkey-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $gx : Protection dialog boot hotkey + boot menu EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Protection dialog - boot hotkey')).Count -eq 2)
}
Log "GAP (CI cannot reboot): pressing F11 at a real start is not tested here; needs a VM / real PC (BIOS + UEFI)."
Run 'bcdedit.exe' @('/delete', $g, '/f') | Out-Null
