# ---------------------------------------------------------------- 0.5c feature 7: boot-fail auto rescue
Log "---- 0.5c: boot-fail auto rescue ----"
function BcdVal($id, $name) { $o = (Run 'bcdedit.exe' @('/enum', $id, '/v')).out; foreach ($l in ($o -split "`n")) { if ($l -match "^\s*$([regex]::Escape($name))\s+(.+)$") { return $Matches[1].Trim() } }; return '' }
$c = Run 'bcdedit.exe' @('/copy','{current}','/d','SnapKit Restore TEST2'); $g = if ($c.out -match '(\{[0-9a-fA-F-]{36}\})') { $Matches[1] } else { $null }
Result 'rescue: test SnapKit entry made' ($g -ne $null) "$g"
$seq0 = BcdVal '{default}' 'recoverysequence'; $en0 = BcdVal '{default}' 'recoveryenabled'; $pol0 = BcdVal '{default}' 'bootstatuspolicy'
Log "  {default} before: recoverysequence '$seq0' recoveryenabled '$en0' bootstatuspolicy '$pol0'"
$r = Run $sk @('rescue','status','--entry',$g); Result 'rescue status: OFF at first' ($r.code -eq 1 -and $r.out -match 'OFF')
$r = Run $sk @('rescue','simulate','2','--entry',$g); Result 'rescue simulate (off): 2 failed starts do NOT open SnapKit' ($r.code -eq 1)
$r = Run $sk @('rescue','on','--entry',$g)
Result 'rescue on: {default} recoverysequence = SnapKit entry, recoveryenabled Yes' ($r.code -eq 0 -and (BcdVal '{default}' 'recoverysequence') -eq $g -and (BcdVal '{default}' 'recoveryenabled') -match 'Yes') $r.out
$r = Run $sk @('rescue','status','--entry',$g); Result 'rescue status: ON' ($r.code -eq 0 -and $r.out -match 'ON')
$r = Run $sk @('rescue','simulate','2','--entry',$g); Result 'rescue simulate: after 2 failed starts Boot Manager starts SnapKit Restore' ($r.code -eq 0 -and $r.out -match 'SnapKit Restore')
$r = Run $sk @('rescue','simulate','0','--entry',$g); Result 'rescue simulate: a normal start still starts Windows' ($r.code -eq 1 -and $r.out -match '\(Windows\)')
$m = Get-Content (Join-Path $root 'winpe\restore-menu.cmd') -Raw
Result 'rescue: the restore menu asks the restore password before any restore' ($m -match 'call :pwgate \|\| goto menu' -and $m -match 'password prompt')
$r = Run $sk @('rescue','off','--entry',$g)
Result 'rescue off: recoverysequence / recoveryenabled / bootstatuspolicy put back exactly' ($r.code -eq 0 -and (BcdVal '{default}' 'recoverysequence') -eq $seq0 -and (BcdVal '{default}' 'recoveryenabled') -eq $en0 -and (BcdVal '{default}' 'bootstatuspolicy') -eq $pol0) "seq '$(BcdVal '{default}' 'recoverysequence')' en '$(BcdVal '{default}' 'recoveryenabled')'"
$a = Run $sk @('audit','6','--tsv'); Result 'rescue on / off recorded in the audit log' ($a.out -match "`tsettings`tok`trescue on" -and $a.out -match "`tsettings`tok`trescue off")
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-rescue-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $gx : Protection dialog boot-fail rescue EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Protection dialog - boot-fail rescue')).Count -eq 2)
}
Log "GAP (CI cannot reboot): real failed starts (bootstatus.dat, Automatic Repair hand-over) need a VM / real PC."
Run 'bcdedit.exe' @('/delete', $g, '/f') | Out-Null
