# ---------------------------------------------------------------- 0.5c feature 8: ransomware shield
Log "---- 0.5c: ransomware shield ----"
$pd = Join-Path $env:ProgramData 'SnapKit'; $wl = "$pd\watch.log"
$sst = 'S:'    # the SNAPSTORE store (S:\snapkit): the shield locks snapshots in the PC's stores
Remove-Item 'T:\victim' -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force 'T:\victim' | Out-Null
for ($i = 0; $i -lt 300; $i++) { ("Quarterly report line $i " * 40) | Set-Content "T:\victim\doc$i.txt" }
$r = Run $sk @('create','T:','--store',$sst,'--desc','shield-good'); $n = SnapNum (Run $sk @('list','--store',$sst)).out 'shield-good'
Result 'shield: good snapshot of T: before the attack' ($r.code -eq 0 -and $n)
Run $sk @('shield','drives','T:') | Out-Null; Run $sk @('shield','threshold','100') | Out-Null; Run $sk @('shield','pause','on') | Out-Null
$preLocked = @{}; foreach ($l in ((Run $sk @('list','--tsv')).out -split "`n")) { $f = $l -split "`t"; if ($f.Count -ge 9) { $preLocked[$f[8].Trim()] = $f[5] } }
Start-Sleep 61    # snapshots newer than the attack window are not locked; make the good one clearly older
$sp = Start-Process $sk -ArgumentList @('shield','run','150') -PassThru -WindowStyle Hidden
Start-Sleep 8
Result 'shield: canary files placed (hidden) on T: and in Public Documents' ((Test-Path 'T:\$SnapKit-Canary\!0000-Important-Contract.docx') -and (Test-Path "$env:PUBLIC\Documents\!0000-SnapKit-Canary.docx"))
# harmless "ransomware" simulator: overwrites 300 files with random bytes and renames them to .locked, in a separate process
$sim = "$env:TEMP\sk-ransim.ps1"
@'
$rng = [Random]::new(1)
foreach ($f in Get-ChildItem 'T:\victim' -File) { $b = New-Object byte[] 6000; $rng.NextBytes($b); [IO.File]::WriteAllBytes($f.FullName, $b); Rename-Item $f.FullName ($f.Name + '.locked'); Start-Sleep -Milliseconds 40 }
'done' | Set-Content "$env:TEMP\sk-ransim.done"
'@ | Set-Content $sim
Remove-Item "$env:TEMP\sk-ransim.done" -Force -ErrorAction SilentlyContinue
$t0 = Get-Date
$ps = Start-Process 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$sim) -PassThru -WindowStyle Hidden
$alarm = $false
for ($i = 0; $i -lt 40 -and -not $alarm; $i++) { Start-Sleep 2; $log = if (Test-Path $wl) { Get-Content $wl -Raw } else { '' }; $alarm = $log -match 'RANSOMWARE SHIELD: \d+ files overwritten' }
$secs = ((Get-Date) - $t0).TotalSeconds
($log -split "`r?`n") | Where-Object { $_ -match 'shield|SHIELD' } | ForEach-Object { Log "  watch.log: $_" }
Result 'shield: mass encryption detected (USN rate + entropy / extension)' $alarm ("{0:N0}s" -f $secs)
$enc = @(Get-ChildItem 'T:\victim' -Filter '*.locked').Count
Result 'shield: attacker paused before it finished (fewer than 300 files hit)' ($enc -lt 300 -and -not (Test-Path "$env:TEMP\sk-ransim.done") -and $log -match 'Paused process powershell\.exe') "encrypted=$enc"
$row = @(((Run $sk @('list','--store',$sst,'--tsv')).out -split "`n") | Where-Object { $_ -match 'shield-good' }) | Select-Object -First 1
Result 'shield: the good snapshot was locked automatically' ($row -and ($row -split "`t")[5] -eq '1' -and $log -match '[1-9]\d* recent good snapshot\(s\) locked') "$row"
$al = if (Test-Path "$pd\alerts.log") { Get-Content "$pd\alerts.log" -Raw } else { '' }
$a = Run $sk @('audit','10','--tsv')
Result 'shield: alert in alerts.log and the audit log' ($al -match 'RANSOMWARE SHIELD' -and $a.out -match "`tshield-alarm`talarm`t")
$r = Run $sk @('shield','resume',"$($ps.Id)"); Result 'shield resume <pid> lets the paused process go on' ($r.code -eq 0)
Stop-Process -Id $ps.Id -Force -ErrorAction SilentlyContinue
# canary: one touch is enough (after the 60 s alarm pause). Pause off first: the top writer at that moment would be this test runner itself
Run $sk @('shield','pause','off') | Out-Null
Start-Sleep 62
'tampered' | Set-Content 'T:\$SnapKit-Canary\!0000-Important-Contract.docx' -ErrorAction SilentlyContinue
$cn = $false; for ($i = 0; $i -lt 10 -and -not $cn; $i++) { Start-Sleep 2; $cn = (Get-Content $wl -Raw) -match 'canary file touched' }
Result 'shield: a touched canary file raises the alarm at once' $cn
$sp.Refresh(); $cpu = if (-not $sp.HasExited) { $sp.TotalProcessorTime.TotalSeconds } else { -1 }
Result 'shield: low CPU while watching (under 5 s in ~2.5 min incl. an attack)' ($cpu -ge 0 -and $cpu -lt 5) ("cpu={0:N2}s" -f $cpu)
Stop-Process -Id $sp.Id -Force -ErrorAction SilentlyContinue
# store protection + boot task
$r = Run $sk @('shield','on'); Start-Sleep 5
$acl = Get-Acl 'S:\snapkit' -ErrorAction SilentlyContinue
$ids = @($acl.Access | ForEach-Object { "$($_.IdentityReference)" })
Result 'shield on: store closed to non-admin processes (only SYSTEM + Administrators)' ($r.code -eq 0 -and $acl -and $acl.AreAccessRulesProtected -and -not ($ids -match 'Users|Everyone|Authenticated') -and ($ids -match 'SYSTEM') -and ($ids -match 'Administrators')) ($ids -join ', ')
$q = Run 'schtasks.exe' @('/query','/tn','SnapKit Ransomware Shield','/xml')
$r2 = Run $sk @('shield','status')
Result 'shield on: boot task (no time limit) + running' ($q.out -match 'BootTrigger' -and $q.out -match 'shield run' -and $q.out -match 'PT0S' -and $r2.out -match 'running')
$r = Run $sk @('shield','off'); Start-Sleep 2; $r2 = Run $sk @('shield','status')
Result 'shield off: task removed and stopped' ($r.code -eq 0 -and $r2.code -eq 1 -and $r2.out -match 'not running')
Result 'snapshots still usable after store protection (admin engine lists + verifies)' ((Run $sk @('verify',"$n",'--store',$sst)).code -eq 0)
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-shield-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $gx : Protection dialog ransomware shield EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Protection dialog - ransomware shield')).Count -eq 2)
}
Run $sk @('shield','drives','auto') | Out-Null
# undo the locks the alarm added to other snapshots of T: (later tests delete them)
foreach ($l in ((Run $sk @('list','--tsv')).out -split "`n")) { $f = $l -split "`t"; if ($f.Count -ge 9 -and $f[5] -eq '1' -and $preLocked[$f[8].Trim()] -ne '1') { Run $sk @('unlock', $f[8].Trim()) | Out-Null } }
Run $sk @('unlock',"$n",'--store',$sst) | Out-Null
for ($k = 0; $k -lt 2; $k++) { $r = Run $sk @('list','--store',$sst); $m2 = SnapNum $r.out 'shield-'; if ($m2) { Run $sk @('unlock',"$m2",'--store',$sst) | Out-Null; Run $sk @('delete',"$m2",'--store',$sst) | Out-Null } }
Remove-Item 'T:\victim','T:\$SnapKit-Canary',"$env:PUBLIC\Documents\!0000-SnapKit-Canary.docx" -Recurse -Force -ErrorAction SilentlyContinue
