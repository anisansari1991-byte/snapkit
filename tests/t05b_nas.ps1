# ---------------------------------------------------------------- 0.5b feature 9: network / NAS store (SMB share with its own user)
Log "---- 0.5b: NAS store ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
$nasDir = "$vdir\nasroot"; New-Item -ItemType Directory -Force $nasDir | Out-Null
$nasPw = 'Nas-Pass-' + (Get-Random -Minimum 100000 -Maximum 999999) + '!a'
$nasOk = $true
try {
    net user sknasuser $nasPw /add /y 2>&1 | Out-Null
    icacls $nasDir /grant 'sknasuser:(OI)(CI)F' 2>&1 | Out-Null
    New-SmbShare -Name 'sknas' -Path $nasDir -FullAccess 'sknasuser' -ErrorAction Stop | Out-Null
} catch { $nasOk = $false; Log "  SMB share setup failed: $_" }
Result 'test SMB share \\127.0.0.1\sknas with its own user' $nasOk
$u = "$env:COMPUTERNAME\sknasuser"
$r = Run $sk @('nas-add','\\localhost\sknas\pc1','--user',$u,'--pass','wrong-password'); Result 'nas-add with a wrong password refused' ($r.code -eq 4 -and $r.out -match 'cannot connect')
$r = Run $sk @('nas-add','sknas'); Result 'nas-add refuses a path that is not \\server\share' ($r.code -ne 0)
$r = Run $sk @('nas-add','\\127.0.0.1\sknas\pc1','--user',$u,'--pass',$nasPw)
Result 'nas-add \\127.0.0.1\sknas\pc1' ($r.code -eq 0 -and $r.out -match 'NAS store ready' -and (Test-Path "$nasDir\pc1\snapkit\snapkit.store"))
$raw = [IO.File]::ReadAllBytes("$pd\nas.dat"); $txt = [Text.Encoding]::UTF8.GetString($raw) + [Text.Encoding]::Unicode.GetString($raw)
Result 'NAS password saved encrypted (DPAPI), not readable in nas.dat' ((Test-Path "$pd\nas.dat") -and $txt -notmatch [regex]::Escape($nasPw) -and $txt -notmatch 'sknasuser')
$r = Run $sk @('nas-list'); Result 'nas-list: reachable' ($r.code -eq 0 -and $r.out -match 'pc1' -and $r.out -match 'reachable' -and $r.out -notmatch 'NOT reachable')
$hN = HashTree 'V:\'
$r = Run $sk @('create','V:','--store','\\127.0.0.1\sknas\pc1','--keep','0','--desc','nas-1')
Result 'snapshot V: to the NAS' ($r.code -eq 0 -and (Get-ChildItem "$nasDir\pc1\snapkit\V_*.ski").Count -ge 1)
"nas inc" | Set-Content 'V:\f\nas.txt'; $hN2 = HashTree 'V:\'
$r = Run $sk @('create','V:','--store','\\127.0.0.1\sknas\pc1','--keep','0','--desc','nas-2')
Result 'second NAS snapshot is incremental' ($r.code -eq 0 -and $r.out -match '\[incremental\]')
$r = Run $sk @('stores'); Result 'stores lists the NAS store [NAS]' ($r.out -match '\[NAS\]')
$r = Run $sk @('list'); $n1 = SnapNum $r.out 'nas-1'; $n2 = SnapNum $r.out 'nas-2'
Result 'list merges the NAS snapshots' ($n1 -and $n2)
$r = Run $sk @('verify',"$n2"); Result 'verify a NAS snapshot (chain over SMB)' ($r.code -eq 0)
Get-ChildItem 'V:\f' | Select-Object -First 15 | Remove-Item -Force
$r = Run $sk @('restore',"$n2",'--target','V:','--yes'); Start-Sleep 3
$d = Compare-Object $hN2 (HashTree 'V:\'); Result 'restore V: from the NAS: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
$r = Run $sk @('extract',"$n1",'f\nas.txt',"$ex\nas"); Result 'extract from NAS: a file that did not exist then is reported' ($r.code -ne 0)
# per-drive: V: snapshots always to the NAS
$r = Run $sk @('store-map','V:','\\127.0.0.1\sknas\pc1'); $r2 = Run $sk @('create','V:','--keep','0','--desc','nas-3')
Result 'store-map V: -> NAS, create without --store goes there' ($r.code -eq 0 -and $r2.code -eq 0 -and (Get-ChildItem "$nasDir\pc1\snapkit\V_*.ski").Count -eq 3)
Run $sk @('store-map','V:','auto') | Out-Null
$r = Run $sk @('space','--store','\\127.0.0.1\sknas\pc1'); Result 'space works on the NAS store' ($r.code -eq 0 -or $r.code -eq 31)
foreach ($lbl in 'nas-3','nas-2','nas-1') { $r = Run $sk @('list'); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n") | Out-Null } }
$r = Run $sk @('nas-remove','\\127.0.0.1\sknas\pc1'); $r2 = Run $sk @('nas-list')
Result 'nas-remove' ($r.code -eq 0 -and $r2.out -match 'No network stores')
$r = Run $sk @('nas-remove','\\127.0.0.1\nothere'); Result 'nas-remove of an unknown share refused' ($r.code -ne 0)
Remove-SmbShare -Name 'sknas' -Force -ErrorAction SilentlyContinue; net user sknasuser /delete 2>&1 | Out-Null
