# ---------------------------------------------------------------- 0.5c feature 1: audit log (who / when / what, hash chain)
Log "---- 0.5c: audit log ----"
$pd = Join-Path $env:ProgramData 'SnapKit'; $al = "$pd\audit.log"
function AuditRows() { $r = Run $sk @('audit','0','--tsv'); @(($r.out -split "`n") | Where-Object { ($_ -split "`t").Count -ge 7 } | ForEach-Object { ,($_ -split "`t") }) }
function LastAudit() { $a = AuditRows; if ($a.Count) { return $a[$a.Count - 1] } return $null }
$rows = AuditRows
Result 'audit: log exists with entries from the earlier tests' ((Test-Path $al) -and $rows.Count -gt 20) "entries=$($rows.Count)"
$acts = @($rows | ForEach-Object { $_[4] })
Result 'audit: earlier create / restore / delete were recorded' (($acts -contains 'create') -and ($acts -contains 'restore') -and ($acts -contains 'delete'))
Result 'audit: earlier lock + password set + settings changes recorded' (($acts -contains 'lock') -and ($acts -contains 'password-set') -and ($acts -contains 'settings'))
Result 'audit: wrong password check recorded as fail(20)' (@($rows | Where-Object { $_[4] -eq 'password-check' -and $_[5] -eq 'fail(20)' }).Count -ge 1)
Result 'audit: automatic retention deletes recorded' (@($rows | Where-Object { $_[4] -eq 'delete' -and $_[6] -match 'automatic' }).Count -ge 1)
$first = $rows[0]
Result 'audit: who = user name + SID, when = UTC time' ($first[2] -match '\\' -and $first[3] -match '^S-1-5-' -and $first[1] -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') ($first -join ' | ')
$raw = Get-Content $al -Raw
Result 'audit: passwords never written (Secret-1! / NewPass-2 absent, *** instead)' ($raw -notmatch 'Secret-1!' -and $raw -notmatch 'NewPass-2' -and $raw -match '--new \*\*\*')
Result 'audit: restore line names the snapshot file' (@($rows | Where-Object { $_[4] -eq 'restore' -and $_[6] -match '\[.*\.ski\]' }).Count -ge 1)
$r = Run $sk @('audit','verify'); Result 'audit verify: chain intact (exit 0)' ($r.code -eq 0 -and $r.out -match 'Audit log OK')
# new actions on a snapshot: label, lock, unlock
New-Item -ItemType Directory -Force 'S:\audittest' | Out-Null; $r = Run $sk @('create','T:','--store','S:\audittest','--desc','audit-snap'); $okc = $r.code -eq 0
$r = Run $sk @('list','--store','S:\audittest'); $n = SnapNum $r.out 'audit-snap'
Run $sk @('label',"$n",'audit label','--store','S:\audittest') | Out-Null; $l1 = LastAudit
Run $sk @('lock',"$n",'--store','S:\audittest') | Out-Null; $l2 = LastAudit
Run $sk @('unlock',"$n",'--store','S:\audittest') | Out-Null; $l3 = LastAudit
Result 'audit: label / lock / unlock each add one line' ($okc -and $l1[4] -eq 'label' -and $l2[4] -eq 'lock' -and $l3[4] -eq 'unlock' -and [int]$l3[0] -eq [int]$l1[0] + 2 -and $l3[5] -eq 'ok')
$c0 = (AuditRows).Count
Run $sk @('list','--store','S:\audittest') | Out-Null; Run $sk @('config') | Out-Null; Run $sk @('audit') | Out-Null
Result 'audit: read-only commands (list, config, audit) add nothing' ((AuditRows).Count -eq $c0)
Run $sk @('config','threads','2') | Out-Null; $l = LastAudit
Result 'audit: settings change recorded with the command' ($l[4] -eq 'settings' -and $l[6] -match 'config threads 2')
Run $sk @('config','threads','0') | Out-Null
# a failed action is recorded too (bad snapshot number -> exit 6 through the ExitProcess path)
$r = Run $sk @('delete','999','--store','S:\audittest'); $l = LastAudit
Result 'audit: failed delete recorded as fail(6)' ($r.code -eq 6 -and $l[4] -eq 'delete' -and $l[5] -eq 'fail(6)')
$r = Run $sk @('delete',"$n",'--store','S:\audittest'); $l = LastAudit
Result 'audit: delete recorded with snapshot file' ($r.code -eq 0 -and $l[4] -eq 'delete' -and $l[5] -eq 'ok' -and $l[6] -match '\.ski\]')
Remove-Item 'S:\audittest' -Recurse -Force -ErrorAction SilentlyContinue
# the 32-bit engine writes to the same chain (same file, same 64-bit registry head)
$r = Run (Join-Path $bin 'snapkit32.exe') @('config','threads','0'); $r2 = Run $sk @('audit','verify')
Result 'audit: 32-bit engine extends the same chain' ($r.code -eq 0 -and (LastAudit)[4] -eq 'settings' -and $r2.code -eq 0)
# export
$csv = "$env:TEMP\sk-audit.csv"; $txt = "$env:TEMP\sk-audit.txt"
$r = Run $sk @('audit','export',$csv,'--csv'); $cnt = (AuditRows).Count
$c = if (Test-Path $csv) { Import-Csv $csv } else { @() }
Result 'audit export CSV: header + one row per entry' ($r.code -eq 0 -and @($c).Count -eq $cnt -and ($c[0].PSObject.Properties.Name -contains 'action') -and ($c[0].PSObject.Properties.Name -contains 'sid'))
$r = Run $sk @('audit','export',$txt); $t = if (Test-Path $txt) { Get-Content $txt -Raw } else { '' }
Result 'audit export text: credit + chain intact line' ($r.code -eq 0 -and $t -match 'Developed by Anis Ansari' -and $t -match 'Chain: intact')
# tamper tests (on a copy, then put the real log back)
$bak = "$env:TEMP\sk-audit.bak"; Copy-Item $al $bak -Force
$lines = [IO.File]::ReadAllLines($al); $mid = [int]($lines.Count / 2)
$lines[$mid] = $lines[$mid] -replace "`tok`t", "`tfail(1)`t"; if ($lines[$mid] -notmatch 'fail\(1\)') { $lines[$mid] = $lines[$mid] -replace "`tcreate`t", "`tCREATE`t" }
[IO.File]::WriteAllLines($al, $lines)
$r = Run $sk @('audit','verify'); Result 'audit tamper: an edited line is detected (exit 30)' ($r.code -eq 30 -and $r.out -match "TAMPERED: line $($mid + 1)")
$lines = [IO.File]::ReadAllLines($bak); [IO.File]::WriteAllLines($al, $lines[0..($lines.Count - 3)])
$r = Run $sk @('audit','verify'); Result 'audit tamper: last entries cut off are detected (head anchor)' ($r.code -eq 30 -and $r.out -match 'saved head')
$l2 = [System.Collections.Generic.List[string]]::new([IO.File]::ReadAllLines($bak)); $l2.RemoveAt(5); [IO.File]::WriteAllLines($al, $l2)
$r = Run $sk @('audit','verify'); Result 'audit tamper: a removed middle entry is detected' ($r.code -eq 30 -and $r.out -match 'TAMPERED: line 6')
Remove-Item $al -Force
$r = Run $sk @('audit','verify'); Result 'audit tamper: a deleted log is detected' ($r.code -eq 30 -and $r.out -match 'missing')
Copy-Item $bak $al -Force
$r = Run $sk @('audit','verify'); Result 'audit: original log verifies again' ($r.code -eq 0)
$acl = (Get-Acl $al).Access | Where-Object { $_.IdentityReference -match 'Users$' -and $_.FileSystemRights -match 'Write|Modify|FullControl' -and $_.AccessControlType -eq 'Allow' }
Log "  audit.log ACL entries for Users with write: $(@($acl).Count) (owner: $((Get-Acl $al).Owner))"
$r = Run $sk @(); Result 'usage lists the audit command' ($r.out -match 'snapkit audit')
# GUI: Audit log button + viewer (EN + AR)
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-audit-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    ($t -split "`r?`n") | Where-Object { $_ -match '0\.5c|failure' } | ForEach-Object { Log "  gui: $_" }
    Result "GUI $g : Audit log button + dialog (list, verify, export) EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t, 'PASS\s+0\.5c: Audit log button')).Count -eq 2 -and ([regex]::Matches($t, 'PASS\s+0\.5c: Audit dialog')).Count -eq 2)
}
