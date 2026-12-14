# ---------------------------------------------------------------- 0.5b feature 6: background priority (low CPU + I/O), pause on battery
Log "---- 0.5b: background priority ----"
$pd = Join-Path $env:ProgramData 'SnapKit'; New-Item -ItemType Directory -Force $pd | Out-Null
$bst = 'S:\bgtest'; New-Item -ItemType Directory -Force $bst | Out-Null
$r = Run $sk @('create','T:','--store',$bst,'--keep','0','--background','--full','--desc','bg-1')
Result 'create --background works' ($r.code -eq 0 -and $r.out -match 'Priority: background' -and $r.out -notmatch '\d+ threads')
# simulated laptop on battery (CI hook file): the snapshot waits, then continues on mains power
"1" | Set-Content "$pd\test-on-battery"
$o = "$logs\bg-create.txt"; $e = "$logs\bg-create-err.txt"
$p = Start-Process $sk -ArgumentList @('create','T:','--store',$bst,'--keep','0','--background','--full','--desc','bg-battery') -RedirectStandardOutput $o -RedirectStandardError $e -PassThru -WindowStyle Hidden
Start-Sleep 10
$txt = (Get-Content $o -Raw -ErrorAction SilentlyContinue) + (Get-Content $e -Raw -ErrorAction SilentlyContinue)
$prio = try { (Get-Process -Id $p.Id).PriorityClass } catch { 'gone' }
Log "  background process priority: $prio"
Result 'on battery: snapshot paused (still running)' (-not $p.HasExited -and $txt -match 'Paused: the PC is running on battery')
Result 'background snapshot runs at Idle CPU priority' ("$prio" -eq 'Idle')
Remove-Item "$pd\test-on-battery" -Force
$done = $p.WaitForExit(240000)
$txt = (Get-Content $o -Raw -ErrorAction SilentlyContinue) + (Get-Content $e -Raw -ErrorAction SilentlyContinue)
Result 'power back: snapshot resumes and finishes' ($done -and $p.ExitCode -eq 0 -and $txt -match 'Resumed: power connected' -and $txt -match 'Done:') "exit=$($p.ExitCode)"
$r = Run $sk @('list','--store',$bst); $n = SnapNum $r.out 'bg-battery'
$r = Run $sk @('verify',"$n",'--store',$bst); Result 'background snapshot verifies' ($n -and $r.code -eq 0)
foreach ($lbl in 'bg-battery','bg-1') { $r = Run $sk @('list','--store',$bst); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n",'--store',$bst) | Out-Null } }
Remove-Item $bst -Recurse -Force -ErrorAction SilentlyContinue
