# ---------------------------------------------------------------- 0.5b feature 5: weekly auto-verify (verify-all + log + scheduled task)
Log "---- 0.5b: auto-verify ----"
$vst = 'S:\vatest'; New-Item -ItemType Directory -Force $vst | Out-Null
$pd = Join-Path $env:ProgramData 'SnapKit'
Remove-Item "$pd\verify.log" -Force -ErrorAction SilentlyContinue
$r = Run $sk @('verify-log'); Result 'verify-log before any run says nothing logged' ($r.code -eq 1)
$r = Run $sk @('create','T:','--store',$vst,'--keep','0','--desc','va-good'); Result 'snapshot for verify-all' ($r.code -eq 0)
$r = Run $sk @('verify-all','--store',$vst,'--log'); Result 'verify-all: all ok' ($r.code -eq 0 -and $r.out -match 'verify-all: 1 ok, 0 failed')
$r = Run $sk @('verify-log'); Result 'verify.log has the OK line + summary' ($r.code -eq 0 -and $r.out -match '\bOK\b.*va-good' -and $r.out -match 'verify-all: 1 ok')
# a damaged copy must be found
$good = (Get-ChildItem "$vst\T_*.ski" | Select-Object -First 1).FullName
Copy-Item $good "$vst\T_29990101_000000.ski"
$fs = [IO.File]::Open("$vst\T_29990101_000000.ski", 'Open', 'ReadWrite'); $fs.Seek(4096 + 200000, 'Begin') | Out-Null
$buf = [byte[]]::new(4096); [void]$fs.Read($buf, 0, 4096); for ($k = 0; $k -lt 4096; $k++) { $buf[$k] = $buf[$k] -bxor 0x5A }
$fs.Seek(4096 + 200000, 'Begin') | Out-Null; $fs.Write($buf, 0, 4096); $fs.Close()
Remove-Item "$pd\alerts.log" -Force -ErrorAction SilentlyContinue
$r = Run $sk @('verify-all','--store',$vst,'--log','--notify')
Result 'verify-all finds the damaged snapshot (exit 8)' ($r.code -eq 8 -and $r.out -match '1 ok, 1 failed')
$r = Run $sk @('verify-log','5'); Result 'verify.log records the FAIL' ($r.out -match 'FAIL\s+T_29990101_000000\.ski')
Result 'alert written to alerts.log' ((Test-Path "$pd\alerts.log") -and ((Get-Content "$pd\alerts.log" -Raw) -match 'Weekly verify found 1 damaged'))
Remove-Item "$vst\T_29990101_000000.ski" -Force
# scheduled tasks (Task Scheduler, runs as SYSTEM, not on battery, low priority)
$r = Run $sk @('schedule','verify','weekly','SUN','03:00'); Result 'schedule verify weekly SUN 03:00' ($r.code -eq 0)
$q = Run 'schtasks.exe' @('/query','/tn','SnapKit Weekly Verify','/xml')
Result 'task "SnapKit Weekly Verify" registered (verify-all --log)' ($q.code -eq 0 -and $q.out -match 'verify-all --log' -and $q.out -match '<Sunday' -and $q.out -match 'S-1-5-18')
# Priority 7 (below normal) is Task Scheduler's default and is left out of the XML export
Result 'task does not start on battery + low priority + credit' ($q.out -match '<DisallowStartIfOnBatteries>true' -and $q.out -notmatch '<Priority>[0-6]<' -and $q.out -match 'Developed by Anis Ansari')
$r = Run $sk @('schedule','snapshot','daily','13:00'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Daily Snapshot','/xml')
Result 'schedule snapshot daily 13:00 (create auto)' ($r.code -eq 0 -and $q.code -eq 0 -and $q.out -match 'create auto')
$r = Run $sk @('schedule','list'); Result 'schedule list shows both on' ($r.code -eq 0 -and $r.out -match 'verify\s+SnapKit Weekly Verify\s+on' -and $r.out -match 'snapshot\s+SnapKit Daily Snapshot\s+on')
$r = Run $sk @('schedule','verify','weekly','XYZ','03:00'); Result 'schedule refuses a bad day' ($r.code -ne 0)
$r = Run $sk @('schedule','verify','weekly','SUN','25:00'); Result 'schedule refuses a bad time' ($r.code -ne 0)
$r = Run $sk @('schedule','remove','all'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Weekly Verify')
Result 'schedule remove all' ($r.code -eq 0 -and $q.code -ne 0)
$r = Run $sk @('list','--store',$vst); $n = SnapNum $r.out 'va-good'; if ($n) { Run $sk @('delete',"$n",'--store',$vst) | Out-Null }
Remove-Item $vst -Recurse -Force -ErrorAction SilentlyContinue
