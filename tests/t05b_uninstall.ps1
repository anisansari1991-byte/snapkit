# ---------------------------------------------------------------- 0.5b: uninstall removes the program and every SnapKit task (last test)
Log "---- 0.5b: uninstall ----"
$ip = "$env:ProgramFiles\SnapKit"
Run "$ip\snapkit64.exe" @('schedule','snapshot','daily','13:00') | Out-Null
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd")
$left = @('SnapKit Daily Snapshot','SnapKit Weekly Verify','SnapKit Health Check') | Where-Object { (Run 'schtasks.exe' @('/query','/tn',$_)).code -eq 0 }
Result 'uninstall.cmd removes all three SnapKit tasks' ($left.Count -eq 0) ($left -join ',')
Result 'uninstall.cmd removes the program + Apps entry' (-not (Test-Path "$ip\snapkit64.exe") -and -not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit'))
