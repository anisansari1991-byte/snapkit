# ---------------------------------------------------------------- 0.6 feature 1: silent install / mass deploy (runs last, after the uninstall test)
Log "---- 0.6: silent install / mass deploy ----"
$setup = Join-Path $bin 'SnapKitSetup.exe'
$dep = "$vdir\deploy"; New-Item -ItemType Directory -Force $dep | Out-Null
# only one SNAPSTORE at a time: the earlier setup disk (Y:) and the rescue USB are done
foreach ($f in 'sys','usb') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
$okJ = NewVhd "$vdir\deploy.vhdx" 8192 'DEPLOY' 'J'
$okX = NewVhd "$vdir\dstore.vhdx" 4096 'DSTORE' 'X'
Result '0.6 deploy: test disks J: (to protect) + X: (store)' ($okJ -and $okX)
New-Item -ItemType Directory -Force 'J:\work' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.dll" | Select-Object -First 150 | Copy-Item -Destination 'J:\work' -ErrorAction SilentlyContinue
"deploy test" | Set-Content 'J:\work\note.txt'

# help + example config
$r = Run $setup @('/help') $null 60
Result 'deploy: /help lists /silent /config /log /dryrun /makeconfig + credit' ($r.code -eq 0 -and $r.out -match '/silent' -and $r.out -match '/config' -and $r.out -match '/dryrun' -and $r.out -match '/makeconfig' -and $r.out -match 'Developed by Anis Ansari')
$r = Run $setup @('/makeconfig', "$dep\example.ini") $null 60
$ex = if (Test-Path "$dep\example.ini") { Get-Content "$dep\example.ini" -Raw } else { '' }
Result 'deploy: /makeconfig writes a commented example (all 4 keys + credit)' ($r.code -eq 0 -and $ex -match '(?m)^Protect=C' -and $ex -match '(?m)^Store=auto' -and $ex -match '(?m)^StoreGB=auto' -and $ex -match '(?m)^DailyTime=20:00' -and $ex -match 'Developed by Anis Ansari' -and $ex -match 'anis.ansari1991@gmail.com')
$r = Run $setup @('/bogus') $null 60
Result 'deploy: unknown switch -> exit 10' ($r.code -eq 10)

# bad configs stop with exit 10, never hang on a question
$sizeJ = (Get-Partition -DriveLetter J).Size
$free = [char[]](70..90) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -Last 1
$bad = [ordered]@{
  'missing drive'       = "[SnapKit]`r`nProtect=$free`r`n"
  'bad time'            = "[SnapKit]`r`nProtect=J`r`nStore=X`r`nDailyTime=25:99`r`n"
  'store = protected'   = "[SnapKit]`r`nProtect=J`r`nStore=J`r`n"
  'bad store word'      = "[SnapKit]`r`nProtect=J`r`nStore=cloud`r`n"
  'unknown key (typo)'  = "[SnapKit]`r`nProtekt=J`r`n"
  'StoreGB not number'  = "[SnapKit]`r`nProtect=J`r`nStoreGB=lots`r`n"
}
foreach ($k in $bad.Keys) {
  Set-Content "$dep\bad.ini" $bad[$k] -Encoding utf8 -NoNewline
  $r = Run $setup @('/silent','/config',"$dep\bad.ini") $null 120
  Result "deploy: bad config ($k) -> exit 10, no prompt" ($r.code -eq 10 -and $r.out -match 'exit code 10' -and $r.out -notmatch 'Type YES')
}
$r = Run $setup @('/silent','/config',"$dep\nothere.ini") $null 60
Result 'deploy: missing config file -> exit 10' ($r.code -eq 10 -and $r.out -match 'not found')
Result 'deploy: bad configs changed nothing (J: same size)' ((Get-Partition -DriveLetter J).Size -eq $sizeJ)

# dry run with a good config (UTF-16 file, comments, lower-case keys)
"; test`r`n[SnapKit]`r`nprotect = J`r`nstore = X:`r`ndailytime = 21:15`r`n" | Set-Content "$dep\good16.ini" -Encoding Unicode
$r = Run $setup @('/silent','/dryrun','/config',"$dep\good16.ini") $null 120
Result 'deploy: /dryrun accepts a UTF-16 config and shows the plan' ($r.code -eq 0 -and $r.out -match 'Dry run' -and $r.out -match 'Protect=J:' -and $r.out -match 'Store=X:' -and $r.out -match 'DailyTime=21:15')
Result 'deploy: /dryrun changed nothing (J: same size, no install)' ((Get-Partition -DriveLetter J).Size -eq $sizeJ -and -not (Test-Path "$env:ProgramFiles\SnapKit\snapkit64.exe"))

# real silent install: setup + boot.wim/boot.sdi + snapkit-deploy.ini in one folder (as on a deploy share), nothing typed
Copy-Item $setup "$dep\SnapKitSetup.exe" -Force
if (Test-Path "$vdir\check.wim") { Copy-Item "$vdir\check.wim" "$dep\boot.wim" -Force }
if (Test-Path "$vdir\check.sdi") { Copy-Item "$vdir\check.sdi" "$dep\boot.sdi" -Force }
Result 'deploy: restore image (boot.wim + boot.sdi) ready next to the setup' ((Test-Path "$dep\boot.wim") -and (Test-Path "$dep\boot.sdi"))
"[SnapKit]`r`nProtect=J`r`nStore=X`r`nStoreGB=auto`r`nDailyTime=21:15`r`n" | Set-Content "$dep\snapkit-deploy.ini" -Encoding ascii
$dlog = "$logs\deploy-setup.log"
$t0 = Get-Date
$r = Run "$dep\SnapKitSetup.exe" @('/silent','/log',$dlog) $null 1800
$lt = if (Test-Path $dlog) { Get-Content $dlog -Raw } else { '' }
Result 'deploy: silent install finished, exit 0' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Result 'deploy: snapkit-deploy.ini next to the exe was used automatically' ($r.out -match 'snapkit-deploy\.ini')
Result 'deploy: no question waited for input (no "[default]:" prompt)' ($r.out -notmatch 'Type YES to continue \[')
Result 'deploy: log file has the whole run + credit' ($lt -match 'Developed by Anis Ansari' -and $lt -match 'anis.ansari1991@gmail.com' -and $lt -match 'Taking the first snapshot' -and $lt -match 'exit code 0')
$ip = "$env:ProgramFiles\SnapKit"
Result 'deploy: program installed' (Test-Path "$ip\snapkit64.exe")
Result 'deploy: drives.txt = J:' ((Get-Content "$ip\drives.txt" -ErrorAction SilentlyContinue) -match 'J:')
$arp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit' -ErrorAction SilentlyContinue
Result 'deploy: Apps entry by Anis Ansari' ($arp -and $arp.Publisher -eq 'Anis Ansari')
$bcd = Run 'bcdedit.exe' @('/enum','osloader'); Result 'deploy: boot entry SnapKit Restore' ($bcd.out -match 'SnapKit Restore - by Anis Ansari')
$r = Run "$ip\snapkit64.exe" @('list'); Result 'deploy: first snapshot of J: in the store on X:' ($r.code -eq 0 -and $r.out -match 'First snapshot' -and $r.out -match 'J:' -and (Test-Path 'X:\snapkit\snapkit.store'))
$qd = Run 'schtasks.exe' @('/query','/tn','SnapKit Daily Snapshot','/xml')
Result 'deploy: daily snapshot at the config time 21:15' ($qd.code -eq 0 -and $qd.out -match 'T21:15:00')
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd"); Result 'deploy: uninstall after the silent install' (-not (Test-Path "$ip\snapkit64.exe"))
