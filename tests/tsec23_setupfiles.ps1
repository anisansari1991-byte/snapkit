# sec fix 23 (audit L7) - files next to SnapKitSetup.exe:
#  - snapkit-deploy.ini next to the setup is used automatically only when an administrator owns it (and it is not a link);
#    one that belongs to a normal account (dropped into Downloads) is ignored with a plain message (/config still works);
#  - when boot.wim + boot.sdi next to the setup are used, their SHA-256 is shown (real install only - not run here).
# Dot-sourced by run-tests.ps1 (TSEC list). Uses "SnapKitSetup /silent /dryrun" (changes nothing).
Log "---- sec fix 23: automatic deploy config only when an administrator owns it"
$setup23 = Join-Path $bin 'SnapKitSetup.exe'
$ini23 = "[SnapKit]`r`nProtect=C`r`nStore=auto`r`nStoreGB=auto`r`nDailyTime=21:15`r`n"
foreach ($d in 'C:\sk23-admin', 'C:\sk23-user') { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null; Copy-Item $setup23 "$d\SnapKitSetup.exe" -Force; $ini23 | Set-Content "$d\snapkit-deploy.ini" -Encoding ascii -NoNewline }
icacls 'C:\sk23-admin\snapkit-deploy.ini' /setowner '*S-1-5-32-544' | Out-Null
icacls 'C:\sk23-user\snapkit-deploy.ini' /setowner '*S-1-5-32-545' | Out-Null
$ra = Run 'C:\sk23-admin\SnapKitSetup.exe' @('/silent', '/dryrun') $null 300
$ru = Run 'C:\sk23-user\SnapKitSetup.exe' @('/silent', '/dryrun') $null 300
$rc = Run 'C:\sk23-user\SnapKitSetup.exe' @('/silent', '/dryrun', '/config', 'C:\sk23-user\snapkit-deploy.ini') $null 300
Result 'sec23 A1: admin-owned snapkit-deploy.ini next to the setup is used automatically' ($ra.out -match 'Deploy config: C:\\sk23-admin\\snapkit-deploy\.ini' -and $ra.out -notmatch 'NOT used') (($ra.out -split "`n" | Select-String 'Deploy config|NOT used') -join ' ')
Result 'sec23 A2: one owned by a normal account (BUILTIN\Users) is ignored with a plain message, defaults used' ($ru.out -match 'snapkit-deploy\.ini next to SnapKitSetup\.exe NOT used' -and $ru.out -match 'not to an administrator' -and $ru.out -match 'Deploy config: none') (($ru.out -split "`n" | Select-String 'Deploy config|NOT used') -join ' ')
Result 'sec23 A3: given on purpose with /config it is used' ($rc.out -match 'Deploy config: C:\\sk23-user\\snapkit-deploy\.ini') (($rc.out -split "`n" | Select-String 'Deploy config') -join ' ')
foreach ($d in 'C:\sk23-admin', 'C:\sk23-user') { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
