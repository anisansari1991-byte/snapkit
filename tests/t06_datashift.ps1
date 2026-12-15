# ---------------------------------------------------------------- 0.6 feature 4: Data shift wizard (snapkit datashift)
# Standalone (needs only the smoke section): a fake OLD Windows 7 64-bit on its own VHDX (offline SOFTWARE hive with
# Uninstall keys 64 + 32-bit and ProfileList, users with NTUSER.DAT made with reg save, profile folders, Chrome / Edge /
# Firefox / Outlook data, Tally data) and a fake NEW Windows as a folder (Users\anis2, Users\ravi, files that clash).
Log "---- 0.6: data shift wizard (datashift) ----"
Update-HostStorageCache -ErrorAction SilentlyContinue
function DFree() { [char[]](72..89) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1 }
function DTime($f) { if (Test-Path -LiteralPath $f) { (Get-Item -LiteralPath $f -Force).LastWriteTimeUtc.ToString('o') } else { 'none' } }
function DSha($f) { if (Test-Path -LiteralPath $f) { (Get-FileHash -LiteralPath $f -Algorithm SHA1).Hash } else { 'none' } }
function DPut($f, $text, $utc) {
    New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null
    [IO.File]::WriteAllText($f, $text)
    if ($utc) { (Get-Item -LiteralPath $f -Force).LastWriteTimeUtc = $utc }
}
function DKey($sub) { [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub) }
function DSave($sub, $file) {
    New-Item -ItemType Directory -Force (Split-Path $file) | Out-Null
    & reg.exe save "HKCU\$sub" $file /y | Out-Null
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($sub, $false)
    return (Test-Path $file)
}
$EXP = [Microsoft.Win32.RegistryValueKind]::ExpandString; $DW = [Microsoft.Win32.RegistryValueKind]::DWord
$T0 = [datetime]::new(2025, 3, 1, 10, 0, 0, [DateTimeKind]::Utc)

# ---- the OLD Windows (on its own disk, like the old PC's drive attached to the new PC)
$hvO = "$vdir\dsold.vhdx"; $lO = DFree
DiskPart @("create vdisk file=`"$hvO`" maximum=600 type=expandable", "attach vdisk", "convert gpt", "create partition primary", "format fs=ntfs label=OLDWIN quick", "assign letter=$lO") | Out-Null
$O = "${lO}:"
New-Item -ItemType Directory -Force "$O\Windows\System32\config", "$O\Windows\SysWOW64" | Out-Null
$pe = New-Object byte[] 256; $pe[0] = 77; $pe[1] = 90; $pe[60] = 64; $pe[64] = 80; $pe[65] = 69; $pe[68] = 0x64; $pe[69] = 0x86
[IO.File]::WriteAllBytes("$O\Windows\System32\ntoskrnl.exe", $pe)
# SOFTWARE hive: version, profiles, programs (64-bit + 32-bit Uninstall keys, plus entries that must NOT be listed)
$k = DKey 'SkDsSw\Microsoft\Windows NT\CurrentVersion'; $k.SetValue('ProductName', 'Windows 7 Professional'); $k.SetValue('CurrentBuildNumber', '7601'); $k.SetValue('CSDVersion', 'Service Pack 1'); $k.SetValue('SystemRoot', 'C:\Windows'); $k.Close()
foreach ($p in @(@('S-1-5-21-11-22-33-1001', '%SystemDrive%\Users\anis'), @('S-1-5-21-11-22-33-1002', 'C:\Users\ravi'), @('S-1-5-21-11-22-33-1003', 'C:\OtherProfiles\sam'), @('S-1-5-18', '%systemroot%\system32\config\systemprofile'))) {
    $k = DKey "SkDsSw\Microsoft\Windows NT\CurrentVersion\ProfileList\$($p[0])"; $k.SetValue('ProfileImagePath', $p[1], $EXP); $k.Close()
}
function DProg($view, $id, $name, $ver, $pub, $extra) {
    $k = DKey ($(if ($view) { "SkDsSw\$view" } else { 'SkDsSw' }) + "\Microsoft\Windows\CurrentVersion\Uninstall\$id")
    if ($name) { $k.SetValue('DisplayName', $name) }; if ($ver) { $k.SetValue('DisplayVersion', $ver) }; if ($pub) { $k.SetValue('Publisher', $pub) }
    if ($extra) { foreach ($e in $extra.Keys) { if ($extra[$e] -is [int]) { $k.SetValue($e, $extra[$e], $DW) } else { $k.SetValue($e, $extra[$e]) } } }
    $k.Close()
}
DProg '' 'VLC media player' 'VLC media player' '3.0.20' 'VideoLAN'
DProg '' 'Notepad++' 'Notepad++ (64-bit x64)' '8.6' 'Notepad++ Team'
DProg '' 'WinRAR archiver' 'WinRAR 6.24 (64-bit)' '6.24.0' 'win.rar GmbH'
DProg '' '{TALLY-ERP9}' 'Tally.ERP 9' '6.6.3' 'Tally Solutions'
DProg '' 'KB4012212' 'Security Update for Windows (KB4012212)' '' 'Microsoft'
DProg '' 'HiddenRt' 'Hidden Runtime' '1.0' 'x' @{ SystemComponent = 1 }
DProg '' 'VlcChild' 'VLC Child Update' '1.0' 'x' @{ ParentKeyName = 'VLC media player' }
DProg '' 'NoName' '' '1.0' 'x'
DProg 'WOW6432Node' 'AnyDesk' 'AnyDesk' '8.0' 'AnyDesk Software GmbH'
DProg 'WOW6432Node' 'ZoomUMX' 'Zoom' '5.17' 'Zoom Video Communications'
DProg 'WOW6432Node' '{AC76BA86-7AD7}' 'Adobe Acrobat Reader DC' '23.008' 'Adobe Systems Incorporated'
$okSw = DSave 'SkDsSw' "$O\Windows\System32\config\SOFTWARE"
# user anis: Documents moved into OneDrive (inside the profile), Music on another drive, a per-user program, Outlook .pst catalog
$k = DKey 'SkDsNt\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
$k.SetValue('Personal', '%USERPROFILE%\OneDrive\Documents', $EXP); $k.SetValue('My Music', 'D:\Music', $EXP); $k.SetValue('Desktop', '%USERPROFILE%\Desktop', $EXP); $k.Close()
$k = DKey 'SkDsNt\Software\Microsoft\Windows\CurrentVersion\Uninstall\Telegram Desktop_is1'; $k.SetValue('DisplayName', 'Telegram Desktop'); $k.SetValue('DisplayVersion', '4.14'); $k.Close()
$k = DKey 'SkDsNt\Software\Microsoft\Office\16.0\Outlook\Search\Catalog'; $k.SetValue('C:\Mail\archive.pst', [byte[]](1, 0), [Microsoft.Win32.RegistryValueKind]::Binary); $k.SetValue('C:\Users\anis\OneDrive\Documents\Outlook Files\in.pst', [byte[]](1, 0), [Microsoft.Win32.RegistryValueKind]::Binary); $k.Close()
$okNt = DSave 'SkDsNt' "$O\Users\anis\NTUSER.DAT"
$k = DKey 'SkDsNt2\Software\Microsoft\Windows\CurrentVersion\Explorer'; $k.Close()
$okNt2 = DSave 'SkDsNt2' "$O\Users\ravi\NTUSER.DAT"
$A = "$O\Users\anis"
DPut "$A\Desktop\a.txt" 'desktop file of anis' $T0
DPut "$A\Desktop\sub\deep.txt" 'deep file' $T0
DPut "$A\Desktop\desktop.ini" "[.ShellClassInfo]`r`n" $T0
$long = "$A\Desktop\long" + ('\folder-with-a-long-name-0123456789' * 8); DPut "$long\far.txt" 'past MAX_PATH' $T0
DPut "$A\OneDrive\Documents\notes.txt" 'notes in OneDrive Documents' $T0
$rb = New-Object byte[] 300000; [System.Random]::new(7).NextBytes($rb); New-Item -ItemType Directory -Force "$A\OneDrive\Documents" | Out-Null
[IO.File]::WriteAllBytes("$A\OneDrive\Documents\report.docx", $rb); (Get-Item "$A\OneDrive\Documents\report.docx").LastWriteTimeUtc = $T0
DPut "$A\OneDrive\Documents\Outlook Files\in.pst" 'pst inside the profile' $T0
DPut "$A\Music\song.mp3" 'music' $T0
New-Item -ItemType Junction -Path "$A\OneDrive\Documents\My Music" -Target "$A\Music" | Out-Null
$sb = New-Object byte[] 2000000; [System.Random]::new(8).NextBytes($sb); New-Item -ItemType Directory -Force "$A\Downloads" | Out-Null
[IO.File]::WriteAllBytes("$A\Downloads\setup.exe", $sb); (Get-Item "$A\Downloads\setup.exe").LastWriteTimeUtc = $T0
DPut "$A\Downloads\same.txt" 'same on both' $T0
DPut "$A\Downloads\newer.txt" 'OLD version' $T0
DPut "$A\Downloads\older.txt" 'OLD but newer than the new PC copy' $T0
DPut "$A\Pictures\p1.jpg" 'jpeg' $T0
DPut "$A\AppData\Local\Google\Chrome\User Data\Local State" '{"profile":{}}' $T0
DPut "$A\AppData\Local\Google\Chrome\User Data\Default\Bookmarks" '{"roots":"old chrome"}' $T0
DPut "$A\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\data_0" 'cache - not copied' $T0
DPut "$A\AppData\Local\Google\Chrome\User Data\lockfile" 'lock' $T0
DPut "$A\AppData\Local\Microsoft\Edge\User Data\Default\Bookmarks" '{"roots":"old edge"}' $T0
DPut "$A\AppData\Roaming\Mozilla\Firefox\profiles.ini" "[Profile0]`r`nPath=Profiles/abc.default`r`n" $T0
DPut "$A\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\places.sqlite" 'firefox places' $T0
DPut "$A\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db" 'firefox keys' $T0
DPut "$A\AppData\Local\Microsoft\Outlook\anis.pst" 'outlook pst' $T0
DPut "$A\AppData\Local\Microsoft\Outlook\anis@example.com.ost" 'outlook ost' $T0
DPut "$A\AppData\Roaming\Microsoft\Signatures\Work.htm" '<p>Anis</p>' $T0
DPut "$O\Users\ravi\Desktop\r.txt" 'ravi desktop' $T0
DPut "$O\OtherProfiles\sam\Desktop\s.txt" 'sam' $T0
DPut "$O\Users\Public\Desktop\pub.txt" 'public - not copied' $T0
DPut "$O\Users\Default\Desktop\def.txt" 'default - not copied' $T0
DPut "$O\Mail\archive.pst" 'pst outside the profile' $T0
DPut "$O\TallyPrime\tally.ini" "[Tally]`r`nUser TDL=No`r`nData=C:\TallyPrime\Data`r`n" $T0
DPut "$O\TallyPrime\Data\10000\Company.900" 'company 10000' $T0
DPut "$O\TallyPrime\Data\10000\Tran.900" 'tran 10000' $T0
DPut "$O\TallyPrime\Data\10001\Company.900" 'company 10001 OLD' $T0
Result 'datashift: fake old Windows 7 64-bit (SOFTWARE + NTUSER.DAT hives, profiles, app data, Tally) on its own disk' ($okSw -and $okNt -and $okNt2 -and (Test-Path -LiteralPath "$long\far.txt") -and (Test-Path "$O\TallyPrime\Data\10000\Company.900"))

# ---- the NEW Windows (a folder): users anis2 + ravi already signed in once; clashing files; Edge already used; Tally company 10001 exists
$N = "$vdir\dsnew"; Remove-Item $N -Recurse -Force -ErrorAction SilentlyContinue
$N2 = "$N\Users\anis2"
DPut "$N2\Downloads\same.txt" 'same on both' $T0
DPut "$N2\Downloads\newer.txt" 'NEW PC version (newer)' $T0.AddDays(10)
DPut "$N2\Downloads\older.txt" 'NEW PC copy, older' $T0.AddDays(-10)
DPut "$N2\Desktop\desktop.ini" "[.ShellClassInfo]`r`nnew=1`r`n" $T0.AddDays(5)
DPut "$N2\AppData\Local\Microsoft\Edge\User Data\Default\Preferences" '{"new edge":1}' $T0.AddDays(10)
New-Item -ItemType Directory -Force "$N\Users\ravi\Desktop" | Out-Null
DPut "$N\TallyPrime\Data\10001\Company.900" 'company 10001 NEW' $T0.AddDays(10)
$shaNewer = DSha "$N2\Downloads\newer.txt"; $shaOlder = DSha "$N2\Downloads\older.txt"; $shaEdge = DSha "$N2\AppData\Local\Microsoft\Edge\User Data\Default\Preferences"

# ---- usage, refusals
$r = Run $sk @(); Result 'datashift: usage lists snapkit datashift (--user old=new, --list-apps, --winget)' ($r.out -match 'snapkit datashift <#\|E:\|folder> \[--user old=new' -and $r.out -match '--list-apps' -and $r.out -match '--winget')
$r = Run $sk @('datashift', 'C:', '--dryrun'); Result 'datashift: the running Windows as source is refused (exit 51)' ($r.code -eq 51 -and $r.out -match 'running now')
$r = Run $sk @('datashift', "$vdir\no-such-old-pc", '--dryrun'); Result 'datashift: missing source refused (exit 50)' ($r.code -eq 50)
New-Item -ItemType Directory -Force "$vdir\dsempty" | Out-Null
$r = Run $sk @('datashift', "$vdir\dsempty", '--to', $N, '--dryrun'); Result 'datashift: folder without Users / Windows refused (exit 50)' ($r.code -eq 50)
$r = Run $sk @('datashift', $O, '--to', $O, '--dryrun'); Result 'datashift: source = target refused (exit 51)' ($r.code -eq 51)
$r = Run $sk @('datashift', $O, '--to', $N, '--user', 'nobody=x', '--dryrun')
Result 'datashift: unknown old user refused (exit 57), lists users incl. ProfileList one outside Users (anis, ravi, sam; not Public/Default)' ($r.code -eq 57 -and $r.out -match 'anis' -and $r.out -match 'ravi' -and $r.out -match 'sam' -and $r.out -notmatch 'Public|Default')
$r = Run $sk @('datashift', $O, '--to', $N, '--user', 'anis=ghost', '--dryrun'); Result 'datashift: new user without a profile refused (exit 52, sign in once first)' ($r.code -eq 52 -and $r.out -match 'sign in once')

# ---- software list from the offline SOFTWARE hive (64 + 32-bit keys) + NTUSER.DAT, winget ids
$r = Run $sk @('datashift', $O, '--to', $N, '--list-apps'); $la = $r.out
Result 'datashift --list-apps: old Windows read from the offline hive (Windows 7 Professional SP1 build 7601 64-bit)' ($r.code -eq 0 -and $la -match 'Old Windows: Windows 7 Professional Service Pack 1 \(build 7601\) 64-bit')
Result 'datashift --list-apps: 64-bit + 32-bit + per-user programs, free ones with winget id' ($la -match 'VLC media player.*free: winget install --id VideoLAN\.VLC' -and $la -match 'Notepad\+\+ \(64-bit x64\).*Notepad\+\+\.Notepad\+\+' -and
    $la -match 'AnyDesk\s.*32-bit.*AnyDesk\.AnyDesk' -and $la -match 'Zoom\s.*Zoom\.Zoom' -and $la -match 'Adobe Acrobat Reader DC.*Adobe\.Acrobat\.Reader\.64-bit' -and $la -match 'Telegram Desktop.*user anis.*Telegram\.TelegramDesktop')
Result 'datashift --list-apps: paid apps listed without winget; updates, system components, child entries left out' ($la -match "WinRAR 6\.24 \(64-bit\).*maker's site" -and $la -match "Tally\.ERP 9.*maker's site" -and $la -notmatch 'Security Update|Hidden Runtime|VLC Child Update')
Result 'datashift --list-apps: 8 programs, 6 free with winget; says programs do not move + version/bitness unchanged' ($la -match '8 program\(s\) found on the old Windows; 6 of them' -and $la -match 'installed programs' -and $la -match '32/64-bit' -and $la -match 'Developed by Anis Ansari')
$r = Run $sk @('datashift', $O, '--to', $N, '--list-apps', '--tsv'); Result 'datashift --list-apps --tsv: 8 tab rows' ($r.code -eq 0 -and @($r.out -split "`n" | Where-Object { ($_ -split "`t").Count -eq 6 }).Count -eq 8)
$r = Run (Join-Path $bin 'snapkit32.exe') @('datashift', $O, '--to', $N, '--list-apps'); Result 'datashift --list-apps (32-bit engine): same list' ($r.code -eq 0 -and $r.out -match '8 program\(s\) found' -and $r.out -match 'AnyDesk\.AnyDesk')
$env:SK_WINGET = 'none'
$r = Run $sk @('datashift', $O, '--to', $N, '--winget', '--yes'); Result 'datashift --winget without winget (Windows 7 / old Windows 10): only the list, exit 0' ($r.code -eq 0 -and $r.out -match 'winget is not on this Windows' -and $r.out -match 'VLC media player')
$wgLog = "$vdir\dswinget.log"; Remove-Item $wgLog -ErrorAction SilentlyContinue
"@echo %*>>`"$wgLog`"`r`n@exit /b 0`r`n" | Set-Content "$vdir\fake-winget.cmd" -Encoding ascii
$env:SK_WINGET = "$vdir\fake-winget.cmd"
$r = Run $sk @('datashift', $O, '--to', $N, '--winget', '--dryrun'); Result 'datashift --winget --dryrun: 6 install commands shown, nothing run' ($r.code -eq 0 -and ([regex]::Matches($r.out, 'winget install --id ')).Count -ge 6 -and -not (Test-Path $wgLog))
$r = Run $sk @('datashift', $O, '--to', $N, '--winget'); Result 'datashift --winget without --yes: asks, closed input -> cancelled (exit 1)' ($r.code -eq 1 -and -not (Test-Path $wgLog))
$r = Run $sk @('datashift', $O, '--to', $N, '--winget', '--yes') $null 300
$wl = if (Test-Path $wgLog) { Get-Content $wgLog -Raw } else { '' }
Result 'datashift --winget --yes: winget install --id ... --silent for the 6 free apps only' ($r.code -eq 0 -and @($wl -split "`n" | Where-Object { $_ -match '^install --id \S+ -e --silent --accept-package-agreements' }).Count -eq 6 -and
    $wl -match 'VideoLAN\.VLC' -and $wl -match 'Notepad\+\+\.Notepad\+\+' -and $wl -match 'AnyDesk\.AnyDesk' -and $wl -match 'Zoom\.Zoom' -and $wl -match 'Adobe\.Acrobat\.Reader\.64-bit' -and $wl -match 'Telegram\.TelegramDesktop' -and $wl -notmatch 'WinRAR|Tally') "log lines: $(@($wl -split "`n").Count)"
Remove-Item Env:\SK_WINGET -ErrorAction SilentlyContinue

# ---- dry run: plan, notes, nothing written
$args1 = @('datashift', $O, '--to', $N, '--user', 'anis=anis2', '--user', 'ravi')
$r = Run $sk ($args1 + @('--dryrun')); $dr = $r.out
Result 'datashift --dryrun: exit 0, plan, says programs do not move + 32/64-bit unchanged, credit' ($r.code -eq 0 -and $dr -match 'Plan:' -and $dr -match 'Dry run - nothing was copied' -and $dr -match 'does NOT move' -and $dr -match '32/64-bit' -and $dr -match 'Developed by Anis Ansari')
Result 'datashift --dryrun: Documents found in OneDrive\Documents (old NTUSER.DAT), Music on another drive reported' ($dr -match 'Documents \(was OneDrive\\Documents\)' -and $dr -match 'Music of anis was kept in D:\\Music')
Result 'datashift --dryrun: notes - Edge already used (saved aside), Tally company 10001 exists, .ost not copied, Chrome passwords locked' ($dr -match 'Microsoft Edge is already used on this Windows' -and $dr -match 'Tally company 10001 already exists' -and $dr -match '\.ost file\(s\) of anis not copied' -and $dr -match 'Chrome / Edge saved passwords')
Result 'datashift --dryrun: clashes planned (1 newer kept, 1 saved as (old PC)), nothing written' ($dr -match 'KEPT .*newer\.txt' -and $dr -match 'RENAMED .*older\.txt' -and -not (Test-Path "$N2\Desktop\a.txt") -and -not (Test-Path "$N2\Desktop\SnapKit data shift report.txt") -and -not (Test-Path "$N\TallyPrime\Data\10000"))
$r = Run $sk $args1; Result 'datashift without --yes: asks, closed input -> cancelled (exit 1), nothing copied' ($r.code -eq 1 -and -not (Test-Path "$N2\Desktop\a.txt"))

# ---- the real data shift
$t0 = Get-Date
$r = Run $sk ($args1 + @('--yes')) $null 600; $ro = $r.out
Result 'datashift: real run exit 0' ($r.code -eq 0 -and $ro -match 'Done:') ("{0:N0}s" -f ((Get-Date) - $t0).TotalSeconds)
Result 'datashift: Desktop files copied (sub folders, file past MAX_PATH), new desktop.ini kept' ((DSha "$N2\Desktop\a.txt") -eq (DSha "$A\Desktop\a.txt") -and (Test-Path "$N2\Desktop\sub\deep.txt") -and
    (Test-Path -LiteralPath ($long.Replace($A, $N2) + '\far.txt')) -and (Get-Content "$N2\Desktop\desktop.ini" -Raw) -match 'new=1')
Result 'datashift: OneDrive\Documents of the old PC -> Documents (identical), junction "My Music" not followed' ((DSha "$N2\Documents\report.docx") -eq (DSha "$A\OneDrive\Documents\report.docx") -and (Test-Path "$N2\Documents\notes.txt") -and -not (Test-Path "$N2\Documents\My Music"))
Result 'datashift: file time kept (setup.exe last-write time + content)' ((DSha "$N2\Downloads\setup.exe") -eq (DSha "$A\Downloads\setup.exe") -and (DTime "$N2\Downloads\setup.exe") -eq (DTime "$A\Downloads\setup.exe")) "new $(DTime "$N2\Downloads\setup.exe") old $(DTime "$A\Downloads\setup.exe") T0 $($T0.ToString('o')) sha $(DSha "$N2\Downloads\setup.exe") / $(DSha "$A\Downloads\setup.exe")"
Result 'datashift: never overwrites - newer file kept, older one kept + old copy saved as "older (old PC).txt"' ((DSha "$N2\Downloads\newer.txt") -eq $shaNewer -and (DSha "$N2\Downloads\older.txt") -eq $shaOlder -and
    (DSha "$N2\Downloads\older (old PC).txt") -eq (DSha "$A\Downloads\older.txt") -and -not (Test-Path "$N2\Downloads\newer (old PC).txt") -and -not (Test-Path "$N2\Downloads\same (old PC).txt"))
Result 'datashift: Pictures + Music copied; other old user ravi -> ravi; Public / Default not copied' ((Test-Path "$N2\Pictures\p1.jpg") -and (Test-Path "$N2\Music\song.mp3") -and (Test-Path "$N\Users\ravi\Desktop\r.txt") -and -not (Test-Path "$N\Users\Public") -and -not (Test-Path "$N\Users\Default"))
$cu = "$N2\AppData\Local\Google\Chrome\User Data"
Result 'datashift: Chrome profile copied whole (Bookmarks, Local State), cache + lock file left out' ((DSha "$cu\Default\Bookmarks") -eq (DSha "$A\AppData\Local\Google\Chrome\User Data\Default\Bookmarks") -and (Test-Path "$cu\Local State") -and -not (Test-Path "$cu\Default\Cache") -and -not (Test-Path "$cu\lockfile"))
Result 'datashift: Edge already used here -> new Edge untouched, old profile in SnapKit Data Shift\Microsoft Edge' ((DSha "$N2\AppData\Local\Microsoft\Edge\User Data\Default\Preferences") -eq $shaEdge -and -not (Test-Path "$N2\AppData\Local\Microsoft\Edge\User Data\Default\Bookmarks") -and
    (Test-Path "$N2\SnapKit Data Shift\Microsoft Edge\Default\Bookmarks"))
Result 'datashift: Firefox profile (profiles.ini, places, key4.db) copied' ((Test-Path "$N2\AppData\Roaming\Mozilla\Firefox\profiles.ini") -and (Test-Path "$N2\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db"))
Result 'datashift: Outlook .pst + signatures copied, .ost not; .pst outside the profile (from the old Outlook catalog) -> Documents\Outlook Files\from old PC' ((Test-Path "$N2\AppData\Local\Microsoft\Outlook\anis.pst") -and -not (Test-Path "$N2\AppData\Local\Microsoft\Outlook\anis@example.com.ost") -and
    (Test-Path "$N2\AppData\Roaming\Microsoft\Signatures\Work.htm") -and (DSha "$N2\Documents\Outlook Files\from old PC\archive.pst") -eq (DSha "$O\Mail\archive.pst") -and (Test-Path "$N2\Documents\Outlook Files\in.pst"))
Result 'datashift: Tally data (tally.ini Data=) - company 10000 copied, existing 10001 untouched + old one saved aside' ((DSha "$N\TallyPrime\Data\10000\Tran.900") -eq (DSha "$O\TallyPrime\Data\10000\Tran.900") -and (Get-Content "$N\TallyPrime\Data\10001\Company.900" -Raw) -match 'NEW' -and
    (Get-Content "$N\SnapKit Data Shift\Tally\TallyPrime\Data\10001\Company.900" -Raw) -match 'OLD')
$rep = "$N2\Desktop\SnapKit data shift report.txt"; $rt = if (Test-Path $rep) { Get-Content $rep -Raw } else { '' }
Result 'datashift: report on the new user''s Desktop (credit, KEPT + RENAMED lines, programs-do-not-move note)' ($rt -match 'Developed by Anis Ansari' -and $rt -match 'KEPT .*newer\.txt' -and $rt -match 'RENAMED .*older\.txt' -and $rt -match 'does NOT move' -and $ro -match 'Report: ')

# ---- second run: nothing doubled
$r = Run $sk ($args1 + @('--yes')) $null 600
$dup = @(Get-ChildItem $N -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\(old PC 2\)' })
Result 'datashift: second run copies nothing new (0 files, no "(old PC 2)", Chrome not saved aside again)' ($r.code -eq 0 -and $r.out -match 'Done: 0 file\(s\)' -and $dup.Count -eq 0 -and -not (Test-Path "$N2\SnapKit Data Shift\Google Chrome"))
# ---- --replace-appdata: the new Edge profile is renamed (kept), the old one copied in
$r = Run $sk @('datashift', $O, '--to', $N, '--user', 'anis=anis2', '--replace-appdata', '--yes') $null 600
$eu = "$N2\AppData\Local\Microsoft\Edge\User Data"
Result 'datashift --replace-appdata: new Edge kept as "User Data.before-datashift", old Edge profile in place' ($r.code -eq 0 -and (DSha "$eu.before-datashift\Default\Preferences") -eq $shaEdge -and (Test-Path "$eu\Default\Bookmarks"))

# ---- from a SNAPSHOT of the old drive (read with SnapKit's own NTFS reader, nothing mounted)
$st = "$vdir\dsstore"; New-Item -ItemType Directory -Force $st | Out-Null
$r = Run $sk @('create', $O, '--store', $st, '--keep', '0', '--desc', 'old pc') $null 600
$N3 = "$vdir\dsnew2"; Remove-Item $N3 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$N3\Users\anis" | Out-Null
$r2 = Run $sk @('datashift', '1', '--store', $st, '--to', $N3, '--list-apps')
Result 'datashift from a snapshot: software list read from the snapshot''s SOFTWARE hive' ($r.code -eq 0 -and $r2.code -eq 0 -and $r2.out -match '8 program\(s\) found' -and $r2.out -match 'snapshot #1')
$r = Run $sk @('datashift', '1', '--store', $st, '--to', $N3, '--yes') $null 600
Result 'datashift from a snapshot: default mapping anis -> anis, Desktop + OneDrive Documents + Chrome + Tally copied with times' ($r.code -eq 0 -and (DSha "$N3\Users\anis\Desktop\a.txt") -eq (DSha "$A\Desktop\a.txt") -and
    (DSha "$N3\Users\anis\Documents\report.docx") -eq (DSha "$A\OneDrive\Documents\report.docx") -and (Test-Path "$N3\Users\anis\AppData\Local\Google\Chrome\User Data\Default\Bookmarks") -and
    (Test-Path "$N3\TallyPrime\Data\10001\Company.900") -and (DTime "$N3\Users\anis\Desktop\a.txt") -eq (DTime "$A\Desktop\a.txt")) "exit $($r.code) a.txt $(DTime "$N3\Users\anis\Desktop\a.txt") / $(DTime "$A\Desktop\a.txt") sha $(DSha "$N3\Users\anis\Desktop\a.txt") / $(DSha "$A\Desktop\a.txt") docx $(DSha "$N3\Users\anis\Documents\report.docx") / $(DSha "$A\OneDrive\Documents\report.docx") chrome $(Test-Path "$N3\Users\anis\AppData\Local\Google\Chrome\User Data\Default\Bookmarks")"
Result 'datashift from a snapshot: old users without a same-name user reported (ravi, sam)' ($r.out -match 'Old user ravi has no user of the same name' -and $r.out -match 'Old user sam')

# ---- GUI wizard (EN + AR, from the GUI selftest logs of the smoke section)
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $gl = "$logs\gui-selftest-$gx.txt"; $t = if (Test-Path $gl) { Get-Content $gl -Raw } else { '' }
    Result "GUI $gx : Data shift wizard EN + AR (RTL), programs-do-not-move text, command line" (([regex]::Matches($t, 'PASS\s+0\.6: Data shift wizard \(old')).Count -eq 2 -and
        ([regex]::Matches($t, 'PASS\s+0\.6: Data shift wizard says')).Count -eq 2 -and $t -match 'PASS\s+0\.6: Data shift wizard command line')
}
DiskPart @("select vdisk file=`"$hvO`"", "detach vdisk") | Out-Null
