# ---------------------------------------------------------------- self-check fix (2026-12-24)
# Real Win10 32-bit PC, TEST build New 2 installed (setup reused the store of the earlier install): after closing and opening
# the window app again the title said "Stopped" and the popup "the SnapKit program file was changed or damaged", although
# the file was the original. The self-check opened its own file sharing READ only: while any other program held the file
# with write or DELETE access (scanner, indexer, setup, a second start) the open failed and "could not read" was reported as
# "changed". Checks (licence gate ON, own marker tag):
#  P. the mechanism: with a DELETE-access handle held on the engine, an open that shares READ only fails (old check)
#  A. fresh install (SnapKitSetup /silent, hidden store, MBR test disk): 64 + 32-bit engines, two starts each, then 8
#     parallel starts (like the window app opening) -> never "changed"; again while another program holds the file
#  B. a copy that cannot be read at all (held exclusively) -> NOT "changed", trial goes on, the reason is shown + logged
#  C. a really modified engine (64 + 32-bit) -> still refused (87) with the reason (path + SHA-256)
#  D. reinstall over an OLDER build (a different, correctly stamped engine) that reuses the store: the new engine replaces
#     it, starts twice + in parallel -> never "changed"; installed GUI selftest passes
#  F. snapshots (full + incremental) never add a partition and never give the hidden store a drive letter; a letter left on
#     the hidden store (setup stopped half way) is removed by the next snapshot
#  G. a second SNAPSTORE partition left by an earlier install: listed as unused, snapshots still go to the store in use,
#     'remove-unused' deletes only it and the data drive gets the space back; window answers via test hook
#  E. PC clock 12 days behind (CMOS battery) from the start -> trial, not "changed" / "clock"; set back after SnapKit saw the
#     right date -> "clock" with both dates (the real reason, never "program changed")
Log "---- self-check fix: a genuine install / reinstall never reports 'program file changed' ----"
$sc = "$vdir\sc"; Remove-Item $sc -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$sc\s", "$sc\mod", "$sc\old", "$sc\held" | Out-Null
$ip = "$env:ProgramFiles\SnapKit"; $ipe = "$ip\snapkit64.exe"; $ipe32 = "$ip\snapkit32.exe"
$reS = Test-Path 'S:\'
foreach ($f in 'store','sys','usb','deploy','sec2','sec7','sec9','vw','ria','rib','sca') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
Remove-Item "$vdir\sca.vhdx" -Force -ErrorAction SilentlyContinue
$free = @([char[]]'GHIJKLMNOPQRUVWXYZ' | Where-Object { -not (Test-Path "$($_):\") }); $G = $free[0]
Copy-Item (Join-Path $bin 'SnapKitSetup.exe') "$sc\s\SnapKitSetup.exe" -Force
[IO.File]::WriteAllBytes("$sc\s\boot.wim", [byte[]](1..64)); [IO.File]::WriteAllBytes("$sc\s\boot.sdi", [byte[]](1..64))
Add-Type -Namespace ScNative -Name K -MemberDefinition '[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);' -ErrorAction SilentlyContinue
# a handle like a scanner / indexer keeps: DELETE + read attributes, sharing everything
function ScHold($path) { return [ScNative.K]::CreateFileW($path, 0x00010080, 7, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero) }
function ScState($out) { $l = ($out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1); if ($l) { return ($l -split "`t")[0] }; return '?' }
function ScPar($exe, $n, $tag) {
    $ps = @(); for ($i = 0; $i -lt $n; $i++) { $ps += Start-Process $exe -ArgumentList @('license', 'status', '--tsv') -RedirectStandardOutput "$sc\par-$tag-$i.txt" -RedirectStandardError "$sc\par-$tag-$i.err" -NoNewWindow -PassThru }
    $ps | Wait-Process -Timeout 180 -ErrorAction SilentlyContinue
    $st = @(); for ($i = 0; $i -lt $n; $i++) {
        $x = ScState ((Get-Content "$sc\par-$tag-$i.txt" -Raw -ErrorAction SilentlyContinue) + '')
        if ($x -eq '?') {   # no status line: keep the exit code + error text in the log (an empty answer is not the tamper bug)
            $er = ((Get-Content "$sc\par-$tag-$i.err" -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+', ' '
            $ou = ((Get-Content "$sc\par-$tag-$i.txt" -Raw -ErrorAction SilentlyContinue) + '').Trim() -replace '\s+', ' '
            Log "  parallel $tag #$i gave no status line: exit $($ps[$i].ExitCode) out='$ou' err='$er'"
            if ("$er $ou" -match 'changed or damaged|not the original file' -or $ps[$i].ExitCode -eq 87) { $x = 'changed' }
        }
        $st += $x
    }
    Log "  parallel $tag : $($st -join ',')"
    return ,$st
}
# stamp a changed engine copy like tools/stamp_selfhash.py (= a different, valid SnapKit build)
function ScStamp($path) {
    $b = [IO.File]::ReadAllBytes($path); $mark = [Text.Encoding]::ASCII.GetBytes("SKSELFHASH-V1") + [byte[]](0, 0, 0)
    $s = [Text.Encoding]::GetEncoding(28591).GetString($b); $at = $s.IndexOf([Text.Encoding]::GetEncoding(28591).GetString($mark))
    if ($at -lt 0) { return $false }
    for ($i = 0; $i -lt 32; $i++) { $b[$at + 16 + $i] = 0 }
    $pe = [BitConverter]::ToUInt32($b, 0x3C); $opt = $pe + 24; $magic = [BitConverter]::ToUInt16($b, $opt)
    $sec = $opt + $(if ($magic -eq 0x20B) { 112 } else { 96 }) + 32; $cert = [BitConverter]::ToUInt32($b, $sec)
    $end = if ($cert -and $cert -le $b.Length) { $cert } else { $b.Length }
    $g = [byte[]]$b.Clone(); for ($i = 0; $i -lt 4; $i++) { $g[$opt + 64 + $i] = 0 }; for ($i = 0; $i -lt 8; $i++) { $g[$sec + $i] = 0 }
    $h = [Security.Cryptography.SHA256]::Create().ComputeHash($g, 0, $end)
    [Array]::Copy($h, 0, $b, $at + 16, 32); [IO.File]::WriteAllBytes($path, $b); return $true
}
function ScFlip($path) {
    $tb = [IO.File]::ReadAllBytes($path)
    $at = [Text.Encoding]::GetEncoding(28591).GetString($tb).IndexOf('Meta Platforms')       # a text byte, never executed
    if ($at -lt 0) { $at = 2 * [Text.Encoding]::Unicode.GetString($tb, 0, $tb.Length - ($tb.Length % 2)).IndexOf('Meta Platforms') }
    if ($at -lt 0) { $at = [int]($tb.Length / 2) }
    $tb[$at] = $tb[$at] -bxor 0x20; [IO.File]::WriteAllBytes($path, $tb)
}
function ScSetup($ini, $tag) {
    $ini | Set-Content "$sc\$tag.ini" -Encoding ascii
    return (Run "$sc\s\SnapKitSetup.exe" @('/silent', '/config', "$sc\$tag.ini", '/log', "$logs\sc-$tag.log") $null 1200)
}

# ---- P. the mechanism behind the false "changed"
$h = ScHold (Join-Path $bin 'snapkit64.exe')
$oldOpen = 'ok'; try { $fs = [IO.File]::Open((Join-Path $bin 'snapkit64.exe'), 'Open', 'Read', 'Read'); $fs.Close() } catch { $oldOpen = $_.Exception.Message }
$newOpen = 'ok'; try { $fs = [IO.File]::Open((Join-Path $bin 'snapkit64.exe'), 'Open', 'Read', 'ReadWrite, Delete'); $fs.Close() } catch { $newOpen = $_.Exception.Message }
if ($h -and -not $h.IsInvalid) { $h.Close() }
Result 'sc P: a DELETE-access handle on the engine makes a READ-only-sharing open fail (old self-check), an open sharing everything works (new)' ($oldOpen -ne 'ok' -and $newOpen -eq 'ok') "old: $oldOpen / new: $newOpen"

# ---- A. fresh install
DiskPart @("create vdisk file=`"$vdir\sca.vhdx`" maximum=9000 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary size=300", "format fs=ntfs label=SSYS quick",
           "create partition primary size=7000", "format fs=ntfs label=SDATA quick", "assign letter=$G") | Out-Null
Start-Sleep 2
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 20 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
$ini = "[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=2`r`nDailyTime=none`r`n"
$r = ScSetup $ini 'a1'
Result 'sc A1: fresh install exit 0, 64 + 32-bit engines installed' ($r.code -eq 0 -and (Test-Path $ipe) -and (Test-Path $ipe32)) "exit $($r.code)"
$env:SK_LIC_TEST_BYPASS = '0'; $env:SK_LIC_TEST_TAG = 'sc'; Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue
$a = @(); foreach ($e in $ipe, $ipe32, $ipe, $ipe32) { $x = Run $e @('license', 'status', '--tsv'); $a += "$(ScState $x.out)/$($x.code)" }
Result 'sc A2: installed engines (64 + 32-bit) started twice each: trial, never "changed"' (($a | Where-Object { $_ -ne 'trial/0' }).Count -eq 0) ($a -join ' ')
$p64 = ScPar $ipe 8 'a64'; $p32 = ScPar $ipe32 8 'a32'
Result 'sc A3: 8 + 8 engines started at the same time (like the window app opening): none says "changed" (an empty answer is logged with its exit code)' (@($p64 + $p32 | Where-Object { $_ -ne 'trial' -and $_ -ne '?' }).Count -eq 0 -and @($p64 + $p32 | Where-Object { $_ -eq 'trial' }).Count -ge 14) "$($p64 -join ',') | $($p32 -join ',')"
$h1 = ScHold $ipe; $h2 = ScHold $ipe32
$x1 = Run $ipe @('license', 'status', '--tsv'); $x2 = Run $ipe32 @('license', 'status', '--tsv'); $ph = ScPar $ipe32 4 'ah'
foreach ($hh in $h1, $h2) { if ($hh -and -not $hh.IsInvalid) { $hh.Close() } }
Result 'sc A4: while another program holds the engine files (delete access, like a scanner): still trial, not "changed"' ((ScState $x1.out) -eq 'trial' -and (ScState $x2.out) -eq 'trial' -and @($ph | Where-Object { $_ -ne 'trial' -and $_ -ne '?' }).Count -eq 0 -and $x1.out -notmatch 'changed') "$(ScState $x1.out) $(ScState $x2.out) $($ph -join ',')"

# ---- F. snapshots never create a partition / never show the store
function ScDisk { (Get-Disk | Where-Object { $_.Location -eq "$vdir\sca.vhdx" } | Select-Object -First 1).Number }
function ScParts { Update-HostStorageCache -ErrorAction SilentlyContinue; @(Get-Partition -DiskNumber (ScDisk) -ErrorAction SilentlyContinue | Sort-Object Offset) }
function ScStoreLetters { @(Get-CimInstance Win32_Volume | Where-Object { $_.Label -eq 'SNAPSTORE' -and $_.DriveLetter }).Count }
$env:SK_LIC_TEST_BYPASS = '1'
$pc0 = (ScParts).Count; $lt0 = ScStoreLetters
$f1 = Run $ipe @('create', "${G}:", '--store', 'auto', '--desc', 'sc full'); $f2 = Run $ipe @('create', "${G}:", '--store', 'auto', '--desc', 'sc incr')
$fl = Run $ipe @('list', '--store', 'auto')
Result 'sc F1: two more snapshots (incremental on the setup snapshot): no new partition, the hidden store got no drive letter' ($f1.code -eq 0 -and $f2.code -eq 0 -and (ScParts).Count -eq $pc0 -and (ScStoreLetters) -eq 0 -and $lt0 -eq 0 -and $fl.out -match 'sc incr' -and $f2.out -match 'Incremental: only chunks changed') "parts $pc0 -> $((ScParts).Count), letters $lt0 -> $(ScStoreLetters)"
$sv = (Get-CimInstance Win32_Volume | Where-Object { $_.Label -eq 'SNAPSTORE' } | Select-Object -First 1)
$freeL = @([char[]]'KLMNOPQRUVWXYZ' | Where-Object { -not (Test-Path "$($_):\") })[0]
if ($sv) { & mountvol.exe "${freeL}:" $sv.DeviceID | Out-Null }
$lt1 = ScStoreLetters
$f3 = Run $ipe @('create', "${G}:", '--store', 'auto', '--desc', 'sc letter')
Result 'sc F2: a drive letter left on the hidden store (setup stopped half way) is removed by the next snapshot' ($lt1 -eq 1 -and $f3.code -eq 0 -and (ScStoreLetters) -eq 0 -and (ScParts).Count -eq $pc0) "letter before $lt1 after $(ScStoreLetters)"
$env:SK_LIC_TEST_BYPASS = '0'

# ---- B. a file that cannot be read at all: not tampering
Copy-Item $ipe "$sc\held\h64.exe" -Force
$fs = [IO.File]::Open("$sc\held\h64.exe", 'Open', 'Read', 'None')
$env:SK_LIC_TEST_SELFPATH = "$sc\held\h64.exe"
$x = Run $ipe @('license', 'status'); $xt = Run $ipe @('license', 'status', '--tsv')
Remove-Item Env:SK_LIC_TEST_SELFPATH; $fs.Close()
$ll = Get-Content "$env:ProgramData\SnapKit\license.log" -Raw -ErrorAction SilentlyContinue
Result 'sc B1: program file locked by another program: NOT "changed" - trial goes on, the real reason is shown (in use) + logged' ($x.code -eq 0 -and (ScState $xt.out) -eq 'trial' -and $x.out -match 'self-check could not run this time' -and $x.out -match 'Windows error 32' -and $x.out -notmatch 'STOPPED' -and $ll -match 'self-check skipped') "exit $($x.code)"

# ---- C. a really modified engine is still refused
Copy-Item $ipe "$sc\mod\snapkit64.exe" -Force; Copy-Item $ipe32 "$sc\mod\snapkit32.exe" -Force
ScFlip "$sc\mod\snapkit64.exe"; ScFlip "$sc\mod\snapkit32.exe"
$m1 = Run "$sc\mod\snapkit64.exe" @('license', 'status'); $m2 = Run "$sc\mod\snapkit32.exe" @('license', 'status'); $m3 = Run "$sc\mod\snapkit64.exe" @('create', "${G}:", '--store', 'auto')
Result 'sc C1: modified engine (64 + 32-bit) still refused (87), message names the reason (not the original file, path + SHA-256)' ($m1.code -eq 87 -and $m2.code -eq 87 -and $m3.code -eq 87 -and $m1.out -match 'not the original file from setup' -and $m1.out -match 'Reason: the content of .*snapkit64.exe.* is not the original build: SHA-256' -and $m2.out -match 'snapkit32.exe') "$($m1.code) $($m2.code) $($m3.code)"
$t1 = Run "$sc\mod\snapkit64.exe" @('license', 'status', '--tsv')
Result 'sc C2: --tsv of the modified engine: state changed + the reason field for the window app' ((ScState $t1.out) -eq 'changed' -and $t1.out -match 'is not the original build') ''

# ---- D. reinstall over an OLDER build that reuses the store
Copy-Item $ipe "$sc\old\snapkit64.exe" -Force; Copy-Item $ipe32 "$sc\old\snapkit32.exe" -Force
ScFlip "$sc\old\snapkit64.exe"; ScFlip "$sc\old\snapkit32.exe"
$okStamp = (ScStamp "$sc\old\snapkit64.exe") -and (ScStamp "$sc\old\snapkit32.exe")
$o1 = Run "$sc\old\snapkit64.exe" @('license', 'status', '--tsv')
Result 'sc D0: "older build" = a different engine with its own valid stamp (passes its self-check)' ($okStamp -and (ScState $o1.out) -eq 'trial') "$(ScState $o1.out)"
$env:SK_LIC_TEST_BYPASS = '1'
Run $ipe @('progfiles', 'unlock') | Out-Null   # self-repair (2026-12-24): the program folder is locked after setup
Copy-Item "$sc\old\snapkit64.exe" $ipe -Force; Copy-Item "$sc\old\snapkit32.exe" $ipe32 -Force
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/keep') $null 600
$r = ScSetup $ini 'd1'
$same64 = (Get-FileHash $ipe).Hash -eq (Get-FileHash (Join-Path $bin 'snapkit64.exe')).Hash; $same32 = (Get-FileHash $ipe32).Hash -eq (Get-FileHash (Join-Path $bin 'snapkit32.exe')).Hash
Result 'sc D1: reinstall exit 0, store from the earlier install reused, the NEW engines replaced the older ones' ($r.code -eq 0 -and $r.out -match 'Found the SnapKit snapshot store from an earlier install' -and $same64 -and $same32) "exit $($r.code) same64=$same64 same32=$same32"
$env:SK_LIC_TEST_BYPASS = '0'
$a = @(); foreach ($e in $ipe, $ipe32, $ipe, $ipe32) { $x = Run $e @('license', 'status', '--tsv'); $a += "$(ScState $x.out)/$($x.code)" }
$pd = ScPar $ipe32 8 'd32'
Result 'sc D2: after the reinstall: engines started twice + 8 at once -> trial (same trial, not restarted), never "changed"' (($a | Where-Object { $_ -ne 'trial/0' }).Count -eq 0 -and @($pd | Where-Object { $_ -ne 'trial' -and $_ -ne '?' }).Count -eq 0 -and @($pd | Where-Object { $_ -eq 'trial' }).Count -ge 7) "$($a -join ' ') | $($pd -join ',')"
$glog = "$logs\gui-selftest-sc.txt"
$p = Start-Process "$ip\SnapKit.exe" -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
$gt = Get-Content $glog -Raw -ErrorAction SilentlyContinue
Result 'sc D3: installed window app (32-bit) selftest passes, toolbar labels fit (EN + AR)' ($p.ExitCode -eq 0 -and $gt -match '\b0 failure' -and $gt -match 'PASS  toolbar: every Arabic button label fits') "exit $($p.ExitCode)"

# ---- G. a leftover SNAPSTORE partition from an earlier install
$env:SK_LIC_TEST_BYPASS = '1'
$dn = ScDisk
Resize-Partition -DriveLetter $G -Size ((Get-Partition -DriveLetter $G).Size - 800MB) -ErrorAction SilentlyContinue
$sizeG0 = (Get-Partition -DriveLetter $G).Size
DiskPart @("select disk $dn", "create partition primary size=700", "format fs=ntfs label=SNAPSTORE quick", "set id=27 override noerr") | Out-Null
Start-Sleep 2
$pcG = (ScParts).Count
foreach ($v in @(Get-CimInstance Win32_Volume | Where-Object { $_.Label -eq 'SNAPSTORE' -and $_.DriveLetter })) { & mountvol.exe $v.DriveLetter /D | Out-Null }
$ls = Run $ipe @('store-part', 'list', '--tsv')
$rowsG = @($ls.out -split "`n" | Where-Object { $_ -match "^store`t" })
Log "  store-part list: $($rowsG -join ' | ')"
$inuse = @($rowsG | Where-Object { $_ -match "`tinuse\s*$" }).Count; $unused = @($rowsG | Where-Object { $_ -match "`tunused\s*$" }).Count
Result 'sc G1: two SnapKit partitions -> one "inuse" (the boot entry / snapshots), the leftover "unused"' ($rowsG.Count -eq 2 -and $inuse -eq 1 -and $unused -eq 1) "rows=$($rowsG.Count) inuse=$inuse unused=$unused"
$g2 = Run $ipe @('create', "${G}:", '--store', 'auto', '--desc', 'sc two stores')
$ls2 = Run $ipe @('store-part', 'list', '--tsv'); $ll2 = Run $ipe @('store-part', 'list')
Result 'sc G2: a snapshot with two SnapKit partitions goes to the one in use (the leftover stays empty), EN + AR list text' ($g2.code -eq 0 -and $ls2.out -match "`tunused" -and $ll2.out -match 'NOT USED' -and $ll2.out -match 'غير مستخدم' -and $ll2.out -match 'IN USE') ''
$env:SK_TEST_UNUSED_ASK = 'no'; $q1 = Run $ipe @('store-part', 'ask-unused'); $env:SK_TEST_UNUSED_ASK = 'yes'; $q2 = Run $ipe @('store-part', 'ask-unused'); Remove-Item Env:SK_TEST_UNUSED_ASK
Result 'sc G3: question EN + AR "Remove the unused SnapKit partition and give the space back to C:" - no -> 0 (keep), yes -> 10' ($q1.code -eq 0 -and $q2.code -eq 10 -and $q2.out -match 'Remove the unused SnapKit partition and give the space back to C:' -and $q2.out -match 'هل تريد حذف قسم SnapKit غير المستخدم') "$($q1.code) $($q2.code)"
$rm = Run $ipe @('store-part', 'remove-unused', '--yes') $null 900
$ls3 = Run $ipe @('store-part', 'list', '--tsv'); $l3 = Run $ipe @('list', '--store', 'auto')
Result 'sc G4: remove-unused deletes ONLY the leftover: one SnapKit partition left (in use, snapshots kept), data drive got the space back' ($rm.code -eq 0 -and (ScParts).Count -eq $pcG - 1 -and @($ls3.out -split "`n" | Where-Object { $_ -match "^store`t" }).Count -eq 1 -and $ls3.out -match "`tinuse" -and $l3.out -match 'sc two stores' -and (Get-Partition -DriveLetter $G).Size -gt $sizeG0 + 500MB) "parts $pcG -> $((ScParts).Count) G $sizeG0 -> $((Get-Partition -DriveLetter $G).Size)"
$rm2 = Run $ipe @('store-part', 'remove-unused', '--yes')
Result 'sc G5: nothing unused left -> nothing removed (exit 0), the store in use is never touched' ($rm2.code -eq 0 -and $rm2.out -match 'No unused SnapKit partition' -and (Run $ipe @('store-part', 'list', '--tsv')).out -match "`tinuse") ''
$env:SK_LIC_TEST_BYPASS = '0'

# ---- E. PC clock behind (CMOS battery / no time sync)
$env:SK_LIC_TEST_TAG = 'scclk'; $env:SK_LIC_SHIFT_DAYS = '-12'
$c1 = Run $ipe @('license', 'status', '--tsv'); $c2 = Run $ipe @('license', 'status', '--tsv')
Result 'sc E1: clock 12 days behind from the first start: trial (not "changed", not "clock")' ((ScState $c1.out) -eq 'trial' -and (ScState $c2.out) -eq 'trial') "$(ScState $c1.out) $(ScState $c2.out)"
$env:SK_LIC_TEST_TAG = 'scclk2'; Remove-Item Env:SK_LIC_SHIFT_DAYS
$c3 = Run $ipe @('license', 'status', '--tsv'); $env:SK_LIC_SHIFT_DAYS = '-12'; $c4 = Run $ipe @('license', 'status')
Result 'sc E2: clock set back 12 days after SnapKit saw the right date: "clock" with the real reason, never "program changed"' ((ScState $c3.out) -eq 'trial' -and $c4.code -eq 81 -and $c4.out -match 'clock was set back' -and $c4.out -notmatch 'not the original file') "exit $($c4.code) (81 = clock)"
Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue; Remove-Item Env:SK_LIC_TEST_TAG -ErrorAction SilentlyContinue

# clean up
$env:SK_LIC_TEST_BYPASS = '1'
if (Test-Path "$ip\uninstall.cmd") { Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/delete-snapshots') $null 900 | Out-Null }
DiskPart @("select vdisk file=`"$vdir\sca.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\sca.vhdx" -Force -ErrorAction SilentlyContinue
if ($reS) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
Remove-Item $sc -Recurse -Force -ErrorAction SilentlyContinue
