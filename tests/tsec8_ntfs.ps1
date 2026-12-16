# sec fix 8 (security audit 2026-12-15, H7 + M4: NTFS reader bounds + names from snapshots + links in the destination)
# dot-sourced by run-tests.ps1 after the smoke check (S: = SNAPSTORE store). Developed by Anis Ansari.
#   A. normal use still works: single file + folder restore (also a path longer than 260 characters and a 200-character
#      name), overwrite of a plain existing file, restore deleted files only (real snapshot of its own small disk N:)
#   B. hostile names (raw NTFS image tests/fixtures/ntfs/names.img, read through the TEST-build hook SK_TEST_NTFS_IMAGE):
#      "..\..\Windows\x", "C:\x", "name:stream", CON, con.txt, LPT1, "NUL .txt", COM1.log, "trail.", "space ", x*y, q?,
#      a newline name, "a\b", a folder "..\evil", ".", "..", "..\..\..\Windows\planted.dll" -> files / extract /
#      restore-deleted / diff / data shift: every bad name REFUSED (exit 59), the good files next to them still come back,
#      nothing is written outside the chosen folder (checked on the folders around it, C:\, C:\Windows, N:\)
#   C. links in the destination (M4): target folder is a junction, a junction / symbolic link / hard link inside it,
#      a junction on the live drive (restore deleted), a junction in the new user's profile (data shift) -> refused, the
#      folder the link points to stays untouched
#   D. crafted NTFS structures (tests/unit/ntfs_mut.py on tests/fixtures/ntfs/base.img): files + extract with the 64-bit
#      and 32-bit engine -> volume refused with 49 or the bad record skipped; never a crash, never a hang, nothing written
#      outside; the untouched base image still extracts every file correctly
Log "---- sec fix 8: H7 + M4 NTFS reader bounds, safe names, no writes through links"
Remove-Item Env:SK_TEST_NTFS_IMAGE, Env:SK_TRUST_UNVERIFIED, Env:SK_TEST_NO_SEAL, Env:SK_TEST_PE -ErrorAction SilentlyContinue
$s8 = "$vdir\sec8"; Remove-Item $s8 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $s8 | Out-Null
$sk32b = Join-Path $bin 'snapkit32.exe'
$py = (Get-Command python -ErrorAction SilentlyContinue).Source; if (-not $py) { $py = (Get-Command python3 -ErrorAction SilentlyContinue).Source }
$mut = Join-Path $PSScriptRoot 'unit\ntfs_mut.py'
function Gunzip8($src, $dst) { $i = [IO.File]::OpenRead($src); $g = [IO.Compression.GZipStream]::new($i, [IO.Compression.CompressionMode]::Decompress); $o = [IO.File]::Create($dst); $g.CopyTo($o); $o.Close(); $g.Close(); $i.Close() }
function Files8($dir) { if (-not (Test-Path -LiteralPath $dir)) { return @() }; @(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring($dir.Length).TrimStart('\') } | Sort-Object) }
function Crashed8($c) { return ($c -lt 0 -or $c -gt 255) }      # 0xC0000005 / 0xC00000FD / timeout (-999)
function Sha8($f) { if ([IO.File]::Exists($f)) { [BitConverter]::ToString([Security.Cryptography.SHA1]::HashData([IO.File]::ReadAllBytes($f))) } else { 'none' } }
# what exists around the targets: a write that escapes shows up here
$watch = @('C:\x', 'C:\Windows\x', 'C:\Windows\planted.dll', 'C:\Windows\System32\planted.dll', 'N:\Windows', 'N:\x', 'N:\evil', "$s8\Windows", "$s8\x", "$vdir\Windows", "$vdir\x", "$s8\evil", "$s8\out\Windows", "$s8\out\evil")
function Escaped8() { @($watch | Where-Object { Test-Path -LiteralPath $_ }) }
$rootC = @(Get-ChildItem 'C:\' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object)

# ---- A. normal use: own small disk N:, real snapshot
$okN = NewVhd "$vdir\sec8n.vhdx" 400 'SEC8' 'N'
New-Item -ItemType Directory -Force 'N:\docs\sub', 'N:\Users\anis\Documents', 'N:\Users\anis\Desktop' | Out-Null
'alpha' | Set-Content 'N:\docs\a.txt'
$b8 = New-Object byte[] 3MB; (New-Object Random 8).NextBytes($b8); [IO.File]::WriteAllBytes('N:\docs\sub\big.bin', $b8)
$deep = '\\?\N:\docs\long'; for ($i = 1; $i -le 6; $i++) { $deep += "\folder_with_a_rather_long_name_number_$i" }
[IO.Directory]::CreateDirectory($deep) | Out-Null; [IO.File]::WriteAllText("$deep\deep.txt", 'deep file')
$n200 = ('N' * 196) + '.txt'; [IO.File]::WriteAllText("N:\docs\$n200", 'long name')
'user doc 1' | Set-Content 'N:\Users\anis\Documents\doc1.txt'; 'desk' | Set-Content 'N:\Users\anis\Desktop\d.txt'
$hN = @{}; foreach ($f in 'docs\a.txt', 'docs\sub\big.bin', "docs\$n200", 'Users\anis\Documents\doc1.txt') { $hN[$f] = Sha8 "N:\$f" }
$hDeep = Sha8 "$deep\deep.txt"
$r = Run $sk @('create', 'N:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec8base')
$n8 = SnapNum (Run $sk @('list')).out 'sec8base'
Result 'sec8: test disk N: + snapshot' ($okN -and $r.code -eq 0 -and $n8) "N=$okN code=$($r.code) #$n8"
$ex8 = "$s8\ex"
$r = Run $sk @('extract', "$n8", 'docs\sub\big.bin', "$ex8\one")
Result 'sec8 normal: single file restore, bytes identical' ($r.code -eq 0 -and (Sha8 "$ex8\one\big.bin") -eq $hN['docs\sub\big.bin'])
$r = Run $sk @('extract', "$n8", 'docs', "$ex8\all")
$okAll = $r.code -eq 0 -and (Sha8 "$ex8\all\docs\a.txt") -eq $hN['docs\a.txt'] -and (Sha8 "$ex8\all\docs\$n200") -eq $hN["docs\$n200"] -and
         (Sha8 ("\\?\$ex8\all\docs\long" + ($deep.Substring('\\?\N:\docs\long'.Length)) + '\deep.txt')) -eq $hDeep
Result 'sec8 normal: folder restore incl. a path longer than 260 characters and a 196-character name' $okAll "code=$($r.code)"
'old content' | Set-Content "$ex8\one\big.bin"
$r = Run $sk @('extract', "$n8", 'docs\sub\big.bin', "$ex8\one")
Result 'sec8 normal: a plain existing file is overwritten (as before)' ($r.code -eq 0 -and (Sha8 "$ex8\one\big.bin") -eq $hN['docs\sub\big.bin'])
Remove-Item 'N:\docs\a.txt', 'N:\docs\sub\big.bin' -Force
$r = Run $sk @('restore-deleted', "$n8", 'docs', '--yes')
Result 'sec8 normal: restore deleted files puts both files back' ($r.code -eq 0 -and (Sha8 'N:\docs\a.txt') -eq $hN['docs\a.txt'] -and (Sha8 'N:\docs\sub\big.bin') -eq $hN['docs\sub\big.bin']) "code=$($r.code)"
$r = Run $sk @('files', "$n8", 'docs\..\docs')
Result "sec8: '..' in a snapshot path is refused" ($r.code -eq 24 -and $r.out -match "'\.\.' is not allowed")

# ---- B. hostile names (names.img through the TEST hook; header / seal of the real snapshot #n8 still checked)
Gunzip8 (Join-Path $PSScriptRoot 'fixtures\ntfs\names.img.gz') "$s8\names.img"
Gunzip8 (Join-Path $PSScriptRoot 'fixtures\ntfs\base.img.gz') "$s8\base.img"
$env:SK_TEST_NTFS_IMAGE = "$s8\names.img"
$r = Run $sk @('files', "$n8", '\', '--tsv')
$rowsT = @(($r.out -split "`n") | Where-Object { $_ -match "^[DF]`t" })
$unsafeT = @($rowsT | Where-Object { $_ -match "`tunsafe\s*$" })
Result 'sec8 names: files --tsv lists 16 unsafe names at the root, one line each (newline name cannot break the list)' ($r.code -eq 0 -and $unsafeT.Count -eq 16 -and $rowsT.Count -eq 19 -and ($rowsT -match "`tgood\.txt$").Count -eq 1 -and $r.out -match 'line\?break') "rows=$($rowsT.Count) unsafe=$($unsafeT.Count)"
$r = Run $sk @('files', "$n8", '\')
Result 'sec8 names: files marks them "[unsafe name - never restored]"' ($r.code -eq 0 -and ([regex]::Matches($r.out, 'unsafe name - never restored')).Count -eq 16)
$tg = "$s8\out\x\y"
$r = Run $sk @('extract', "$n8", '\', $tg)
$got = Files8 $tg
$want = @('folder', 'folder\inner.txt', 'good.txt', 'Users', 'Users\anis', 'Users\anis\Documents', 'Users\anis\Documents\doc.txt') | Sort-Object
Result 'sec8 names: extract of the whole snapshot = exit 59, every bad name REFUSED' ($r.code -eq 59 -and ([regex]::Matches($r.out, 'REFUSED ')).Count -ge 18) "code=$($r.code) refused=$(([regex]::Matches($r.out, 'REFUSED ')).Count)"
Result 'sec8 names: exactly the good files are in the target folder, with their content' ((Compare-Object $want $got).Count -eq 0 -and (Get-Content "$tg\good.txt") -eq 'good file' -and (Get-Content "$tg\folder\inner.txt") -eq 'inner') ($got -join '; ')
Result 'sec8 names: nothing written outside the target (parents, C:\, C:\Windows, N:\, no stream)' ((Escaped8).Count -eq 0 -and (Files8 "$s8\out").Count -eq ($got.Count + 2) -and -not (Test-Path -LiteralPath "$tg\name") -and
       (Compare-Object $rootC @(Get-ChildItem 'C:\' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object)).Count -eq 0) ((Escaped8) -join '; ')
$r = Run $sk @('extract', "$n8", 'CON', "$s8\one-con"); $r2 = Run $sk @('extract', "$n8", 'name:stream', "$s8\one-ads")
$r3 = Run $sk @('extract', "$n8", '..\..\Windows\x', "$s8\one-dd")
Result 'sec8 names: extract of one bad name refused, nothing created' ($r.code -eq 59 -and $r2.code -ne 0 -and $r3.code -ne 0 -and (Files8 "$s8\one-con").Count -eq 0 -and (Files8 "$s8\one-ads").Count -eq 0 -and (Files8 "$s8\one-dd").Count -eq 0 -and (Escaped8).Count -eq 0) "$($r.code) $($r2.code) $($r3.code)"
$liveN = Files8 'N:\'
$r = Run $sk @('restore-deleted', "$n8", '--yes')
$newN = @(Compare-Object $liveN (Files8 'N:\') | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject })
$wantN = @('folder', 'folder\inner.txt', 'good.txt', 'Users\anis\Documents\doc.txt')
Result 'sec8 names: restore deleted = exit 59, good files back on N:, bad names refused, nothing outside N:' ($r.code -eq 59 -and @($wantN | Where-Object { $newN -notcontains $_ }).Count -eq 0 -and $newN.Count -eq $wantN.Count -and (Escaped8).Count -eq 0 -and (Get-Content 'N:\good.txt') -eq 'good file') "code=$($r.code) new=$($newN -join '; ')"
Remove-Item 'N:\good.txt', 'N:\folder', 'N:\Users\anis\Documents\doc.txt' -Recurse -Force -ErrorAction SilentlyContinue
$r = Run $sk @('diff', "$n8", 'live', '--csv', '--out', "$s8\diff.csv")
$csv = if (Test-Path "$s8\diff.csv") { Get-Content "$s8\diff.csv" } else { @() }
Result 'sec8 names: diff report works, bad names shown marked and on one line each' ($r.code -eq 0 -and ($csv -match '\[unsafe name\]').Count -ge 16 -and ($csv -match 'line\?break').Count -eq 1)
New-Item -ItemType Directory -Force "$s8\newwin\Users\anis2" | Out-Null
$r = Run $sk @('datashift', "$n8", '--user', 'anis=anis2', '--to', "$s8\newwin", '--no-appdata', '--yes', '--report', "$s8\ds-report.txt")
$dsFiles = Files8 "$s8\newwin"
Result 'sec8 names: data shift copies the good file, refuses the planted name (exit 59), nothing outside the profile' ($r.code -eq 59 -and (Test-Path "$s8\newwin\Users\anis2\Documents\doc.txt") -and @($dsFiles | Where-Object { $_ -match 'planted|Windows' }).Count -eq 0 -and (Escaped8).Count -eq 0) "code=$($r.code) $($dsFiles -join '; ')"
Remove-Item Env:SK_TEST_NTFS_IMAGE

# ---- C. links in the destination (M4), real snapshot #n8
New-Item -ItemType Directory -Force "$s8\canary1", "$s8\canary2", "$s8\canary3", "$s8\canary4", "$s8\jt" | Out-Null
'canary' | Set-Content "$s8\canaryH.txt"; 'canary' | Set-Content "$s8\canaryS.txt"
New-Item -ItemType Junction -Path "$s8\jt\docs" -Target "$s8\canary1" | Out-Null
$r = Run $sk @('extract', "$n8", 'docs', "$s8\jt")
Result 'sec8 links: junction inside the target folder -> refused (59), the folder it points to stays empty' ($r.code -eq 59 -and (Files8 "$s8\canary1").Count -eq 0) "code=$($r.code)"
New-Item -ItemType Junction -Path "$s8\jroot" -Target "$s8\canary2" | Out-Null
$r = Run $sk @('extract', "$n8", 'docs\a.txt', "$s8\jroot")
Result 'sec8 links: target folder itself is a junction -> refused (59), nothing written' ($r.code -eq 59 -and (Files8 "$s8\canary2").Count -eq 0) "code=$($r.code)"
New-Item -ItemType Directory -Force "$s8\th" | Out-Null; New-Item -ItemType HardLink -Path "$s8\th\a.txt" -Target "$s8\canaryH.txt" | Out-Null
$r = Run $sk @('extract', "$n8", 'docs\a.txt', "$s8\th")
Result 'sec8 links: existing hard link in the target -> not overwritten (59), linked file unchanged' ($r.code -eq 59 -and (Get-Content "$s8\canaryH.txt") -eq 'canary') "code=$($r.code)"
New-Item -ItemType Directory -Force "$s8\ts" | Out-Null; $symOk = $true
try { New-Item -ItemType SymbolicLink -Path "$s8\ts\a.txt" -Target "$s8\canaryS.txt" -ErrorAction Stop | Out-Null } catch { $symOk = $false }
$r = Run $sk @('extract', "$n8", 'docs\a.txt', "$s8\ts")
Result 'sec8 links: existing symbolic link in the target -> not followed (59), target file unchanged' ($symOk -and $r.code -eq 59 -and (Get-Content "$s8\canaryS.txt") -eq 'canary') "sym=$symOk code=$($r.code)"
Remove-Item 'N:\docs\sub' -Recurse -Force; New-Item -ItemType Junction -Path 'N:\docs\sub' -Target "$s8\canary3" | Out-Null
$r = Run $sk @('restore-deleted', "$n8", 'docs', '--yes')
Result 'sec8 links: junction on the live drive -> restore deleted refuses it (59), the folder it points to stays empty' ($r.code -eq 59 -and (Files8 "$s8\canary3").Count -eq 0) "code=$($r.code)"
cmd /c rmdir "N:\docs\sub" | Out-Null
New-Item -ItemType Directory -Force "$s8\newwin2\Users\anis2" | Out-Null
New-Item -ItemType Junction -Path "$s8\newwin2\Users\anis2\Documents" -Target "$s8\canary4" | Out-Null
$r = Run $sk @('datashift', "$n8", '--user', 'anis=anis2', '--to', "$s8\newwin2", '--no-appdata', '--yes', '--report', "$s8\ds2-report.txt")
Result 'sec8 links: junction in the new user''s profile -> data shift refuses it (59), the folder it points to stays empty' ($r.code -eq 59 -and (Files8 "$s8\canary4").Count -eq 0 -and (Test-Path "$s8\newwin2\Users\anis2\Desktop\d.txt")) "code=$($r.code)"

# ---- D. crafted NTFS structures (64-bit files + extract, 32-bit files)
$cases8 = @()
if ($py) { $cases8 = @(& $py $mut list | ForEach-Object { $p = $_ -split ' '; [pscustomobject]@{ name = $p[0]; expect = $p[1] } }) }
Result 'sec8 crafted: python + case list available' ($cases8.Count -ge 50) "python=$py cases=$($cases8.Count)"
$env:SK_TEST_NTFS_IMAGE = "$s8\base.img"
$r = Run $sk @('extract', "$n8", '\', "$s8\base-out")
$bigOk = $false; $p = "$s8\base-out\Users\anis\Documents\Reports\big.bin"
if (Test-Path $p) { $want8 = [byte[]]::new(300000); for ($i = 0; $i -lt 300000; $i++) { $want8[$i] = ($i * 7 + 3) -band 255 }; $bigOk = [BitConverter]::ToString([Security.Cryptography.SHA1]::HashData($want8)) -eq (Sha8 $p) }
Result 'sec8 crafted: the untouched base image extracts all 47 files correctly' ($r.code -eq 0 -and $bigOk -and @(Get-ChildItem "$s8\base-out" -Recurse -File).Count -eq 47) "code=$($r.code)"
$badOpen = @(); $crash = @(); $slow = @(); $outside = @()
foreach ($c in $cases8) {
    $img = "$s8\c-$($c.name).img"; & $py $mut make "$s8\base.img" $img $c.name
    $env:SK_TEST_NTFS_IMAGE = $img
    $o = "$s8\co\$($c.name)"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $a = Run $sk @('files', "$n8", '\') $null 120
    $e = Run $sk @('extract', "$n8", '\', $o) $null 120
    $f32 = Run $sk32b @('files', "$n8", '\') $null 120
    $sw.Stop()
    foreach ($x in @(@('files64', $a.code), @('extract64', $e.code), @('files32', $f32.code))) { if (Crashed8 $x[1]) { $crash += "$($c.name):$($x[0])=$($x[1])" } }
    if ($c.expect -eq 'openfail' -and ($a.code -ne 49 -or $e.code -ne 49 -or $f32.code -ne 49 -or (Test-Path $o))) { $badOpen += "$($c.name)=$($a.code)/$($e.code)/$($f32.code)" }
    if ($c.expect -eq 'walk' -and @(0, 24, 49, 59) -notcontains $e.code) { $badOpen += "$($c.name)=extract $($e.code)" }
    if ($sw.Elapsed.TotalSeconds -gt 90) { $slow += "$($c.name)=$([int]$sw.Elapsed.TotalSeconds)s" }
    Remove-Item $img -Force -ErrorAction SilentlyContinue
}
if ((Escaped8).Count) { $outside = Escaped8 }
Remove-Item Env:SK_TEST_NTFS_IMAGE
$nOpen = @($cases8 | Where-Object { $_.expect -eq 'openfail' }).Count
Result "sec8 crafted: no crash / stack overflow in $($cases8.Count) crafted images (64 + 32-bit)" ($cases8.Count -gt 0 -and $crash.Count -eq 0) ($crash -join '; ')
Result "sec8 crafted: $nOpen damaged volumes refused with exit 49 (nothing extracted), the rest end cleanly (0 / 24 / 49 / 59)" ($cases8.Count -gt 0 -and $badOpen.Count -eq 0) ($badOpen -join '; ')
Result 'sec8 crafted: no hang (each case < 90 s) and nothing written outside the target' ($slow.Count -eq 0 -and $outside.Count -eq 0) (($slow + $outside) -join '; ')

# ---- GUI: unsafe-name strings present in English + Arabic (window app self test checks every string has both)
Result 'sec8: SK_RC 59 message in the window app (EN + AR source)' ((Get-Content (Join-Path $root 'src\gui.cpp') -Raw) -match 'S_UNSAFE_MSG, L"Some items were NOT restored')
DiskPart @("select vdisk file=`"$vdir\sec8n.vhdx`"", "detach vdisk") | Out-Null
