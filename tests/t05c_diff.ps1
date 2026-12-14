# ---------------------------------------------------------------- 0.5c feature 3: snapshot diff report
Log "---- 0.5c: snapshot diff report ----"
$dfs = 'S:\difftest'; New-Item -ItemType Directory -Force $dfs | Out-Null
Remove-Item 'T:\difftmp' -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force 'T:\difftmp\keep','T:\difftmp\gone' | Out-Null
'same' | Set-Content 'T:\difftmp\keep\same.txt'; 'old text' | Set-Content 'T:\difftmp\keep\edit.txt'
'bye' | Set-Content 'T:\difftmp\gone\a.txt'; 'bye2' | Set-Content 'T:\difftmp\del.txt'
$b = New-Object byte[] 4096; (New-Object Random 3).NextBytes($b); [IO.File]::WriteAllBytes('T:\difftmp\keep\sneaky.bin', $b)
$r = Run $sk @('create','T:','--store',$dfs,'--desc','diff-a'); $na = SnapNum (Run $sk @('list','--store',$dfs)).out 'diff-a'
# changes: one edited file, one new file, one new folder with a file, one deleted file, one deleted folder,
# and one file whose content changes with the same size and the same last-write time (only --deep sees it)
'new text, longer than before' | Set-Content 'T:\difftmp\keep\edit.txt'
'hello' | Set-Content 'T:\difftmp\added.txt'
New-Item -ItemType Directory -Force 'T:\difftmp\newdir' | Out-Null; 'x' | Set-Content 'T:\difftmp\newdir\x.txt'
Remove-Item 'T:\difftmp\del.txt' -Force; Remove-Item 'T:\difftmp\gone' -Recurse -Force
$t = (Get-Item 'T:\difftmp\keep\sneaky.bin').LastWriteTimeUtc; (New-Object Random 4).NextBytes($b); [IO.File]::WriteAllBytes('T:\difftmp\keep\sneaky.bin', $b)
(Get-Item 'T:\difftmp\keep\sneaky.bin').LastWriteTimeUtc = $t
$r = Run $sk @('create','T:','--store',$dfs,'--desc','diff-b'); $nb = SnapNum (Run $sk @('list','--store',$dfs)).out 'diff-b'
Result 'diff: two snapshots of T:' ($na -and $nb)
$r = Run $sk @('diff',"$na","$nb",'difftmp','--tsv','--store',$dfs)
$rows = @(($r.out -split "`n") | Where-Object { $_ -match "^[ADM]`t" } | ForEach-Object { $f = $_.TrimEnd("`r") -split "`t"; "$($f[0]) $($f[1]) $($f[2])" })
$rows | ForEach-Object { Log "  diff row: $_" }
$want = @('A F difftmp\added.txt','A D difftmp\newdir','A F difftmp\newdir\x.txt','M F difftmp\keep\edit.txt','D F difftmp\del.txt','D D difftmp\gone','D F difftmp\gone\a.txt')
$missing = @($want | Where-Object { $rows -notcontains $_ }); $extra = @($rows | Where-Object { $want -notcontains $_ })
Result 'diff: exactly the added / changed / deleted files and folders (path filter difftmp)' ($r.code -eq 0 -and $missing.Count -eq 0 -and $extra.Count -eq 0) ("missing: " + ($missing -join '; ') + " extra: " + ($extra -join '; '))
Result 'diff: unchanged file not listed; same-size same-time edit not listed without --deep' (-not ($rows -match 'same\.txt') -and -not ($rows -match 'sneaky'))
$r = Run $sk @('diff',"$na","$nb",'difftmp','--tsv','--deep','--store',$dfs)
Result 'diff --deep: also finds a content change with the same size + time' ($r.code -eq 0 -and $r.out -match "M`tF`tdifftmp\\keep\\sneaky\.bin" -and $r.out -notmatch 'same\.txt')
$r = Run $sk @('diff',"$na","$nb",'--store',$dfs)
Result 'diff text: header with both snapshots, summary line, no NTFS system files' ($r.code -eq 0 -and $r.out -match 'Old: #' -and $r.out -match 'New: #' -and $r.out -match 'files: \d+ added, \d+ changed, \d+ deleted' -and $r.out -notmatch '\$MFT' -and $r.out -notmatch 'System Volume Information' -and $r.out -match 'Developed by Anis Ansari')
$csv = "$env:TEMP\sk-diff.csv"; $txt = "$env:TEMP\sk-diff.txt"
$r = Run $sk @('diff',"$na","$nb",'difftmp','--out',$csv,'--store',$dfs)
$c = if (Test-Path $csv) { @(Import-Csv $csv) } else { @() }
Result 'diff export CSV (by .csv name): 7 rows, columns change/type/path/sizes/times' ($r.code -eq 0 -and $c.Count -eq 7 -and ($c | Where-Object { $_.change -eq 'changed' -and $_.path -eq 'difftmp\keep\edit.txt' -and $_.old_size -ne $_.new_size }) -and ($c[0].PSObject.Properties.Name -contains 'new_modified_utc'))
$r = Run $sk @('diff',"$na","$nb",'difftmp','--out',$txt,'--store',$dfs); $tt = if (Test-Path $txt) { Get-Content $txt -Raw } else { '' }
Result 'diff export text file' ($r.code -eq 0 -and $tt -match 'D  difftmp\\del\.txt' -and $tt -match 'files: 2 added, 1 changed, 2 deleted; folders: 1 added, 1 deleted')
# reverse order = mirror image
$r = Run $sk @('diff',"$nb","$na",'difftmp','--tsv','--store',$dfs)
Result 'diff reversed: added <-> deleted' ($r.out -match "D`tF`tdifftmp\\added\.txt" -and $r.out -match "A`tF`tdifftmp\\del\.txt")
# snapshot vs the drive now
'later' | Set-Content 'T:\difftmp\later.txt'
$r = Run $sk @('diff',"$nb",'live','difftmp','--tsv','--store',$dfs)
Result 'diff with live drive: a file made after the snapshot shows as added' ($r.code -eq 0 -and $r.out -match "A`tF`tdifftmp\\later\.txt" -and $r.out -notmatch "edit\.txt")
# works on an incremental (diff-b is based on diff-a) and is read-only (nothing logged in the audit log)
$i = Run $sk @('list','--store',$dfs,'--tsv'); Log "  list: $($i.out)"
$c0 = @((Run $sk @('audit','0','--tsv')).out -split "`n").Count
Run $sk @('diff',"$na","$nb",'--store',$dfs) | Out-Null
Result 'diff is read-only (no audit line)' (@((Run $sk @('audit','0','--tsv')).out -split "`n").Count -eq $c0)
$r = Run $sk @('diff',"$na",'--store',$dfs); Result 'diff with one snapshot -> usage error' ($r.code -ne 0)
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-diff-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $g : Compare button + diff dialog (list, export) EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Diff dialog')).Count -eq 2)
}
for ($k = 0; $k -lt 3; $k++) { $r = Run $sk @('list','--store',$dfs); $m2 = SnapNum $r.out 'diff-'; if ($m2) { Run $sk @('delete',"$m2",'--store',$dfs) | Out-Null } }
Remove-Item $dfs -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'T:\difftmp' -Recurse -Force -ErrorAction SilentlyContinue
