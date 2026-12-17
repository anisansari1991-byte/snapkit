# ---------------------------------------------------------------- 0.5c feature 4: restore deleted files only
Log "---- 0.5c: restore deleted files only ----"
$rds = 'S:\rdtest'; New-Item -ItemType Directory -Force $rds | Out-Null
Remove-Item 'T:\rdtmp','C:\rdchg' -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force 'T:\rdtmp\sub','T:\rdtmp\sub2\deep' | Out-Null
'file a' | Set-Content 'T:\rdtmp\a.txt'; 'file b' | Set-Content 'T:\rdtmp\sub\b.txt'; 'keep me' | Set-Content 'T:\rdtmp\keep.txt'
$b = New-Object byte[] 3MB; (New-Object Random 9).NextBytes($b); [IO.File]::WriteAllBytes('T:\rdtmp\sub2\deep\c.bin', $b)
(Get-Item 'T:\rdtmp\a.txt').LastWriteTimeUtc = [datetime]'2025-01-02T03:04:05Z'
$orig = @{}; foreach ($f in 'a.txt','sub\b.txt','keep.txt','sub2\deep\c.bin') { $orig[$f] = (Get-FileHash "T:\rdtmp\$f").Hash }
$r = Run $sk @('create','T:','--store',$rds,'--desc','rd-snap'); $n = SnapNum (Run $sk @('list','--store',$rds)).out 'rd-snap'
Result 'restore-deleted: snapshot of T:' ($r.code -eq 0 -and $n)
# after the snapshot: a.txt and the whole sub2 tree deleted, keep.txt edited, new.txt created, b.txt deleted and made again with new content
Remove-Item 'T:\rdtmp\a.txt' -Force; Remove-Item 'T:\rdtmp\sub2' -Recurse -Force
'edited after the snapshot' | Set-Content 'T:\rdtmp\keep.txt'; 'brand new' | Set-Content 'T:\rdtmp\new.txt'
Remove-Item 'T:\rdtmp\sub\b.txt' -Force; 'b made again' | Set-Content 'T:\rdtmp\sub\b.txt'
$liveBefore = HashTree 'T:\'
$r = Run $sk @('restore-deleted',"$n",'rdtmp','--preview','--tsv','--store',$rds)
$rows = @(($r.out -split "`n") | Where-Object { $_ -match "^[DM]`t" } | ForEach-Object { $f = $_.TrimEnd("`r") -split "`t"; "$($f[0]) $($f[1]) $($f[2])" })
$rows | ForEach-Object { Log "  preview: $_" }
$want = @('D F rdtmp\a.txt','D D rdtmp\sub2','D D rdtmp\sub2\deep','D F rdtmp\sub2\deep\c.bin')
Result 'restore-deleted preview: exactly the missing files + folders (not edited / new / re-created files)' ($r.code -eq 0 -and $rows.Count -eq 4 -and @($want | Where-Object { $rows -notcontains $_ }).Count -eq 0) ($rows -join '; ')
Result 'restore-deleted preview writes nothing' (-not (Test-Path 'T:\rdtmp\a.txt') -and (Compare-Object $liveBefore (HashTree 'T:\')).Count -eq 0)
$r = Run $sk @('restore-deleted',"$n",'rdtmp','--preview','--store',$rds)
Result 'restore-deleted preview (text): list + summary' ($r.out -match '\+ rdtmp\\a\.txt' -and $r.out -match '2 missing file\(s\)' -and $r.out -match 'never overwritten')
$r = Run $sk @('restore-deleted',"$n",'rdtmp','--store',$rds) "no`r`n"
Result 'restore-deleted without --yes asks and cancels on a wrong answer' ($r.code -eq 1 -and -not (Test-Path 'T:\rdtmp\a.txt'))
$r = Run $sk @('restore-deleted',"$n",'rdtmp','--yes','--store',$rds)
Result 'restore-deleted: exit 0, 2 files + 2 folders copied back' ($r.code -eq 0 -and $r.out -match 'Copied back 2 file\(s\)' -and $r.out -match '2 folder\(s\)')
Result 'restore-deleted: deleted files back with original content' ((Get-FileHash 'T:\rdtmp\a.txt').Hash -eq $orig['a.txt'] -and (Get-FileHash 'T:\rdtmp\sub2\deep\c.bin').Hash -eq $orig['sub2\deep\c.bin'])
Result 'restore-deleted: original last-write time kept' ((Get-Item 'T:\rdtmp\a.txt').LastWriteTimeUtc -eq [datetime]'2025-01-02T03:04:05Z')
Result 'restore-deleted: edited / re-created / new files untouched' ((Get-Content 'T:\rdtmp\keep.txt') -eq 'edited after the snapshot' -and (Get-Content 'T:\rdtmp\sub\b.txt') -eq 'b made again' -and (Test-Path 'T:\rdtmp\new.txt'))
$liveAfter = HashTree 'T:\'; $d = @(Compare-Object $liveBefore $liveAfter)
Result 'restore-deleted: the only change on the drive is the 2 restored files' ($d.Count -eq 2 -and @($d | Where-Object { $_.SideIndicator -eq '=>' }).Count -eq 2) (($d | ForEach-Object { $_.InputObject }) -join '; ')
$r = Run $sk @('restore-deleted',"$n",'rdtmp','--yes','--store',$rds)
Result 'restore-deleted again: nothing missing -> nothing to do' ($r.code -eq 0 -and $r.out -match 'Nothing is missing')
# option: snapshot version of changed files into a separate folder (live files untouched)
$r = Run $sk @('restore-deleted',"$n",'rdtmp','--yes','--changed-to','C:\rdchg','--store',$rds)
Result 'restore-deleted --changed-to: changed files copied to the folder, live files untouched' ($r.code -eq 0 -and (Test-Path 'C:\rdchg\rdtmp\keep.txt') -and (Get-FileHash 'C:\rdchg\rdtmp\keep.txt').Hash -eq $orig['keep.txt'] -and (Get-FileHash 'C:\rdchg\rdtmp\sub\b.txt').Hash -eq $orig['sub\b.txt'] -and (Get-Content 'T:\rdtmp\keep.txt') -eq 'edited after the snapshot')
$a = Run $sk @('audit','5','--tsv'); Result 'restore-deleted recorded in the audit log (preview not)' (@(($a.out -split "`n") | Where-Object { $_ -match "`trestore-deleted`tok`t" }).Count -ge 2 -and $a.out -notmatch '--preview')
$m = Get-Content (Join-Path $root 'winpe\restore-menu.cmd') -Raw
Result 'WinPE menu: option D restore deleted files only (preview, then copy)' ($m -match 'D  Restore DELETED files only' -and $m -match 'restore-deleted %CH% --preview' -and $m -match 'restore-deleted %CH% (%SKT% )?--yes')   # sec fix 5 added %SKT% (seal confirmation) before --yes
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-rd-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $g : Restore dialog option B (deleted files only + changed to folder) EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Restore dialog option B')).Count -eq 2)
}
for ($k = 0; $k -lt 2; $k++) { $r = Run $sk @('list','--store',$rds); $m2 = SnapNum $r.out 'rd-'; if ($m2) { Run $sk @('delete',"$m2",'--store',$rds) | Out-Null } }
Remove-Item $rds,'T:\rdtmp','C:\rdchg' -Recurse -Force -ErrorAction SilentlyContinue
