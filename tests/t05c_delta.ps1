# ---------------------------------------------------------------- 0.5c feature 2: fast (delta) full restore
Log "---- 0.5c: fast (delta) full restore ----"
$dts = 'S:\deltatest'; New-Item -ItemType Directory -Force $dts | Out-Null
function Chunks($out) { if ($out -match '(\d+) of (\d+) chunks written') { return @([int64]$Matches[1], [int64]$Matches[2]) } return @(-1, -1) }
"delta base $(Get-Random)" | Set-Content 'T:\files\note.txt'
$base = HashTree 'T:\'
$r = Run $sk @('create','T:','--store',$dts,'--full','--desc','delta-base'); $okc = $r.code -eq 0
$n = SnapNum (Run $sk @('list','--store',$dts)).out 'delta-base'
Result 'delta: base snapshot of T:' ($okc -and $n)
# small change: one edited file, one new 5 MB file, one deleted file
"delta changed $(Get-Random)" | Set-Content 'T:\files\note.txt'
$b = New-Object byte[] 5MB; (New-Object Random 7).NextBytes($b); [IO.File]::WriteAllBytes('T:\files\delta-new.bin', $b)
$victim = Get-ChildItem 'T:\files\dll' -File | Select-Object -First 1; Remove-Item $victim.FullName -Force
$t0 = Get-Date
$r = Run $sk @('restore',"$n",'--store',$dts,'--target','T:','--yes'); $sec = ((Get-Date) - $t0).TotalSeconds
$c = Chunks $r.out
Start-Sleep 3
$after = HashTree 'T:\'; $d = Compare-Object $base $after
Result 'delta restore: exit 0 and "X of Y chunks written" shown' ($r.code -eq 0 -and $c[0] -ge 0) ("{0} of {1} chunks, {2:N0}s" -f $c[0], $c[1], $sec)
Result 'delta restore: few chunks written after a small change (< 10%)' ($c[0] -gt 0 -and $c[1] -gt 50 -and $c[0] * 10 -lt $c[1]) ("{0} of {1}" -f $c[0], $c[1])
Result 'delta restore: files identical to the snapshot (edited, new and deleted file all back)' ($d.Count -eq 0 -and -not (Test-Path 'T:\files\delta-new.bin') -and (Test-Path $victim.FullName)) "diff=$($d.Count)"
$r = Run 'chkdsk.exe' @('T:'); Result 'delta restore: chkdsk T: clean' ($r.code -eq 0)
# nothing changed -> (almost) nothing written
$r = Run $sk @('restore',"$n",'--store',$dts,'--target','T:','--yes'); $c2 = Chunks $r.out
Result 'delta restore: unchanged drive -> only NTFS log chunks written' ($r.code -eq 0 -and $c2[0] -ge 0 -and $c2[0] * 20 -lt $c2[1]) ("{0} of {1}" -f $c2[0], $c2[1])
# --full writes every chunk, same files
"delta again $(Get-Random)" | Set-Content 'T:\files\note.txt'
$t0 = Get-Date
$r = Run $sk @('restore',"$n",'--store',$dts,'--target','T:','--yes','--full'); $c3 = Chunks $r.out; $sec3 = ((Get-Date) - $t0).TotalSeconds
Start-Sleep 3
$d3 = Compare-Object $base (HashTree 'T:\')
Result 'restore --full: every chunk written ("full write"), files identical' ($r.code -eq 0 -and $c3[0] -gt 0 -and $c3[0] -eq $c3[1] -and $r.out -match 'full write' -and $d3.Count -eq 0) ("{0} of {1}, {2:N0}s" -f $c3[0], $c3[1], $sec3)
Result 'delta and full restore cover the same chunk count' ($c3[1] -eq $c[1])
# an older-format image (LZNT1, no chunk map) uses a byte compare instead of the fingerprint
$r = Run $sk @('create','T:','--store',$dts,'--legacy-lznt1','--desc','delta-old'); $no = SnapNum (Run $sk @('list','--store',$dts)).out 'delta-old'
$oldBase = HashTree 'T:\'
"delta old $(Get-Random)" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('restore',"$no",'--store',$dts,'--target','T:','--yes','--trust-unverified'); $c4 = Chunks $r.out   # sec fix 5: old image = no seal
Start-Sleep 3
$d4 = Compare-Object $oldBase (HashTree 'T:\')
# (older images zero the free clusters inside a chunk, so on a drive with old data in free space most chunks really differ
#  and are written; the byte compare is what makes the result identical)
Result 'delta restore of an older LZNT1 image (byte compare): files identical, never more than all chunks written' ($no -and $r.code -eq 0 -and $c4[0] -ge 0 -and $c4[0] -le $c4[1] -and $d4.Count -eq 0) ("{0} of {1}" -f $c4[0], $c4[1])
# both restores are in the audit log
$a = Run $sk @('audit','6','--tsv'); Result 'delta restores recorded in the audit log' (@(($a.out -split "`n") | Where-Object { $_ -match "`trestore`tok`t" }).Count -ge 3)
# WinPE menu offers fast + write-all; the new-disk rescue always writes everything
$m = Get-Content (Join-Path $root 'winpe\restore-menu.cmd') -Raw; $rc = Get-Content (Join-Path $root 'winpe\rescue.cmd') -Raw
Result 'WinPE menu: full restore FAST (default) + write ALL (--full)' ($m -match 'FAST \(only changed parts' -and $m -match 'set SKX=--full' -and $m -match 'restore %CH% --target auto %SKX%')
Result 'new-disk rescue uses --full' ($rc -match 'restore "%SK_FILE%" --target %WL%: --yes --full')
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-delta-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $g : Restore dialog (full restore fast, write-all -> --full) EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t, 'PASS\s+0\.5c: Restore dialog \(full')).Count -eq 2)
}
for ($k = 0; $k -lt 3; $k++) { $r = Run $sk @('list','--store',$dts); $m2 = SnapNum $r.out 'delta-'; if ($m2) { Run $sk @('delete',"$m2",'--store',$dts) | Out-Null } }
Remove-Item $dts -Recurse -Force -ErrorAction SilentlyContinue
