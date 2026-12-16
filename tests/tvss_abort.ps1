# ---------------------------------------------------------------- vss fix: a failed snapshot set is always aborted
# Bug (found 2026-12-15): a failure after StartSnapshotSet left the VSS set "in progress" (no AbortBackup), so later
# snapshots failed with VSS_E_SNAPSHOT_SET_IN_PROGRESS (0x80042316). Fix: VssSetGuard (RAII) in the engine.
# Standalone (needs only the smoke section: T: data, S: SNAPSTORE). Builds its own small Y: (letter outside clone's G-X range; and a blank clone target).
# Test hook SK_TEST_VSS_FAIL=<step>[:<n>] (engine reads it only in an elevated admin / SYSTEM process, never in WinPE):
#   fail right after a REAL VSS call (the set is really started on the VSS service), n = only the n-th set of the process.
Log "---- vss fix: abort a failed snapshot set ----"
function VShadowIds() { @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | ForEach-Object { $_.ID }) }
function VNewShadows($base) { @(VShadowIds | Where-Object { $base -notcontains $_ }) }
function VCount($desc) { $r = Run $sk @('list','--store','auto'); return @(($r.out -split "`n") | Where-Object { $_ -match [regex]::Escape($desc) }) }
function VHook($v) { if ($v) { $env:SK_TEST_VSS_FAIL = $v } else { Remove-Item Env:SK_TEST_VSS_FAIL -ErrorAction SilentlyContinue } }

$okV = NewVhd "$vdir\vssv.vhdx" 700 'VSSV' 'Y'
New-Item -ItemType Directory -Force 'Y:\files' | Out-Null
$rng2 = [System.Random]::new(7)
for ($i=0; $i -lt 6; $i++) { $b = New-Object byte[] (2MB); $rng2.NextBytes($b); [IO.File]::WriteAllBytes("Y:\files\v$i.bin", $b) }
Result 'vss: test drive Y: created' $okV
$base = VShadowIds
Run 'vssadmin.exe' @('list','shadows') | Out-Null
Log "shadow copies before: $($base.Count)"

# 1. failure at each step of the FIRST set, then the SECOND drive in the same process must still get its snapshot
#    (before the fix the engine exited at the first failure and left the set in progress)
foreach ($step in 'start','add','prepare','do','after') {
    $desc = "vss-$step"
    VHook "${step}:1"
    $r = Run $sk @('create','T:','Y:','--store','auto','--desc',$desc) $null 900
    VHook $null
    $hit = $r.out -match "simulated VSS failure at '$step'"
    $busy = $r.out -match '0x80042316'
    $rows = VCount $desc
    $vRow = @($rows | Where-Object { $_ -match '\sY:\s' }).Count -eq 1 -and $rows.Count -eq 1
    Result "vss: failure after $step on T: -> exit 3, Y: still snapshotted in the same process, no 0x80042316" ($hit -and $r.code -eq 3 -and $vRow -and -not $busy) "exit $($r.code) rows=$($rows.Count)"
    $new = VNewShadows $base
    Result "vss: no shadow copy left after the '$step' failure" ($new.Count -eq 0) ($new -join ',')
}

# 2. a following run with no hook works at once (nothing left in progress on the VSS service)
$r = Run $sk @('create','T:','--store','auto','--desc','vss-next') $null 900
Result 'vss: next real snapshot of T: succeeds right after the failures' ($r.code -eq 0 -and $r.out -notmatch '0x80042316' -and (VCount 'vss-next').Count -eq 1) "exit $($r.code)"
$new = VNewShadows $base
Result 'vss: no orphan shadow copies (Win32_ShadowCopy)' ($new.Count -eq 0) ($new -join ',')

# 3. 0x80042316 at the start (another set still running): one retry after 10 s, then success
VHook 'inprogress:1'
$t0 = Get-Date
$r = Run $sk @('create','Y:','--store','auto','--desc','vss-retry') $null 900
VHook $null
$sec = ((Get-Date) - $t0).TotalSeconds
Result 'vss: 0x80042316 at start -> waits, retries once, snapshot made' ($r.code -eq 0 -and $r.out -match 'trying once more' -and (VCount 'vss-retry').Count -eq 1 -and $sec -ge 9) ("exit $($r.code), {0:N0}s" -f $sec)

# 4. failure after the snapshot exists, while the image is written (engine die()): the live set is aborted + deleted
#    before the process exits, and the next snapshot works
VHook 'image:1'
$r = Run $sk @('create','Y:','--store','auto','--desc','vss-image') $null 900
VHook $null
Result 'vss: die() while writing the image -> exit 2, set aborted and deleted on exit' ($r.code -eq 2 -and $r.out -match 'aborted and deleted' -and (VCount 'vss-image').Count -eq 0) "exit $($r.code)"
$new = VNewShadows $base
Result 'vss: no shadow copy left after die()' ($new.Count -eq 0) ($new -join ',')
$r = Run $sk @('create','Y:','--store','auto','--desc','vss-after-die') $null 900
Result 'vss: next real snapshot of Y: succeeds after die()' ($r.code -eq 0 -and (VCount 'vss-after-die').Count -eq 1) "exit $($r.code)"

# 5. disk clone uses the same guarded code: VSS failure -> exit 3, target untouched, no shadow left
$dY = (Get-Partition -DriveLetter Y -ErrorAction SilentlyContinue).DiskNumber
$dX = NewBlankVhd "$vdir\vsstgt.vhdx" 1024
if ($dY -ne $null -and $dX -ne $null) {
    VHook 'do:1'
    $r = Run $sk @('clone', "$dY", "$dX", '--yes') $null 900
    VHook $null
    $raw = (Get-Disk -Number $dX -ErrorAction SilentlyContinue).PartitionStyle
    Result 'vss: clone with a failed VSS set -> exit 3, target disk untouched' ($r.code -eq 3 -and $r.out -match "simulated VSS failure at 'do'" -and $raw -eq 'RAW') "exit $($r.code) style=$raw"
    $new = VNewShadows $base
    Result 'vss: no shadow copy left after the clone failure' ($new.Count -eq 0) ($new -join ',')
} else { Result 'vss: clone test disks' $false "Y disk=$dY target=$dX" }

# 6. VSS itself is healthy afterwards
$r = Run 'vssadmin.exe' @('list','shadows')
Result 'vss: vssadmin list shadows shows no SnapKit shadow copy left' (@(VNewShadows $base).Count -eq 0)
Run 'vssadmin.exe' @('list','writers') | Out-Null   # logged only: writers report the aborted sets in their own way

# cleanup
DiskPart @("select vdisk file=`"$vdir\vsstgt.vhdx`"", "detach vdisk") | Out-Null
DiskPart @("select vdisk file=`"$vdir\vssv.vhdx`"", "detach vdisk") | Out-Null
