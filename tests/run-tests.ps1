# SnapKit automated tests on a GitHub Actions Windows runner (runs as Administrator).
# Uses throw-away VHDX disks; never touches the runner's real data except a BCD entry in test 9.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
$bin  = Join-Path $root 'bin'
$logs = Join-Path $root 'logs'; New-Item -ItemType Directory -Force $logs | Out-Null
$sk   = Join-Path $bin 'snapkit64.exe'
$results = [System.Collections.Generic.List[string]]::new()

function Log($m) { $line = '[' + (Get-Date).ToString('HH:mm:ss') + '] ' + $m; Write-Host $line; Add-Content "$logs\all.log" $line }
function Result($name, $ok, $info='') { $s = if ($ok) {'PASS'} else {'FAIL'}; $results.Add("$s  $name  $info"); Log "==> $s : $name $info" }
function Run($exe, $argList, $stdin=$null) {
    Log "> $exe $argList"
    if ($stdin -ne $null) { $out = $stdin | & $exe @argList 2>&1 } else { $out = & $exe @argList 2>&1 }
    $code = $LASTEXITCODE
    $out | ForEach-Object { Log "    $_" }
    Log "    (exit $code)"
    return @{ code = $code; out = ($out -join "`n") }
}
function DiskPart([string[]]$lines) {
    $f = "$env:TEMP\dp_$([guid]::NewGuid()).txt"; $lines | Set-Content $f -Encoding ascii
    $r = Run 'diskpart.exe' @('/s', $f); Remove-Item $f; return $r
}
function NewVhd($path, $mb, $label, $letter) {
    DiskPart @("create vdisk file=`"$path`" maximum=$mb type=expandable", "attach vdisk", "convert gpt",
               "create partition primary", "format fs=ntfs label=$label quick", "assign letter=$letter") | Out-Null
    return (Test-Path "${letter}:\")
}
function HashTree($dir) {
    Get-ChildItem $dir -Recurse -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } |
      ForEach-Object { "{0}|{1}" -f $_.FullName.Substring(3), (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object
}

# ---------------------------------------------------------------- 1. environment
Log "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
Run 'reagentc.exe' @('/info') | Out-Null
Run 'bcdedit.exe' @('/enum','{current}') | Out-Null
$winre = Test-Path "$env:WINDIR\System32\Recovery\Winre.wim"
Log "Winre.wim in System32\Recovery: $winre"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { Log "Drive $($_.Name): free $([math]::Round($_.Free/1GB,1)) GB" }
$vdir = if (Test-Path 'D:\') { 'D:\sktest' } else { 'C:\sktest' }
New-Item -ItemType Directory -Force $vdir | Out-Null
Result 'exe starts (usage)' ((Run $sk @()).out -match 'snapkit')

# ---------------------------------------------------------------- 2. test disks
$okT = NewVhd "$vdir\data.vhdx" 6144 'DATA' 'T'
$okS = NewVhd "$vdir\store.vhdx" 4096 'SNAPSTORE' 'S'
Result 'create test VHDs' ($okT -and $okS)
New-Item -ItemType Directory -Force 'T:\files\dll','T:\files\rand' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.dll" | Select-Object -First 600 | Copy-Item -Destination 'T:\files\dll' -ErrorAction SilentlyContinue
$rng = [System.Random]::new(42)
for ($i=0; $i -lt 40; $i++) { $b = New-Object byte[] (1MB + $rng.Next(0,4MB)); $rng.NextBytes($b); [IO.File]::WriteAllBytes("T:\files\rand\r$i.bin", $b) }
"hello snapkit" | Set-Content 'T:\files\note.txt'
$before = HashTree 'T:\'
Log "T: files hashed: $($before.Count)"

# ---------------------------------------------------------------- 3. create / list / verify
Run $sk @('volumes') | Out-Null
$t0 = Get-Date
$r = Run $sk @('create','T:','--store','auto','--keep','5','--desc','test base')
Result 'create T: snapshot' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$r = Run $sk @('list','--store','auto');      Result 'list shows snapshot' ($r.code -eq 0 -and $r.out -match 'test base')
$r = Run $sk @('verify','1','--store','auto'); Result 'verify #1' ($r.code -eq 0)
Get-ChildItem 'S:\' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { Log "store: $($_.FullName) $([math]::Round($_.Length/1MB,1)) MB" }

# ---------------------------------------------------------------- 4. damage, then restore
Get-ChildItem 'T:\files\dll' | Select-Object -First 300 | Remove-Item -Force
Remove-Item 'T:\files\rand\r1*.bin' -Force
"changed" | Set-Content 'T:\files\note.txt'
$b = New-Object byte[] 50MB; $rng.NextBytes($b); [IO.File]::WriteAllBytes('T:\junk.bin', $b)
$mid = HashTree 'T:\'
Result 'damage applied (sanity)' ((Compare-Object $before $mid).Count -gt 0)
$t0 = Get-Date
$r = Run $sk @('restore','1','--target','auto','--yes','--store','auto')
Result 'restore #1 to T:' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Start-Sleep 3
$after = HashTree 'T:\'
$diff = Compare-Object $before $after
Result 'files identical after restore' ($diff.Count -eq 0 -and $after.Count -eq $before.Count) "before=$($before.Count) after=$($after.Count) diff=$($diff.Count)"
$diff | Select-Object -First 20 | ForEach-Object { Log "  diff: $($_.SideIndicator) $($_.InputObject)" }
$r = Run 'chkdsk.exe' @('T:'); Result 'chkdsk T: clean after restore' ($r.code -eq 0)

# ---------------------------------------------------------------- 5. restore by letter + rotation
$r = Run $sk @('restore','1','--target','T:','--yes','--store','auto'); Result 'restore with --target T:' ($r.code -eq 0)
Run $sk @('create','T:','--store','auto','--keep','2','--desc','second') | Out-Null
Run $sk @('create','T:','--store','auto','--keep','2','--desc','third') | Out-Null
$r = Run $sk @('list','--store','auto')
Result 'keep=2 rotation' (($r.out -notmatch 'test base') -and ($r.out -match 'third')) 
$r = Run $sk @('delete','1','--store','auto'); Result 'delete #1' ($r.code -eq 0)

# ---------------------------------------------------------------- 6. 32-bit build
$r = Run (Join-Path $bin 'snapkit32.exe') @('list','--store','auto')
Result 'snapkit32 list (WoW64)' ($r.code -eq 0)
$r = Run (Join-Path $bin 'snapkit32.exe') @('create','T:','--store','auto','--keep','3','--desc','x86')
Log "INFO: snapkit32 create on 64-bit Windows exit=$($r.code) (VSS from WoW64 is expected to be unsupported; setup uses snapkit64 there)"

# ---------------------------------------------------------------- 7. full setup on a fresh disk
DiskPart @("select vdisk file=`"$vdir\store.vhdx`"", "detach vdisk") | Out-Null   # avoid two SNAPSTORE volumes
$okU = NewVhd "$vdir\sys.vhdx" 8192 'SYSDATA' 'U'
New-Item -ItemType Directory -Force 'U:\data' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 200 | Copy-Item -Destination 'U:\data' -ErrorAction SilentlyContinue
$dSizeBefore = (Get-Partition -DriveLetter D -ErrorAction SilentlyContinue).Size
Run $sk @('volumes') | Out-Null
$t0 = Get-Date
# answers: drive U, store size = suggested default, no daily task, YES
$r = Run (Join-Path $bin 'SnapKitSetup.exe') @() "U`r`n`r`nN`r`nYES`r`n`r`n"
Result 'SnapKitSetup.exe end-to-end on U:' ($okU -and $r.code -eq 0) ("exit=$($r.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$bcd = Run 'bcdedit.exe' @('/enum','osloader')
Result 'boot entry "SnapKit Restore" exists' ($bcd.out -match 'SnapKit Restore')
Result 'Program Files\SnapKit installed' (Test-Path "$env:ProgramFiles\SnapKit\snapkit64.exe")
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('list')
Result 'hidden SNAPSTORE found + first snapshot listed' ($r.code -eq 0 -and $r.out -match 'First snapshot')
Result 'first snapshot is of U: (the chosen drive)' ($r.out -match 'U:')
Result 'other drives untouched (D: same size)' ((Get-Partition -DriveLetter D -ErrorAction SilentlyContinue).Size -eq $dSizeBefore)
$v = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('volumes')
Result 'SNAPSTORE has no drive letter (hidden)' (-not ($v.out -match '(?m)^\s*[A-Z]:\s+SNAPSTORE'))
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('verify','1'); Result 'verify first snapshot from hidden store' ($r.code -eq 0)
Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('volumes') | Out-Null
# inspect the restore image that setup built
$vol = (Get-Volume | Where-Object FileSystemLabel -eq 'SNAPSTORE' | Select-Object -First 1)
if ($vol) {
    $p = $vol.Path
    Log "SNAPSTORE path: $p"
    $wim = Join-Path $p 'sources\boot.wim'
    Result 'boot.wim + boot.sdi on SNAPSTORE' ((Test-Path -LiteralPath $wim) -and (Test-Path -LiteralPath (Join-Path $p 'boot\boot.sdi')))
    if (Test-Path -LiteralPath $wim) {
        Copy-Item -LiteralPath $wim "$vdir\check.wim"
        New-Item -ItemType Directory -Force "$vdir\mnt" | Out-Null
        Run 'dism.exe' @('/Mount-Wim',"/WimFile:$vdir\check.wim",'/Index:1',"/MountDir:$vdir\mnt",'/ReadOnly') | Out-Null
        $ok = (Test-Path "$vdir\mnt\Windows\System32\snapkit.exe") -and (Test-Path "$vdir\mnt\Windows\System32\restore-menu.cmd")
        if (Test-Path "$vdir\mnt\Windows\System32\winpeshl.ini") { Get-Content "$vdir\mnt\Windows\System32\winpeshl.ini" | ForEach-Object { Log "  winpeshl.ini: $_" } }
        Result 'restore image contains snapkit.exe + menu' $ok
        Run 'dism.exe' @('/Unmount-Wim',"/MountDir:$vdir\mnt",'/Discard') | Out-Null
    }
} else { Result 'SNAPSTORE volume after setup' $false }
Run 'reagentc.exe' @('/info') | Out-Null

# ---------------------------------------------------------------- summary
Log ""; Log "================ SUMMARY ================"
$results | ForEach-Object { Log $_ }
$results | Set-Content "$logs\summary.txt"
$fails = ($results | Where-Object { $_ -like 'FAIL*' }).Count
Log "Failures: $fails of $($results.Count)"
exit 0
