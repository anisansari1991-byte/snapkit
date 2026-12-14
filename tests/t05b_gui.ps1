# ---------------------------------------------------------------- 0.5b feature 11a: GUI for the 0.5b features (English + Arabic, RTL)
Log "---- 0.5b: GUI ----"
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05b-selftest-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    if ($t) { $t -split "`r?`n" | ForEach-Object { Log "  gui: $_" } }
    Result "GUI $g selftest passes (0 failures)" ($p.ExitCode -eq 0 -and $t -match '\b0 failure')
    Result "GUI $g : Settings + Disk health buttons, Type column" ($t -match 'PASS\s+0\.5b: Settings \+ Disk health buttons' -and $t -match 'PASS\s+0\.5b: snapshot list has a Type column')
    Result "GUI $g : Settings dialog (exclude, retention, compression, schedules) EN + AR" (([regex]::Matches($t, 'PASS\s+0\.5b: Settings dialog \(exclude')).Count -eq 2)
    Result "GUI $g : Disk health dialog EN + AR" (([regex]::Matches($t, 'PASS\s+0\.5b: Disk health dialog')).Count -eq 2)
    Result "GUI $g : Stores dialog (move, NAS, cross-store plan, space) EN + AR" (([regex]::Matches($t, 'PASS\s+0\.5b: Stores dialog')).Count -eq 2)
    Result "GUI $g : Settings checkbox 'Skip daily snapshot when nothing changed' (default on) EN + AR" (([regex]::Matches($t, 'PASS\s+0\.5b: Settings skip-unchanged checkbox')).Count -eq 2)
    Result "GUI $g : Arabic text on the new buttons + About names zstd" ($t -match 'PASS\s+0\.5b: Arabic text on new buttons' -and $t -match 'PASS\s+0\.5b: About names zstd')
}
$gs = Get-Content (Join-Path $root 'src\gui.cpp') -Raw
Result 'GUI create passes no --keep (retention setting decides)' ($gs -notmatch 'L" --keep 0"')
