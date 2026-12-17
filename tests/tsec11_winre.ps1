# sec fix 11 - WinRE fallback chain for SnapKitSetup (PCs without a working Windows Recovery, e.g. non-genuine / OEM-stripped installs).
# Dot-sourced by run-tests.ps1 (TSEC list). Uses "SnapKitSetup /silent /buildimage <folder>" (builds boot.wim + boot.sdi only).
#  A. control: this runner's own recovery image is used and reported as such
#  B. SK_WINRE_NOLOCAL=1 (pretend: no recovery on this PC) + /winre <winre.wim file> -> image built, path reported
#  C. NOLOCAL + /winre <drive> where sources\install.wim (a fake Windows disc, Winre.wim inside) -> Winre.wim taken out, image built
#  D. NOLOCAL + nothing given -> exit 3, plain EN + AR message with the credit line and the options; no partial image;
#     Windows Recovery state untouched
Log "---- sec fix 11: WinRE fallback chain"
$w11 = "$vdir\sec11"
Remove-Item $w11 -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $w11 | Out-Null
$setup = Join-Path $bin 'SnapKitSetup.exe'
$env:SK_WINRE_NOLOCAL = $null; Remove-Item Env:\SK_WINRE_NOLOCAL -ErrorAction SilentlyContinue

# source winre.wim of the runner (copy; if Windows keeps it registered elsewhere, disable / enable around the copy)
$srcWinre = "$env:WINDIR\System32\Recovery\Winre.wim"
$reOff = $false
if (-not (Test-Path $srcWinre)) { Run 'reagentc.exe' @('/disable') | Out-Null; $reOff = $true }
if (Test-Path $srcWinre) { Copy-Item $srcWinre "$w11\winre.wim" -Force; (Get-Item "$w11\winre.wim").Attributes = 'Normal' }
if ($reOff) { Run 'reagentc.exe' @('/enable') | Out-Null }
$haveSrc = Test-Path "$w11\winre.wim"
Result 'sec11: runner has a Windows Recovery image to use as test source' $haveSrc ""

# ---- A. control
$imgA = "$w11\imgA"
$r = Run $setup @('/silent', '/buildimage', $imgA) $null 1500
Result 'sec11 A: normal PC - own recovery image used and named' ($r.code -eq 0 -and (Test-Path "$imgA\boot.wim") -and $r.out -match 'Restore image source: .*(own Windows Recovery|registered it|Hidden Windows Recovery)') "exit=$($r.code)"

$env:SK_WINRE_NOLOCAL = '1'
try {
    # ---- B. file given
    $imgB = "$w11\imgB"
    $r = Run $setup @('/silent', '/winre', "$w11\winre.wim", '/buildimage', $imgB) $null 1500
    Result 'sec11 B: no recovery on PC + /winre winre.wim -> restore image built' ($r.code -eq 0 -and (Test-Path "$imgB\boot.wim") -and (Test-Path "$imgB\boot.sdi") -and $r.out -match 'Recovery image file you chose') "exit=$($r.code)"

    # ---- C. fake Windows disc (VHD drive with sources\install.wim that holds Windows\System32\Recovery\Winre.wim)
    $okC = $false; $GC = [char[]]'QRSTUVWXYZ' | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
    if ($haveSrc -and $GC) {
        DiskPart @("select vdisk file=`"$vdir\sec11.vhdx`"", "detach vdisk") | Out-Null
        Remove-Item "$vdir\sec11.vhdx" -Force -ErrorAction SilentlyContinue
        $okC = NewVhd "$vdir\sec11.vhdx" 4096 'WINDISC' $GC
    }
    Result 'sec11 C: fake Windows disc drive created' $okC "${GC}:"
    if ($okC) {
        New-Item -ItemType Directory -Force "$w11\fx\Windows\System32\Recovery" | Out-Null
        Copy-Item "$w11\winre.wim" "$w11\fx\Windows\System32\Recovery\Winre.wim" -Force
        New-Item -ItemType Directory -Force "${GC}:\sources" | Out-Null
        $cap = Run 'dism.exe' @('/Capture-Image', "/ImageFile:${GC}:\sources\install.wim", "/CaptureDir:$w11\fx", '/Name:FakeWindows', '/Compress:none') $null 900
        Result 'sec11 C: fake install.wim captured' ($cap.code -eq 0 -and (Test-Path "${GC}:\sources\install.wim")) "exit=$($cap.code)"
        $imgC = "$w11\imgC"
        $r = Run $setup @('/silent', '/winre', "${GC}:\", '/buildimage', $imgC) $null 1800
        Result 'sec11 C: Winre.wim taken out of install.wim on the disc -> restore image built' ($r.code -eq 0 -and (Test-Path "$imgC\boot.wim") -and (Test-Path "$imgC\boot.sdi") -and $r.out -match 'Windows disc / USB you chose') "exit=$($r.code)"
        $leftMounts = (Run 'dism.exe' @('/Get-MountedWimInfo')).out
        Result 'sec11 C: no image left mounted' ($leftMounts -match 'No mounted images found') ''
        DiskPart @("select vdisk file=`"$vdir\sec11.vhdx`"", "detach vdisk") | Out-Null
    }

    # ---- D. nothing available
    $imgD = "$w11\imgD"
    $before = (Run 'reagentc.exe' @('/info')).out
    $r = Run $setup @('/silent', '/buildimage', $imgD) $null 600
    $after = (Run 'reagentc.exe' @('/info')).out
    Result 'sec11 D: nothing found -> exit 3, no half-built image' ($r.code -eq 3 -and -not (Test-Path "$imgD\boot.wim")) "exit=$($r.code)"
    Result 'sec11 D: plain message: options, Arabic line, credit + email' ($r.out -match 'No Windows Recovery image' -and $r.out -match '/winre' -and $r.out -match 'Rescue USB' -and $r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis\.ansari1991@gmail\.com' -and $r.out -match "\[AR\]") ''
    Result 'sec11 D: says in-Windows restore keeps working' ($r.out -match 'inside Windows keeps working|from inside Windows keeps working') ''
    Result 'sec11 D: Windows Recovery state left as it was' (($before -replace '\s','') -eq ($after -replace '\s','')) ''
} finally {
    Remove-Item Env:\SK_WINRE_NOLOCAL -ErrorAction SilentlyContinue
}
Remove-Item $w11 -Recurse -Force -ErrorAction SilentlyContinue
