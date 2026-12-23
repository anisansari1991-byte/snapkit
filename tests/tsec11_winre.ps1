# sec fix 11 - WinRE fallback chain for SnapKitSetup (PCs without a working Windows Recovery, e.g. non-genuine / OEM-stripped installs).
# Dot-sourced by run-tests.ps1 (TSEC list). Uses "SnapKitSetup /silent /buildimage <folder>" (builds boot.wim + boot.sdi only).
#  A. control: this runner's own recovery image is used and reported as such
#  B. SK_WINRE_NOLOCAL=1 (pretend: no recovery on this PC) + /winre <winre.wim file> -> image built, path reported
#  C. NOLOCAL + /winre <drive> where sources\install.wim (a fake Windows disc, Winre.wim inside) -> Winre.wim taken out, image built
#  D. NOLOCAL + nothing given -> exit 3, plain EN + AR message with the credit line and the options; no partial image;
#     Windows Recovery state untouched
#  E-G (fix restore-image, real Win7 x64 / Win10 32-bit exit 3): E protected TrustedInstaller-owned read-only winpeshl.ini +
#     old restore-menu.cmd in the image are replaced; F a folder in the way -> exit 3 naming the file + reason, nothing left
#     mounted; G a Windows ISO read by SnapKit's own UDF reader (SK_ISO_NOMOUNT = like Windows 7, no Mount-DiskImage)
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
if (Test-Path $srcWinre) { Copy-Item $srcWinre "$w11\winre.wim" -Force; (Get-Item -Force "$w11\winre.wim").Attributes = 'Normal' }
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

    $ranEG = $false
    # ---- E. fix restore-image (real Win7 x64 / Win10 32-bit PCs failed with exit 3): the recovery image already holds
    #         System32\winpeshl.ini (and an old SnapKit file) owned by TrustedInstaller, Administrators read-only,
    #         attributes read-only + hidden + system -> setup must replace them and build the image
    $okE = $false
    if ($haveSrc) {
        Copy-Item "$w11\winre.wim" "$w11\winre-ti.wim" -Force; (Get-Item -Force "$w11\winre-ti.wim").Attributes = 'Normal'
        $m = "$w11\timnt"; New-Item -ItemType Directory -Force $m | Out-Null
        $mr = Run 'dism.exe' @('/Mount-Wim', "/WimFile:$w11\winre-ti.wim", '/Index:1', "/MountDir:$m") $null 900
        if ($mr.code -eq 0) {
            $ini = "$m\Windows\System32\winpeshl.ini"
            if (Test-Path -LiteralPath $ini) {
                $a0 = (Get-Item -LiteralPath $ini -Force).Attributes; $o0 = (Get-Acl -LiteralPath $ini).Owner
                Log "  runner's own recovery image already has winpeshl.ini: owner $o0, attributes $a0"
            } else { Log "  runner's own recovery image has no winpeshl.ini - planting one" }
            foreach ($f in @($ini, "$m\Windows\System32\restore-menu.cmd")) {
                if (-not (Test-Path -LiteralPath $f)) { [IO.File]::WriteAllText($f, "[LaunchApp]`r`nAppPath=X:\sources\recovery\recenv.exe`r`n") }
                & attrib.exe +r +h +s $f | Out-Null
                & icacls.exe $f /setowner 'NT SERVICE\TrustedInstaller' | Out-Null
                & icacls.exe $f /inheritance:r /grant:r 'NT SERVICE\TrustedInstaller:F' 'NT AUTHORITY\SYSTEM:RX' 'BUILTIN\Administrators:RX' 'BUILTIN\Users:RX' | Out-Null
            }
            $o1 = (Get-Acl -LiteralPath $ini).Owner; $a1 = (Get-Item -LiteralPath $ini -Force).Attributes
            $denied = $false; try { [IO.File]::WriteAllText($ini, 'x') } catch { $denied = $true }
            Log "  planted: owner $o1, attributes $a1, plain overwrite refused: $denied"
            $cm = Run 'dism.exe' @('/Unmount-Wim', "/MountDir:$m", '/Commit') $null 900
            $okE = $cm.code -eq 0 -and $o1 -match 'TrustedInstaller' -and $denied
        }
        Remove-Item $m -Recurse -Force -ErrorAction SilentlyContinue
    }
    Result 'restore-image E: test image has a TrustedInstaller-owned, read-only winpeshl.ini that a plain overwrite cannot change' $okE ''
    if ($okE) {
        $imgE = "$w11\imgE"
        $r = Run $setup @('/silent', '/winre', "$w11\winre-ti.wim", '/buildimage', $imgE) $null 1500
        Result 'restore-image E: setup replaces the protected files and builds the image (exit 0)' ($r.code -eq 0 -and (Test-Path "$imgE\boot.wim") -and $r.out -match 'replacing Windows\\System32\\winpeshl\.ini' -and $r.out -match 'SnapKit files in the restore image checked') "exit=$($r.code)"
        $okIn = $false; $m2 = "$w11\chk"; New-Item -ItemType Directory -Force $m2 | Out-Null
        if ((Run 'dism.exe' @('/Mount-Wim', "/WimFile:$imgE\boot.wim", '/Index:1', "/MountDir:$m2", '/ReadOnly') $null 900).code -eq 0) {
            $t = Get-Content -LiteralPath "$m2\Windows\System32\winpeshl.ini" -Raw -ErrorAction SilentlyContinue
            $mt = Get-Content -LiteralPath "$m2\Windows\System32\restore-menu.cmd" -Raw -ErrorAction SilentlyContinue
            $menuOk = $mt -match 'Anis Ansari' -and $mt -notmatch 'recenv'
            $okIn = $t -match 'restore-start\.cmd' -and $menuOk
            Log "  winpeshl.ini in the new image: $t  restore-menu.cmd = SnapKit's: $menuOk"
            Run 'dism.exe' @('/Unmount-Wim', "/MountDir:$m2", '/Discard') $null 600 | Out-Null
        }
        Remove-Item $m2 -Recurse -Force -ErrorAction SilentlyContinue
        Result 'restore-image E: the saved image starts SnapKit (new winpeshl.ini, SnapKit restore-menu.cmd)' $okIn ''
    }

    # ---- F. every failing step says which file and why (a folder in the way of winpeshl.ini), mount thrown away
    $okF = $false
    if ($haveSrc) {
        Copy-Item "$w11\winre.wim" "$w11\winre-bad.wim" -Force; (Get-Item -Force "$w11\winre-bad.wim").Attributes = 'Normal'
        $m = "$w11\fmnt"; New-Item -ItemType Directory -Force $m | Out-Null
        if ((Run 'dism.exe' @('/Mount-Wim', "/WimFile:$w11\winre-bad.wim", '/Index:1', "/MountDir:$m") $null 900).code -eq 0) {
            $ini = "$m\Windows\System32\winpeshl.ini"
            if (Test-Path -LiteralPath $ini) { & attrib.exe -r -h -s $ini | Out-Null; & takeown.exe /f $ini /a | Out-Null; & icacls.exe $ini /grant 'BUILTIN\Administrators:F' | Out-Null; Remove-Item -LiteralPath $ini -Force }
            New-Item -ItemType Directory -Force "$ini" | Out-Null; Set-Content "$ini\keep.txt" 'x'
            $okF = (Run 'dism.exe' @('/Unmount-Wim', "/MountDir:$m", '/Commit') $null 900).code -eq 0
        }
        Remove-Item $m -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($okF) {
        $imgF = "$w11\imgF"
        $r = Run $setup @('/silent', '/winre', "$w11\winre-bad.wim", '/buildimage', $imgF) $null 1500
        $left = (Run 'dism.exe' @('/Get-MountedWimInfo')).out
        Result 'restore-image F: a step that cannot work -> exit 3 with the file and the reason, EN + AR line, credit' ($r.code -eq 3 -and $r.out -match 'winpeshl\.ini is in the way' -and $r.out -match 'could not finish the restore image' -and $r.out -match 'Developed by Anis Ansari' -and -not (Test-Path "$imgF\boot.wim")) "exit=$($r.code)"
        Result 'restore-image F: the unfinished image was thrown away (nothing left mounted)' ($left -match 'No mounted images found') ''
    } else { Result 'restore-image F: test image with a folder in the way prepared' $false '' }

    # ---- G. a Windows ISO opened WITHOUT Mount-DiskImage (Windows 7 has none): SnapKit reads the UDF disc image itself
    $okG = $false; $iso = "$w11\win-test.iso"
    if ($haveSrc) {
        try {
            if (-not ('SkIsoWriter' -as [type])) {
                Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Runtime.InteropServices.ComTypes;
public static class SkIsoWriter {
    public static void Save(object stream, string path) {
        IStream s = (IStream)stream; byte[] buf = new byte[1 << 20]; IntPtr pr = Marshal.AllocHGlobal(4);
        try { using (FileStream o = File.Create(path)) { while (true) { s.Read(buf, buf.Length, pr); int n = Marshal.ReadInt32(pr); if (n <= 0) break; o.Write(buf, 0, n); } } }
        finally { Marshal.FreeHGlobal(pr); }
    }
}
'@
            }
            $src = "$w11\isosrc"; New-Item -ItemType Directory -Force "$src\sources", "$src\boot" | Out-Null
            Copy-Item "$w11\winre.wim" "$src\sources\boot.wim" -Force
            $sdi = @("$env:WINDIR\Boot\DVD\PCAT\boot.sdi", "$env:WINDIR\Boot\DVD\EFI\boot.sdi") | Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($sdi) { Copy-Item $sdi "$src\boot\boot.sdi" -Force }
            $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
            $fsi.ChooseImageDefaultsForMediaType(13); $fsi.FileSystemsToCreate = 4; $fsi.UDFRevision = 0x102; $fsi.VolumeName = 'SKTESTWIN'
            $fsi.Root.AddTree($src, $false)
            [SkIsoWriter]::Save($fsi.CreateResultImage().ImageStream, $iso)
            $okG = (Test-Path $iso) -and (Get-Item $iso).Length -gt 1MB
        } catch { Log "  ISO could not be made with IMAPI2: $_" }
    }
    Result 'restore-image G: test Windows ISO (UDF, made by Windows IMAPI2) with sources\boot.wim' $okG "$iso"
    if ($okG) {
        $env:SK_ISO_NOMOUNT = '1'
        try {
            $imgG = "$w11\imgG"
            $r = Run $setup @('/silent', '/winre', $iso, '/buildimage', $imgG) $null 1500
            Result 'restore-image G: ISO read by SnapKit itself (no Mount-DiskImage, like Windows 7) -> image built' ($r.code -eq 0 -and (Test-Path "$imgG\boot.wim") -and $r.out -match 'out of the disc image' -and $r.out -match 'disc image you chose') "exit=$($r.code)"
        } finally { Remove-Item Env:\SK_ISO_NOMOUNT -ErrorAction SilentlyContinue }
    }
    $ranEG = $true
} finally {
    Remove-Item Env:\SK_WINRE_NOLOCAL -ErrorAction SilentlyContinue
}
# a script error inside the try block above jumps to finally and would skip checks without a FAIL: count it
Result 'restore-image E-G: every part of the test ran to the end' $ranEG ''
Remove-Item $w11 -Recurse -Force -ErrorAction SilentlyContinue
