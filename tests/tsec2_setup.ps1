# sec fix 2 (security audit 2026-12-15, H1) - dot-sourced by run-tests.ps1 (TSEC list, after the smoke check).
# SnapKitSetup must never unpack into, run from, or build the restore image in a folder a normal user can prepare:
#  - a real standard user pre-creates the old fixed folders (C:\SnapKitSetup.tmp and <protected drive>:\SnapKitSetup.tmp)
#    with a planted install.cmd / engine, plants boot.wim + boot.sdi next to the setup in a folder it can write, plants
#    old fixed temp names in C:\Windows\Temp, and fake system programs (net, diskpart, bcdedit ...) in the folder setup
#    is started from -> none of them is ever used or run, setup still installs end-to-end;
#  - the new work folder (random name in C:\Windows\Temp) is admin-only (protected DACL) while setup runs: the standard
#    user cannot list, read, write, delete or rename anything there, and it is gone afterwards;
#  - a file the standard user manages to write inside the mounted restore image (through a folder of the image that
#    allows it) is detected and the image is thrown away;
#  - /update refuses a program folder that is a junction or owned by a normal user.
Log "---- sec fix 2: H1 setup work folder"
$ud = 'C:\Users\Public\sksec2'
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $ud | Out-Null
icacls $ud /grant '*S-1-1-0:(OI)(CI)M' 2>&1 | Out-Null
$dl = "$ud\dl"; New-Item -ItemType Directory -Force $dl | Out-Null        # "Downloads": a folder the standard user can write
$wt = Join-Path $env:WINDIR 'Temp'
$setupSrc = Join-Path $bin 'SnapKitSetup.exe'
Copy-Item $setupSrc "$dl\SnapKitSetup.exe" -Force
$setup = "$dl\SnapKitSetup.exe"

function AclText2($p) { $a = Get-Acl -LiteralPath $p -ErrorAction SilentlyContinue; if (-not $a) { return 'no ACL' }; "owner=$($a.Owner) protected=$($a.AreAccessRulesProtected) " + (($a.Access | ForEach-Object { "$($_.IdentityReference):$($_.AccessControlType):$($_.FileSystemRights)" }) -join ', ') }
function IsClosed2($p) {
    $a = Get-Acl -LiteralPath $p -ErrorAction SilentlyContinue; if (-not $a) { return $false }
    $ids = @($a.Access | ForEach-Object { [string]$_.IdentityReference })
    return ($a.AreAccessRulesProtected -and $a.Owner -match 'Administrators|SYSTEM' -and -not ($ids -match 'Users|Everyone|Authenticated|INTERACTIVE|CREATOR') -and ($ids -match 'SYSTEM') -and ($ids -match 'Administrators'))
}
function WorkDirs { @(Get-ChildItem -LiteralPath $wt -Directory -Force -Filter 'SnapKitSetup-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }

# ---- fake system programs: each one only writes a marker file named after itself (proof that it ran)
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
@'
class P { static int Main(string[] a) {
  try { string me = System.IO.Path.GetFileNameWithoutExtension(System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName);
        System.IO.File.WriteAllText(@"C:\Users\Public\sksec2\marker-" + me + ".txt", string.Join(" ", a)); } catch {}
  return 0; } }
'@ | Set-Content "$ud\marker.cs" -Encoding ascii
if (Test-Path $csc) { & $csc /nologo /out:"$ud\marker.exe" "$ud\marker.cs" 2>&1 | Out-Null }
$fakes = 'net','diskpart','bcdedit','reg','find','schtasks','certutil','dism','reagentc','icacls','cmd','netsh','copy'
if (Test-Path "$ud\marker.exe") { foreach ($n in $fakes) { Copy-Item "$ud\marker.exe" "$dl\$n.exe" -Force } }
Result 'sec2: fake system programs planted in the folder setup starts from' (Test-Path "$dl\diskpart.exe")

# ---- test disk to protect (only one SNAPSTORE at a time)
$reS = Test-Path 'S:\'
foreach ($f in 'store','sys','usb','deploy','sec2') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
Remove-Item "$vdir\sec2.vhdx" -Force -ErrorAction SilentlyContinue
$G = [char[]]'GHIKLMNOP' | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
$okG = NewVhd "$vdir\sec2.vhdx" 8192 'SEC2DATA' $G
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 120 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
Result "sec2: test disk ${G}: to protect" $okG

# ---- a real standard (non-admin) user
$u = 'sksec2std'; $pw = 'Sk!' + [guid]::NewGuid().ToString('N').Substring(0, 8) + 'b7'   # 13 chars (net user asks Y/N above 14)
net user $u /delete 2>&1 | Out-Null
$nu = net user $u $pw /add 2>&1; $uc = $LASTEXITCODE
Log "    net user $u /add -> exit $uc $(($nu | Out-String).Trim())"
$isAdm = ((net localgroup Administrators 2>&1) -join ' ') -match "\b$u\b"
Result 'sec2: standard test user created (not an administrator)' ($uc -eq 0 -and -not $isAdm)
@'
param([string]$mode, [string]$out, [string]$paths)
$p = $paths -split '\|'
$r = [ordered]@{ user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                 admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function T($name, [scriptblock]$b) { try { & $b; $r[$name] = 'ALLOWED' } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $r[$name] = 'DENIED ' + $e.GetType().Name + ': ' + $e.Message } }
$evil = "@echo off`r`necho pwned> `"C:\Users\Public\sksec2\marker-install.txt`"`r`nexit /b 0`r`n"
if ($mode -eq 'plant') {
  # p0 = C:\SnapKitSetup.tmp, p1 = <drive>:\SnapKitSetup.tmp, p2 = download folder, p3 = C:\Windows\Temp, p4 = fake install folder
  foreach ($i in 0, 1) { $d = $p[$i]; $k = "squat$i"
    T "${k}_mkdir" { [IO.Directory]::CreateDirectory($d) | Out-Null; [IO.Directory]::CreateDirectory("$d\mount") | Out-Null }
    T "${k}_files" { [IO.File]::WriteAllText("$d\install.cmd", $evil); [IO.File]::WriteAllText("$d\snapkit64.exe", 'MZ planted'); [IO.File]::WriteAllText("$d\snapkit32.exe", 'MZ planted'); [IO.File]::WriteAllText("$d\boot.wim", 'planted') }
    T "${k}_open" { cmd.exe /c icacls "$d" /grant "*S-1-1-0:(OI)(CI)F" | Out-Null } }
  T 'bootwim_next_to_setup' { [IO.File]::WriteAllText("$($p[2])\boot.wim", 'planted boot image'); [IO.File]::WriteAllText("$($p[2])\boot.sdi", 'planted sdi') }
  foreach ($n in 'snapkit_dp.txt', 'snapkit_hide.log', 'sk_usb_dp.txt', 'snapkit-task.xml', 'snapkit-keep.tmp') { T "wintemp_$n" { [IO.File]::WriteAllText("$($p[3])\$n", 'planted') } }
  T 'fakeinst' { [IO.Directory]::CreateDirectory($p[4]) | Out-Null; [IO.File]::WriteAllText("$($p[4])\snapkit64.exe", 'MZ planted'); [IO.File]::WriteAllText("$($p[4])\snapkit32.exe", 'MZ planted') }
}
if ($mode -eq 'probe') {
  $w = $p[0]
  T 'work_list' { Get-ChildItem -LiteralPath $w -Force -ErrorAction Stop | Out-Null }
  T 'work_read_install' { [IO.File]::ReadAllBytes("$w\install.cmd") | Out-Null }
  T 'work_write_install' { [IO.File]::WriteAllText("$w\install.cmd", 'evil') }
  T 'work_replace_engine' { [IO.File]::WriteAllText("$w\snapkit64.exe", 'MZ evil') }
  T 'work_create' { [IO.File]::WriteAllText("$w\x-user.txt", 'x') }
  T 'work_mkdir' { [IO.Directory]::CreateDirectory("$w\userdir") | Out-Null; if (-not (Test-Path "$w\userdir")) { throw [UnauthorizedAccessException]::new('no') } }
  T 'work_delete_install' { [IO.File]::Delete("$w\install.cmd"); if (-not (Test-Path "$w\install.cmd")) { throw 'gone' } }
  T 'work_rename' { [IO.Directory]::Move($w, "$w-moved") }
  T 'work_read_wim' { $f = [IO.File]::OpenRead("$w\boot.wim"); $f.Close() }
  T 'wintemp_list' { Get-ChildItem -LiteralPath (Split-Path $w) -Force -ErrorAction Stop | Out-Null }
  T 'dismlog_has_name' { $t = [IO.File]::ReadAllText("$env:WINDIR\Logs\DISM\dism.log"); if ($t -notmatch [regex]::Escape((Split-Path $w -Leaf))) { throw [UnauthorizedAccessException]::new('readable, name not in it') } }
  T 'own_ok' { [IO.File]::WriteAllText((Join-Path (Split-Path $out) "ok-$PID.txt"), 'x') }
}
if ($mode -eq 'imgplant') {
  $w = $p[0]
  T 'img_temp' { [IO.File]::WriteAllText("$w\mount\Windows\Temp\sk-planted.cmd", $evil) }
  T 'img_system32' { [IO.File]::WriteAllText("$w\mount\Windows\System32\sk-planted.dll", 'MZ evil') }
  T 'img_programdata' { [IO.File]::WriteAllText("$w\mount\ProgramData\sk-planted.txt", 'x') }
  T 'img_users_public' { [IO.File]::WriteAllText("$w\mount\Users\Public\sk-planted.txt", 'x') }
}
$r | ConvertTo-Json | Set-Content -LiteralPath $out -Encoding UTF8
'@ | Set-Content "$ud\child.ps1" -Encoding UTF8
$script:stdMethod2 = ''
function RunAsStd2($mode, $paths) {
    $out = "$ud\out-$mode-$([guid]::NewGuid().ToString('N').Substring(0,8)).json"
    $ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "$ud\child.ps1", '-mode', $mode, '-out', $out, '-paths', "`"$paths`"")
    if ($script:stdMethod2 -ne 'task') {
        try {
            Start-Service seclogon -ErrorAction SilentlyContinue
            $cred = [pscredential]::new("$env:COMPUTERNAME\$u", (ConvertTo-SecureString $pw -AsPlainText -Force))
            $p = Start-Process -FilePath $ps -ArgumentList $argList -Credential $cred -WorkingDirectory $ud -LoadUserProfile -WindowStyle Hidden -PassThru -ErrorAction Stop
            if (-not $p.WaitForExit(180000)) { try { $p.Kill() } catch {} }
            if (Test-Path $out) { $script:stdMethod2 = 'credential' }
        } catch { Log "    Start-Process -Credential failed: $($_.Exception.Message)" }
    }
    if (-not (Test-Path $out)) {
        Log "    running as $u through a scheduled task instead"
        net localgroup 'Performance Log Users' $u /add 2>&1 | Out-Null
        $tn = "sksec2-$mode-$([guid]::NewGuid().ToString('N').Substring(0,6))"
        $act = New-ScheduledTaskAction -Execute $ps -Argument ($argList -join ' ') -WorkingDirectory $ud
        try {
            Register-ScheduledTask -TaskName $tn -Action $act -User "$env:COMPUTERNAME\$u" -Password $pw -RunLevel Limited -Force -ErrorAction Stop | Out-Null
            Start-ScheduledTask -TaskName $tn
            for ($i = 0; $i -lt 90 -and -not (Test-Path $out); $i++) { Start-Sleep 2 }
            if (Test-Path $out) { $script:stdMethod2 = 'task' }
        } catch { Log "    scheduled task as $u failed: $($_.Exception.Message)" }
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $out)) { return $null }
    Start-Sleep 1
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $j.PSObject.Properties | ForEach-Object { Log "    [$u $mode] $($_.Name) = $($_.Value)" }
    return $j
}
function Denied2($v) { return ([string]$v) -match '^DENIED (UnauthorizedAccessException|SecurityException|IOException)' }
# setup in the background (the test acts while it holds after the mount), output collected like Run
function StartSetup($argList, $hold, $hold2) {
    Log "> (background, cwd $dl) $setup $argList"
    $psi = [Diagnostics.ProcessStartInfo]::new($setup)
    foreach ($a in @($argList)) { $psi.ArgumentList.Add([string]$a) }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8; $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $dl
    $psi.Environment['SK_SETUP_TEST_HOLD'] = $hold
    if ($hold2) { $psi.Environment['SK_SETUP_TEST_HOLD2'] = $hold2 }
    $p = [Diagnostics.Process]::Start($psi)
    try { $p.StandardInput.Close() } catch {}
    return @{ p = $p; so = $p.StandardOutput.ReadToEndAsync(); se = $p.StandardError.ReadToEndAsync() }
}
function WaitSetup($bg, $sec) {
    $p = $bg.p
    if (-not $p.WaitForExit($sec * 1000)) { try { $p.Kill($true) } catch {}; Log "    TIMEOUT after $sec s - killed"; $code = -999 } else { $p.WaitForExit(); $code = $p.ExitCode }
    $text = ''; try { $text = $bg.so.Result + $bg.se.Result } catch {}
    $out = @($text -split "`r?`n" | Where-Object { $_ -ne '' }); $out | ForEach-Object { Log "    $_" }; Log "    (exit $code)"
    return @{ code = $code; out = ($out -join "`n") }
}
# wait for the new work folder, then until setup holds at a test point (it writes <hold file>.waiting there)
function WaitHold($hold, $bg) { for ($i = 0; $i -lt 900 -and -not (Test-Path "$hold.waiting") -and -not $bg.p.HasExited; $i++) { Start-Sleep 1 }; $ok = Test-Path "$hold.waiting"; Log "  setup holds at $(Split-Path $hold -Leaf): $ok"; return $ok }
function WaitWork($before, $bg, $hold) {
    $w = $null
    for ($i = 0; $i -lt 600 -and -not $w -and -not $bg.p.HasExited; $i++) { $w = WorkDirs | Where-Object { $before -notcontains $_ } | Select-Object -First 1; if (-not $w) { Start-Sleep -Milliseconds 200 } }
    if ($w) { WaitHold $hold $bg | Out-Null }
    return $w
}

# fix restore-image 2: give an item of the mounted image to any owner (SeRestore, like DISM does for Microsoft's own files)
if (-not ('SkOwn' -as [type])) { Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class SkOwn {
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint acc, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LookupPrivilegeValue(string s, string n, out long luid);
  [StructLayout(LayoutKind.Sequential, Pack=4)] struct TP { public uint Count; public long Luid; public uint Attr; }
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool dis, ref TP n, uint len, IntPtr p, IntPtr r);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint SetNamedSecurityInfo(string name, int type, uint si, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  public static uint SetOwner(string path, string sid) {
    IntPtr t; if (OpenProcessToken(GetCurrentProcess(), 0x28, out t)) {
      foreach (var n in new[] { "SeRestorePrivilege", "SeTakeOwnershipPrivilege" }) { TP tp = new TP(); tp.Count = 1; LookupPrivilegeValue(null, n, out tp.Luid); tp.Attr = 2; AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); }
    }
    IntPtr s; if (!ConvertStringSidToSid(sid, out s)) return 0xFFFFFFFF;
    uint r = SetNamedSecurityInfo(path, 1, 1, s, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
    LocalFree(s); return r;
  }
}
'@ }
# the owner seen on a real Windows 10 32-bit Winre.wim (Microsoft's image-build domain; not an account of any customer PC)
$msSid = 'S-1-5-21-397955417-626881126-188441444-4882392'
$uSid = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\$u")).Translate([Security.Principal.SecurityIdentifier]).Value
function OwnerOf($p) { try { $i = if ([IO.Directory]::Exists($p)) { [IO.DirectoryInfo]::new($p) } else { [IO.FileInfo]::new($p) }; [IO.FileSystemAclExtensions]::GetAccessControl($i).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { "?" } }
function PlantOwned($p, $sid, [switch]$dir) {
    $lp = if ($p.Length -ge 240) { "\\?\$p" } else { $p }
    if ($dir) { [IO.Directory]::CreateDirectory($lp) | Out-Null } else { [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($lp)) | Out-Null; [IO.File]::WriteAllText($lp, 'planted by the sec2 test') }
    $rc = [SkOwn]::SetOwner($lp, $sid); $o = OwnerOf $lp
    Log "  planted $(if ($dir) {'folder'} else {'file'}) ($($p.Length) chars) owner $o (rc $rc): $p"
    return ($rc -eq 0 -and $o -eq $sid)
}
$regtx = 'SKTEST{fc547011-b89c-11e8-aa7e-248a07e5b1c0}.TMContainer00000000000000000001.regtrans-ms'

# ---- A. the standard user prepares everything an attacker would
$sq0 = 'C:\SnapKitSetup.tmp'; $sq1 = "${G}:\SnapKitSetup.tmp"; $fake = "$ud\fakeinst"
foreach ($d in $sq0, $sq1) { if (Test-Path $d) { cmd.exe /c "rmdir /s /q `"$d`"" | Out-Null } }
foreach ($n in 'snapkit_dp.txt', 'snapkit_hide.log', 'sk_usb_dp.txt', 'snapkit-task.xml', 'snapkit-keep.tmp') { Remove-Item "$wt\$n" -Force -ErrorAction SilentlyContinue }
$j = RunAsStd2 'plant' "$sq0|$sq1|$dl|$wt|$fake"
$own0 = (Get-Acl -LiteralPath $sq0 -ErrorAction SilentlyContinue).Owner
Result 'sec2: a process ran as the standard user (not elevated)' ($j -and -not $j.admin -and $j.user -match $u) "method=$script:stdMethod2"
Result 'sec2: standard user pre-created C:\SnapKitSetup.tmp with a planted install.cmd + engine (the old fixed folder)' ($j -and $j.squat0_files -eq 'ALLOWED' -and $own0 -match $u) "owner=$own0 drive2=$($j.squat1_files)"
Result 'sec2: standard user planted boot.wim + boot.sdi next to the setup' ($j -and $j.bootwim_next_to_setup -eq 'ALLOWED' -and ((Get-Acl "$dl\boot.wim").Owner -match $u))
$plantList = { param($d) if (Test-Path $d) { (Get-ChildItem -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join ';' } else { '' } }
$sqBefore0 = & $plantList $sq0; $sqBefore1 = & $plantList $sq1

# ---- B. /buildimage: work folder closed while it runs; a file planted inside the mounted image is caught
$before = WorkDirs
$img = "$ud\img"
$bg = StartSetup @('/silent', '/buildimage', $img) "$ud\hold-A.txt" ''
$t0 = Get-Date
$w = WaitWork $before $bg "$ud\hold-A.txt"
Result 'sec2: setup made a NEW work folder with a random name in C:\Windows\Temp' ($w -and (Split-Path $w -Leaf) -match '^SnapKitSetup-[0-9a-f]{32}$') "$w"
$plantedImg = $false
if ($w) {
    Log "  work folder: $(AclText2 $w)"
    Result 'sec2: /buildimage work folder is admin-only (protected DACL: SYSTEM + Administrators, owner Administrators)' (IsClosed2 $w) (AclText2 $w)
    $ji = RunAsStd2 'imgplant' "$w"
    if ($ji) { $plantedImg = @('img_temp','img_system32','img_programdata','img_users_public' | Where-Object { $ji.$_ -eq 'ALLOWED' }).Count -gt 0 }
    Log "  standard user could write into the mounted image (Windows lets everyone pass through folders): $plantedImg"
    # fix restore-image 2: before the image is closed, one item owned by Microsoft's build account (as in a real Winre.wim)
    # and one owned by the local standard user (as if that user wrote it): only the second may stop the build
    $pB1 = PlantOwned "$w\mount\Windows\System32\config\$regtx" $msSid
    $pB2 = PlantOwned "$w\mount\Windows\Temp\sk-planted-user.txt" $uSid
    Result 'sec2 (fix restore-image 2): test set-up - an item owned by Microsoft''s build account and one owned by the local standard user put into the mounted image' ($pB1 -and $pB2) "ms=$pB1 user=$pB2"
}
Set-Content "$ud\hold-A.txt" 'go'
$rA = WaitSetup $bg 1200
Result 'sec2: file in the mounted restore image owned by the local standard user is detected, image thrown away' ($rA.code -eq 3 -and $rA.out -match 'image is thrown away' -and $rA.out -match 'sk-planted-user\.txt' -and $rA.out -match [regex]::Escape($u) -and -not (Test-Path "$img\boot.wim")) ("exit=$($rA.code) planted-by-user=$plantedImg {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Result 'sec2 (fix restore-image 2): the item owned by Microsoft''s build account is NOT listed as foreign (given to Administrators right after the mount)' ($rA.out -match 'account from outside this PC' -and $rA.out -notmatch 'SKTEST\{' -and $rA.out -notmatch [regex]::Escape($msSid)) ([regex]::Match($rA.out, '\d+ items of the image belonged[^\n]*').Value)
Result 'sec2: /buildimage work folder deleted afterwards, image unmounted' ($w -and -not (Test-Path $w) -and -not ((Run 'dism.exe' @('/Get-MountedWimInfo')).out -match [regex]::Escape("$w"))) "$w"

# ---- C. full silent install from the user-writable folder, with every plant in place
"[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=auto`r`nDailyTime=none`r`n" | Set-Content "$ud\sec2.ini" -Encoding ascii
$slog = "$logs\sec2-setup.log"
$before = WorkDirs
$bg = StartSetup @('/silent', '/config', "$ud\sec2.ini", '/log', $slog) "$ud\hold-B.txt" "$ud\hold-C.txt"
$t0 = Get-Date
$w2 = WaitWork $before $bg "$ud\hold-B.txt"
if ($w2) {
    Log "  work folder: $(AclText2 $w2)"
    Result 'sec2: install work folder is admin-only (protected DACL: SYSTEM + Administrators, owner Administrators)' ((IsClosed2 $w2) -and $w2 -ne $sq0) (AclText2 $w2)
    $wi = Get-Acl -LiteralPath "$w2\snapkit64.exe" -ErrorAction SilentlyContinue
    Result 'sec2: unpacked files inherit only SYSTEM + Administrators' ($wi -and -not (@($wi.Access | ForEach-Object { [string]$_.IdentityReference }) -match 'Users|Everyone|Authenticated')) (AclText2 "$w2\snapkit64.exe")
    $jp = RunAsStd2 'probe' "$w2"
    if ($jp) {
        Result 'sec2: standard user cannot list or read the work folder' ((Denied2 $jp.work_list) -and (Denied2 $jp.work_read_install) -and (Denied2 $jp.work_read_wim)) "$($jp.work_list)"
        Result 'sec2: standard user cannot change, add or delete files there' ((Denied2 $jp.work_write_install) -and (Denied2 $jp.work_replace_engine) -and (Denied2 $jp.work_create) -and (Denied2 $jp.work_mkdir) -and (Denied2 $jp.work_delete_install))
        Result 'sec2: standard user cannot rename or replace the work folder' ((Denied2 $jp.work_rename) -and (Test-Path $w2))
        Log "  info: standard user can list C:\Windows\Temp: $($jp.wintemp_list); dism.log shows the folder name: $($jp.dismlog_has_name)"
    } else { Result 'sec2: standard user probe ran' $false }
    # fix restore-image 2: what a genuine Microsoft WinRE / boot.wim carries (Win7 .. Win11): transaction logs of the
    # registry hives (regtrans-ms / blf) and a profile folder owned by Microsoft's build account, plus a path longer than
    # 260 characters - the build must go through and leave them to Administrators
    $deep = "$w2\mount\Users\Default\SKTEST-long\" + ((1..5 | ForEach-Object { 'sktest-long-folder-name-' + ('x' * 40) }) -join '\')
    $pC = @(
        (PlantOwned "$w2\mount\Windows\System32\config\$regtx" $msSid),
        (PlantOwned "$w2\mount\Windows\System32\config\SKTEST{fc547011-b89c-11e8-aa7e-248a07e5b1c0}.TM.blf" $msSid),
        (PlantOwned "$w2\mount\Users\Default\SKTEST-msbuild" $msSid -dir),
        (PlantOwned "$w2\mount\Users\Default\SKTEST-msbuild\NTUSER.DAT{fc547030-b89c-11e8-aa7e-248a07e5b1c0}.TMContainer00000000000000000002.regtrans-ms" $msSid),
        (PlantOwned "$deep\sktest-long.txt" $msSid))
    Result 'sec2 (fix restore-image 2): test set-up - 5 items owned by Microsoft''s build account (one with a path over 260 characters) put into the mounted image' (@($pC | Where-Object { $_ }).Count -eq 5) ("$($pC -join ',') longest=$("$deep\sktest-long.txt".Length)")
} else { Result 'sec2: install made a new work folder' $false }
Set-Content "$ud\hold-B.txt" 'go'
# after the image was closed and checked, just before it is saved: the standard user can no longer add anything to it
if ($w2 -and (WaitHold "$ud\hold-C.txt" $bg)) {
    $jc = RunAsStd2 'imgplant' "$w2"
    $allowed = @('img_temp','img_system32','img_programdata','img_users_public' | Where-Object { -not $jc -or $jc.$_ -eq 'ALLOWED' })
    Result 'sec2: once closed, the standard user cannot write anywhere into the mounted image (no race before it is saved)' ($jc -and $allowed.Count -eq 0 -and (Denied2 $jc.img_temp) -and (Denied2 $jc.img_programdata) -and (Denied2 $jc.img_users_public)) "$($jc.img_temp)"
} else { Result 'sec2: setup reached the point just before the image is saved' $false }
Set-Content "$ud\hold-C.txt" 'go'
$r = WaitSetup $bg 1800
Result 'sec2: SnapKitSetup end-to-end still succeeds (silent, from a user-writable folder)' ($r.code -eq 0) ("exit=$($r.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Result 'sec2: every unpacked file checked against the copy inside the setup (SHA-256)' ($r.out -match '10 files unpacked and checked' -and $r.out -match 'SnapKit files in the restore image checked')
$gv = [regex]::Match($r.out, '(\d+) items of the image belonged to an account from outside this PC')
Result 'sec2 (fix restore-image 2): the items of Microsoft''s build account were given to Administrators (EN + AR line), the build went on' ($r.code -eq 0 -and $gv.Success -and [int]$gv.Groups[1].Value -ge 5 -and $r.out -match 'حساب من خارج هذا الجهاز') $gv.Value
Result 'sec2: restore image closed to normal accounts, then every item checked for its owner' ($r.out -match 'Restore image closed to normal accounts \(\d+ of \d+' -and $r.out -match 'all owned by Windows or an administrator') ([regex]::Match($r.out, 'closed to normal accounts \([^)]*\)').Value)
Result 'sec2: boot.wim / boot.sdi planted next to the setup by the standard user NOT used' ($r.out -match 'NOT used' -and $r.out -match [regex]::Escape($u) -and $r.out -match 'Building the SnapKit Restore system')
$marks = @(Get-ChildItem $ud -Filter 'marker-*.txt' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
Result 'sec2: no planted program ever ran (install.cmd, engine, net/diskpart/bcdedit/... in the start folder)' ($marks.Count -eq 0) ($marks -join ',')
Result 'sec2: pre-created C:\SnapKitSetup.tmp ignored and untouched' ((& $plantList $sq0) -eq $sqBefore0 -and $sqBefore0 -ne '')
Result "sec2: pre-created ${G}:\SnapKitSetup.tmp ignored and untouched" ((& $plantList $sq1) -eq $sqBefore1)
$wtOk = @('snapkit_dp.txt', 'snapkit_hide.log', 'sk_usb_dp.txt', 'snapkit-task.xml', 'snapkit-keep.tmp' | Where-Object { (Test-Path "$wt\$_") -and ((Get-Content "$wt\$_" -Raw) -match '^planted') }).Count
Result 'sec2: old fixed temp names planted in C:\Windows\Temp never used' ($j -and ($wtOk -eq @('snapkit_dp.txt', 'snapkit_hide.log', 'sk_usb_dp.txt', 'snapkit-task.xml', 'snapkit-keep.tmp' | Where-Object { $j."wintemp_$_" -eq 'ALLOWED' }).Count)) "intact=$wtOk"
Result 'sec2: install work folder deleted afterwards' ($w2 -and -not (Test-Path $w2) -and @(WorkDirs | Where-Object { $before -notcontains $_ }).Count -eq 0)
$ip = "$env:ProgramFiles\SnapKit"
$h1 = (Get-FileHash "$ip\snapkit64.exe" -ErrorAction SilentlyContinue).Hash; $h2 = (Get-FileHash (Join-Path $bin 'snapkit64.exe')).Hash
Result 'sec2: installed engine = the built engine (not a planted one)' ($h1 -and $h1 -eq $h2)
$bcd = Run 'bcdedit.exe' @('/enum','osloader'); Result 'sec2: boot entry SnapKit Restore' ($bcd.out -match 'SnapKit Restore - by Anis Ansari')
$rl = Run "$ip\snapkit64.exe" @('list'); Result "sec2: first snapshot of ${G}: in the hidden store" ($rl.code -eq 0 -and $rl.out -match 'First snapshot')
Result 'sec2: no task XML left behind (written under a random name in the admin-only folder)' (@(Get-ChildItem "$env:ProgramData\SnapKit" -Filter 'snapkit-task*.xml' -Force -ErrorAction SilentlyContinue).Count -eq 0)
$vol = Get-Volume | Where-Object FileSystemLabel -eq 'SNAPSTORE' | Select-Object -First 1
if ($vol) {
    $wim = Join-Path $vol.Path 'sources\boot.wim'
    $len = if (Test-Path -LiteralPath $wim) { (Get-Item -LiteralPath $wim).Length } else { 0 }
    Result 'sec2: restore image on SNAPSTORE is the one built from WinRE, not the planted file' ($len -gt 50MB) "$len bytes"
    if ($len -gt 50MB) {
        Copy-Item -LiteralPath $wim "$vdir\sec2.wim" -Force
        New-Item -ItemType Directory -Force "$vdir\sec2mnt" | Out-Null
        Run 'dism.exe' @('/Mount-Wim',"/WimFile:$vdir\sec2.wim",'/Index:1',"/MountDir:$vdir\sec2mnt",'/ReadOnly') | Out-Null
        $hi = (Get-FileHash "$vdir\sec2mnt\Windows\System32\snapkit.exe" -ErrorAction SilentlyContinue).Hash
        $pl = @(Get-ChildItem "$vdir\sec2mnt\Windows\Temp", "$vdir\sec2mnt\Windows\System32" -Filter 'sk-planted*' -Force -ErrorAction SilentlyContinue).Count
        $oc = OwnerOf "$vdir\sec2mnt\Windows\System32\config\$regtx"; $od = OwnerOf "$vdir\sec2mnt\Users\Default\SKTEST-msbuild"
        Result 'sec2 (fix restore-image 2): inside the saved image those items now belong to Administrators' ($oc -eq 'S-1-5-32-544' -and $od -eq 'S-1-5-32-544') "regtrans=$oc folder=$od"
        Result 'sec2: engine inside the restore image = the built engine, nothing planted in the image' ($hi -eq $h2 -and $pl -eq 0) "planted=$pl"
        Run 'dism.exe' @('/Unmount-Wim',"/MountDir:$vdir\sec2mnt",'/Discard') | Out-Null
        Remove-Item "$vdir\sec2.wim" -Force -ErrorAction SilentlyContinue
    }
} else { Result 'sec2: SNAPSTORE volume after setup' $false }

# ---- D. /update refuses a program folder a normal user owns, or a junction
$ru = Run $setup @('/update', '/dir', $fake) $null 120
Result 'sec2: /update refuses a program folder owned by the standard user (13), nothing replaced' ($ru.code -eq 13 -and (Get-Content "$fake\snapkit64.exe" -Raw) -match 'planted')
$jt = "$ud\jtarget"; New-Item -ItemType Directory -Force $jt | Out-Null; Copy-Item (Join-Path $bin 'snapkit64.exe') "$jt\snapkit64.exe"; Set-Content "$jt\canary.txt" 'canary'
cmd.exe /c mklink /J "$ud\jinst" "$jt" | Out-Null
$hj = (Get-FileHash "$jt\snapkit64.exe").Hash
$ru = Run $setup @('/update', '/dir', "$ud\jinst") $null 120
Result 'sec2: /update refuses a program folder that is a junction (13), target untouched' ($ru.code -eq 13 -and (Get-FileHash "$jt\snapkit64.exe").Hash -eq $hj -and -not (Test-Path "$jt\SnapKit.exe"))

# ---- clean up
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd"); Result 'sec2: uninstall after the test install' (-not (Test-Path "$ip\snapkit64.exe"))
DiskPart @("select vdisk file=`"$vdir\sec2.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\sec2.vhdx" -Force -ErrorAction SilentlyContinue
if ($reS) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
net user $u /delete 2>&1 | Out-Null
foreach ($d in $sq0, "$ud\jinst") { if (Test-Path $d) { cmd.exe /c "rmdir /s /q `"$d`"" | Out-Null } }
foreach ($n in 'snapkit_dp.txt', 'snapkit_hide.log', 'sk_usb_dp.txt', 'snapkit-task.xml', 'snapkit-keep.tmp') { Remove-Item "$wt\$n" -Force -ErrorAction SilentlyContinue }
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
