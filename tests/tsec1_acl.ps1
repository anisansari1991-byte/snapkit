# sec fix 1 (security audit 2026-12-15, C1 + C2) - dot-sourced by run-tests.ps1 after the smoke check (S: = SNAPSTORE store, T: = data).
# %ProgramData%\SnapKit and every snapshot store: SYSTEM + Administrators only (checked from a real standard user account),
# a folder pre-created by a normal user (squat) is repaired, SnapKit 0.7 secrets are re-wrapped and an encrypted
# snapshot made before the migration still verifies and restores, config saves never reuse a predictable .tmp.
Log "---- sec fix 1: C1 + C2 permissions"
$pd = Join-Path $env:ProgramData 'SnapKit'
$store = 'S:\snapkit'
$ud = 'C:\Users\Public\sksec1'
New-Item -ItemType Directory -Force $ud | Out-Null
icacls $ud /grant '*S-1-1-0:(OI)(CI)M' 2>&1 | Out-Null

if (-not ('SkDp' -as [type])) {
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class SkDp {
  [StructLayout(LayoutKind.Sequential)] public struct BLOB { public int cb; public IntPtr pb; }
  [DllImport("crypt32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CryptProtectData(ref BLOB i, string d, IntPtr e, IntPtr r, IntPtr p, int f, ref BLOB o);
  [DllImport("crypt32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CryptUnprotectData(ref BLOB i, IntPtr d, IntPtr e, IntPtr r, IntPtr p, int f, ref BLOB o);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  static BLOB Mk(byte[] b) { BLOB x = new BLOB(); x.cb = b.Length; x.pb = Marshal.AllocHGlobal(Math.Max(1, b.Length)); Marshal.Copy(b, 0, x.pb, b.Length); return x; }
  static byte[] Go(byte[] data, byte[] ent, bool protect) {
    BLOB i = Mk(data), o = new BLOB(), e = new BLOB(); IntPtr pe = IntPtr.Zero;
    try {
      if (ent != null) { e = Mk(ent); pe = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(BLOB))); Marshal.StructureToPtr(e, pe, false); }
      bool ok = protect ? CryptProtectData(ref i, "SnapKit test", pe, IntPtr.Zero, IntPtr.Zero, 0x5, ref o)
                        : CryptUnprotectData(ref i, IntPtr.Zero, pe, IntPtr.Zero, IntPtr.Zero, 0x1, ref o);
      if (!ok) return null;
      byte[] r = new byte[o.cb]; Marshal.Copy(o.pb, r, 0, o.cb); LocalFree(o.pb); return r;
    } finally { Marshal.FreeHGlobal(i.pb); if (pe != IntPtr.Zero) { Marshal.FreeHGlobal(e.pb); Marshal.FreeHGlobal(pe); } }
  }
  public static byte[] Protect(byte[] d, byte[] e) { return Go(d, e, true); }      // machine scope (old SnapKit 0.3 - 0.7 form when e == null)
  public static byte[] Unprotect(byte[] d, byte[] e) { return Go(d, e, false); }
}
'@
}
function AclText($p) { $a = Get-Acl -LiteralPath $p -ErrorAction SilentlyContinue; if (-not $a) { return 'no ACL' }; "owner=$($a.Owner) protected=$($a.AreAccessRulesProtected) " + (($a.Access | ForEach-Object { "$($_.IdentityReference):$($_.AccessControlType):$($_.FileSystemRights)" }) -join ', ') }
function IsClosed($p) {
    $a = Get-Acl -LiteralPath $p -ErrorAction SilentlyContinue; if (-not $a) { return $false }
    $ids = @($a.Access | ForEach-Object { [string]$_.IdentityReference })
    return ($a.AreAccessRulesProtected -and $a.Owner -match 'Administrators|SYSTEM' -and -not ($ids -match 'Users|Everyone|Authenticated|INTERACTIVE|CREATOR') -and ($ids -match 'SYSTEM') -and ($ids -match 'Administrators'))
}
function NoUserAce($p) { $a = Get-Acl -LiteralPath $p -ErrorAction SilentlyContinue; $a -and -not (@($a.Access | ForEach-Object { [string]$_.IdentityReference }) -match 'Users|Everyone|Authenticated') }
function StartsSKP2($f) { $b = [IO.File]::ReadAllBytes($f); return ($b.Length -gt 4 -and [Text.Encoding]::ASCII.GetString($b, 0, 4) -eq 'SKP2') }
function Tail([byte[]]$b) { return [byte[]]($b[4..($b.Length - 1)]) }

# ---- A. after the smoke check (every engine start checks the folder; the store was made by "create")
Log "  ProgramData\SnapKit: $(AclText $pd)"
Log "  store: $(AclText $store)"
Result 'sec1: ProgramData\SnapKit protected (owner Administrators/SYSTEM, only SYSTEM + Administrators)' (IsClosed $pd) (AclText $pd)
Result 'sec1: store S:\snapkit protected with the ransomware shield OFF' (IsClosed $store) (AclText $store)
$r = Run $sk @('secure')
Result 'sec1: snapkit secure' ($r.code -eq 0 -and $r.out -match 'protected')

# ---- B. SnapKit 0.7 secrets + an encrypted snapshot made before the migration
$r = Run $sk @('password','set','--new','Sec-Fix-1!'); Result 'sec1: password set (makes the recovery key)' ($r.code -eq 0)
$hT = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--encrypt','--desc','secold')
$nO = SnapNum (Run $sk @('list')).out 'secold'
Result 'sec1: encrypted snapshot made (before the migration)' ($r.code -eq 0 -and $nO)
$rkF = "$pd\recovery.key"; $mkF = "$pd\machine.key"
$rk = [IO.File]::ReadAllBytes($rkF)
Result 'sec1: recovery key written in the new form (SKP2 = DPAPI + per-PC key)' (StartsSKP2 $rkF)
Result 'sec1: new-form secret does NOT open with machine DPAPI alone' ($null -eq [SkDp]::Unprotect((Tail $rk), $null))
$mk = [SkDp]::Unprotect([IO.File]::ReadAllBytes($mkF), $null)
$plain = if ($mk) { [SkDp]::Unprotect((Tail $rk), $mk) } else { $null }
Result 'sec1: admin opens it with the per-PC key from the protected folder' ($mk.Length -eq 32 -and $plain.Length -eq 32)
Result 'sec1: machine.key is admin-only' (NoUserAce $mkF) (AclText $mkF)
# turn this PC back into a SnapKit 0.7 install: old raw machine-DPAPI secrets, open folders, no marker
if ($plain) { [IO.File]::WriteAllBytes($rkF, [SkDp]::Protect($plain, $null)) }
$nasPlain = [Text.Encoding]::UTF8.GetBytes("\\127.0.0.1\sksec1-none`tolduser`toldpass`n")
[IO.File]::WriteAllBytes("$pd\nas.dat", [SkDp]::Protect($nasPlain, $null))
Remove-Item "$pd\security.v1" -Force -ErrorAction SilentlyContinue
icacls $pd /inheritance:e /grant '*S-1-5-32-545:(OI)(CI)M' 2>&1 | Out-Null
icacls $store /inheritance:e /grant '*S-1-5-11:(OI)(CI)M' 2>&1 | Out-Null
Result 'sec1: simulated 0.7 state (open folders, old secrets)' (-not (IsClosed $pd) -and -not (IsClosed $store) -and -not (StartsSKP2 $rkF)) "$(AclText $pd) | $(AclText $store)"
$r = Run $sk @('verify',"$nO")
Result 'sec1: old-format recovery key still unlocks the old encrypted snapshot (verify, no password)' ($r.code -eq 0)
$rk2 = [IO.File]::ReadAllBytes($rkF)
$plain2 = if ((StartsSKP2 $rkF) -and $mk) { [SkDp]::Unprotect((Tail $rk2), $mk) } else { $null }
Result 'sec1: old recovery key re-wrapped to SKP2 at start, same key inside' ($plain2 -and $plain -and ([Convert]::ToBase64String($plain2) -eq [Convert]::ToBase64String($plain)))
Result 'sec1: old nas.dat re-wrapped to SKP2' (StartsSKP2 "$pd\nas.dat")
$r = Run $sk @('nas-list')
Result 'sec1: re-wrapped NAS login still reads (nas-list)' ($r.out -match 'sksec1-none' -and $r.out -match 'olduser')
Result 'sec1: open ProgramData folder repaired at first start after the upgrade' (IsClosed $pd) (AclText $pd)
Result 'sec1: files inside repaired too (recovery.key, nas.dat)' ((NoUserAce $rkF) -and (NoUserAce "$pd\nas.dat")) "$(AclText $rkF)"
Result 'sec1: open store repaired at first start after the upgrade (shield off)' (IsClosed $store) (AclText $store)
$ski1 = Get-ChildItem $store -Filter '*.ski' -File | Select-Object -First 1
Result 'sec1: snapshot files in the store repaired too' ($ski1 -and (NoUserAce $ski1.FullName)) "$(if ($ski1) { AclText $ski1.FullName })"
Result 'sec1: security.v1 marker written' (Test-Path "$pd\security.v1")
$r = Run $sk @('verify',"$nO",'--no-recovery','--password','Sec-Fix-1!'); Result 'sec1: old encrypted snapshot opens with the password' ($r.code -eq 0)
Get-ChildItem 'T:\files\rand' -File | Select-Object -First 4 | Remove-Item -Force
"sec1 changed" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('restore',"$nO",'--target','auto','--yes','--password','Sec-Fix-1!')
Start-Sleep 3
$d = Compare-Object $hT (HashTree 'T:\')
Result 'sec1: encrypted snapshot made before the migration restores, files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
Run $sk @('nas-remove','\\127.0.0.1\sksec1-none') | Out-Null

# ---- C. config save: no predictable temp file (a planted settings.ini.tmp is never used)
$setBak = if (Test-Path "$pd\settings.ini") { [IO.File]::ReadAllBytes("$pd\settings.ini") } else { $null }
$planted = "$pd\settings.ini.tmp"
Set-Content -LiteralPath $planted 'planted'
icacls $planted /grant '*S-1-1-0:F' 2>&1 | Out-Null
$r = Run $sk @('config','level','max')
$sa = Get-Acl "$pd\settings.ini" -ErrorAction SilentlyContinue
Result 'sec1: config save ignores a planted settings.ini.tmp (no Everyone entry on settings.ini, plant untouched)' ($r.code -eq 0 -and $sa -and -not (@($sa.Access | ForEach-Object { [string]$_.IdentityReference }) -match 'Everyone') -and ((Get-Content -LiteralPath $planted) -eq 'planted')) (AclText "$pd\settings.ini")
Result 'sec1: no temp files left after saves' (@(Get-ChildItem $pd -Filter '*.sktmp' -Force).Count -eq 0)
Remove-Item -LiteralPath $planted -Force
if ($setBak) { [IO.File]::WriteAllBytes("$pd\settings.ini", $setBak) } else { Remove-Item "$pd\settings.ini" -Force -ErrorAction SilentlyContinue }

# ---- D. a real standard (non-admin) Windows user
$u = 'sksec1std'; $pw = 'Sk!' + [guid]::NewGuid().ToString('N').Substring(0, 8) + 'a9'   # 13 chars: net user asks Y/N for passwords over 14 and fails without a console
net user $u /delete 2>&1 | Out-Null
$nu = net user $u $pw /add 2>&1; $uc = $LASTEXITCODE        # (password kept out of the log)
Log "    net user $u /add -> exit $uc $(($nu | Out-String).Trim())"
$isAdm = ((net localgroup Administrators 2>&1) -join ' ') -match "\b$u\b"
Result 'sec1: standard test user created (not an administrator)' ($uc -eq 0 -and -not $isAdm)
@'
param([string]$mode, [string]$out, [string]$paths)
$p = $paths -split '\|'
$r = [ordered]@{ user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                 admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function T($name, [scriptblock]$b) { try { & $b; $r[$name] = 'ALLOWED' } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $r[$name] = 'DENIED ' + $e.GetType().Name + ': ' + $e.Message } }
if ($mode -eq 'probe') {
  $pd = $p[0]; $st = $p[1]; $ski = $p[2]
  T 'pd_list' { Get-ChildItem -LiteralPath $pd -Force -ErrorAction Stop | Out-Null }
  T 'pd_read_settings' { [IO.File]::ReadAllBytes("$pd\settings.ini") | Out-Null }
  T 'pd_read_recovery' { [IO.File]::ReadAllBytes("$pd\recovery.key") | Out-Null }
  T 'pd_read_machinekey' { [IO.File]::ReadAllBytes("$pd\machine.key") | Out-Null }
  T 'pd_create' { [IO.File]::WriteAllText("$pd\x-user.txt", 'x') }
  T 'pd_create_tmp' { [IO.File]::WriteAllText("$pd\settings.ini.tmp", 'x') }
  T 'pd_mkdir' { [IO.Directory]::CreateDirectory("$pd\userdir") | Out-Null; if (-not (Test-Path "$pd\userdir")) { throw [UnauthorizedAccessException]::new('no') } }
  T 'store_list' { Get-ChildItem -LiteralPath $st -Force -ErrorAction Stop | Out-Null }
  T 'store_read_ski' { $f = [IO.File]::OpenRead($ski); $f.Close() }
  T 'store_create' { [IO.File]::WriteAllText("$st\x-user.txt", 'x') }
  T 'store_delete_ski' { [IO.File]::Delete($ski) }
  T 'own_temp_ok' { [IO.File]::WriteAllText((Join-Path (Split-Path $out) "ok-$PID.txt"), 'x') }   # sanity: it CAN write where it is allowed (C:\Users\Public\sksec1)
}
if ($mode -eq 'squat') {
  $pd = $p[0]; $tgt = $p[1]
  T 'squat_mkdir' { [IO.Directory]::CreateDirectory($pd) | Out-Null }
  T 'squat_settings' { [IO.File]::WriteAllText("$pd\settings.ini", "cloudapi=http://evil.invalid`r`ntelegramapi=http://evil.invalid`r`n") }
  T 'squat_tmp' { [IO.File]::WriteAllText("$pd\auth.dat.tmp", 'planted') }
  T 'squat_junction' { cmd.exe /c mklink /J "$pd\lnk" "$tgt" | Out-Null; if (-not (Test-Path "$pd\lnk")) { throw 'no junction' } }
}
$r | ConvertTo-Json | Set-Content -LiteralPath $out -Encoding UTF8
'@ | Set-Content "$ud\child.ps1" -Encoding UTF8
$script:stdMethod = ''
function RunAsStd($mode, $paths) {
    $out = "$ud\out-$mode-$([guid]::NewGuid().ToString('N').Substring(0,8)).json"
    $ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "$ud\child.ps1", '-mode', $mode, '-out', $out, '-paths', "`"$paths`"")
    if ($script:stdMethod -ne 'task') {
        try {
            Start-Service seclogon -ErrorAction SilentlyContinue
            $cred = [pscredential]::new("$env:COMPUTERNAME\$u", (ConvertTo-SecureString $pw -AsPlainText -Force))
            $p = Start-Process -FilePath $ps -ArgumentList $argList -Credential $cred -WorkingDirectory $ud -LoadUserProfile -WindowStyle Hidden -PassThru -ErrorAction Stop
            if (-not $p.WaitForExit(180000)) { try { $p.Kill() } catch {} }
            if (Test-Path $out) { $script:stdMethod = 'credential' }
        } catch { Log "    Start-Process -Credential failed: $($_.Exception.Message)" }
    }
    if (-not (Test-Path $out)) {
        # second way: a scheduled task that runs as the user (batch logon: Performance Log Users has that right, still not an admin)
        Log "    running as $u through a scheduled task instead"
        net localgroup 'Performance Log Users' $u /add 2>&1 | Out-Null
        $tn = "sksec1-$mode-$([guid]::NewGuid().ToString('N').Substring(0,6))"
        $act = New-ScheduledTaskAction -Execute $ps -Argument ($argList -join ' ') -WorkingDirectory $ud
        try {
            Register-ScheduledTask -TaskName $tn -Action $act -User "$env:COMPUTERNAME\$u" -Password $pw -RunLevel Limited -Force -ErrorAction Stop | Out-Null
            Start-ScheduledTask -TaskName $tn
            for ($i = 0; $i -lt 90 -and -not (Test-Path $out); $i++) { Start-Sleep 2 }
            if (Test-Path $out) { $script:stdMethod = 'task' }
        } catch { Log "    scheduled task as $u failed: $($_.Exception.Message)" }
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $out)) { return $null }
    Start-Sleep 1
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $j.PSObject.Properties | ForEach-Object { Log "    [$u $mode] $($_.Name) = $($_.Value)" }
    return $j
}
function Denied($v) { return ([string]$v) -match '^DENIED (UnauthorizedAccessException|SecurityException)' }   # access denied, not some other error
$ski = (Get-ChildItem $store -Filter '*.ski' -File | Select-Object -First 1).FullName
if (-not (Test-Path "$pd\settings.ini")) { Run $sk @('config','level','balanced') | Out-Null }
$j = RunAsStd 'probe' "$pd|$store|$ski"
Result 'sec1: a process ran as the standard user (not elevated)' ($j -and -not $j.admin -and $j.user -match $u -and $j.own_temp_ok -eq 'ALLOWED') "method=$script:stdMethod"
if ($j) {
    Result 'sec1: standard user cannot list ProgramData\SnapKit' (Denied $j.pd_list) $j.pd_list
    Result 'sec1: standard user cannot read settings.ini, recovery.key or machine.key' ((Denied $j.pd_read_settings) -and (Denied $j.pd_read_recovery) -and (Denied $j.pd_read_machinekey))
    Result 'sec1: standard user cannot create files / folders there (no planted .tmp)' ((Denied $j.pd_create) -and (Denied $j.pd_create_tmp) -and (Denied $j.pd_mkdir))
    Result 'sec1: standard user cannot list the store' (Denied $j.store_list) $j.store_list
    Result 'sec1: standard user cannot read a snapshot image' (Denied $j.store_read_ski) $j.store_read_ski
    Result 'sec1: standard user cannot create or delete in the store' ((Denied $j.store_create) -and (Denied $j.store_delete_ski) -and (Test-Path $ski))
}

# ---- E. pre-install squat: a normal user makes %ProgramData%\SnapKit first
$saved = "$pd.sec1save"
Remove-Item $saved -Recurse -Force -ErrorAction SilentlyContinue
$moved = $false; try { Rename-Item -LiteralPath $pd -NewName (Split-Path $saved -Leaf) -ErrorAction Stop; $moved = $true } catch { Log "    cannot move $pd away: $($_.Exception.Message)" }
if ($moved) {
    $tgt = "$ud\jtarget"; New-Item -ItemType Directory -Force $tgt | Out-Null; Set-Content "$tgt\canary.txt" 'canary'
    $tgtBefore = (Get-Acl $tgt).Sddl
    $j = RunAsStd 'squat' "$pd|$tgt"
    $own = (Get-Acl -LiteralPath $pd -ErrorAction SilentlyContinue).Owner
    Result 'sec1: squat set up (folder, settings.ini, auth.dat.tmp and a junction made by the standard user)' ($j -and $own -match $u -and (Test-Path "$pd\settings.ini") -and (Test-Path "$pd\lnk")) "owner=$own"
    $r = Run $sk @('config')                     # any command: the start check finds the squat
    Log "  after: $(AclText $pd)"
    Get-ChildItem $pd -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { Log "    $($_.FullName)" }
    Result 'sec1: squatted folder taken back (owner Administrators, only SYSTEM + Administrators)' (IsClosed $pd) (AclText $pd)
    $q = @(Get-ChildItem $pd -Directory -Filter 'quarantine-*' -ErrorAction SilentlyContinue)
    $badCfg = (Test-Path "$pd\settings.ini") -and ((Get-Content "$pd\settings.ini" -Raw) -match 'evil')
    Result 'sec1: planted settings.ini / auth.dat.tmp moved to quarantine, not used' ($q.Count -ge 1 -and -not $badCfg -and -not (Test-Path "$pd\auth.dat.tmp") -and (@(Get-ChildItem $q[0].FullName -Recurse -Force -Filter 'settings.ini').Count -ge 1))
    Result 'sec1: planted junction removed, its target untouched' (-not (Test-Path "$pd\lnk") -and (Test-Path "$tgt\canary.txt") -and ((Get-Acl $tgt).Sddl -eq $tgtBefore))
    Result 'sec1: security.log records the squat' ((Test-Path "$pd\security.log") -and ((Get-Content "$pd\security.log" -Raw) -match 'squat'))
    $j2 = RunAsStd 'probe' "$pd|$store|$ski"
    Result 'sec1: standard user locked out of the repaired folder' ($j2 -and (Denied $j2.pd_list) -and (Denied $j2.pd_create))
    Remove-Item -LiteralPath $pd -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $pd) { cmd.exe /c "rmdir /s /q `"$pd`"" | Out-Null }
    Rename-Item -LiteralPath $saved -NewName 'SnapKit' -ErrorAction SilentlyContinue
}
Result 'sec1: original ProgramData\SnapKit back after the squat test' ($moved -and (Test-Path "$pd\machine.key") -and -not (Test-Path $saved))

# ---- clean up
Run $sk @('delete',"$nO",'--password','Sec-Fix-1!') | Out-Null
Run $sk @('password','clear','--password','Sec-Fix-1!') | Out-Null
net user $u /delete 2>&1 | Out-Null
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
