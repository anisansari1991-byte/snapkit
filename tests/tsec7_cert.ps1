# sec fix 7 (security audit 2026-12-15, H5) - dot-sourced by run-tests.ps1 (TSEC list, after the smoke check).
# SnapKit must never make Windows trust its self-signed code-signing certificate, and must remove it where an older
# SnapKit put it (LocalMachine Root + TrustedPublisher via trust-cert.cmd; CurrentUser / other loaded profiles too):
#  - fresh silent setup: the certificate is in no Root / TrustedPublisher store (LocalMachine, CurrentUser, another
#    loaded user profile), trust-cert.cmd / SnapKit.cer are not installed, setup adds nothing;
#  - upgrade (SnapKitSetup /update) from a PC where the old certificate is trusted everywhere: removed everywhere, the old
#    trust-cert.cmd + SnapKit.cer files are deleted;
#  - uninstall.cmd removes it as well;
#  - only OUR certificate goes: a decoy with the SAME name but another key (in Root + TrustedPublisher), our certificate in
#    LocalMachine\My (not a trust store), and every other certificate stay exactly where they were (Disallowed: logged only);
#  - "snapkit cert-clean --dryrun" only lists.
# Update signature checks (signed manifest, SHA-256) are covered by t07_online, selected together with this file.
Log "---- sec fix 7: H5 code-signing certificate no longer trusted"
$thumb = '38F97E4A6F8A85AE8BE75DB3A1DC1654788D67DF'
$cer = Join-Path $root 'cert\SnapKit.cer'
$d7 = "$vdir\sec7"; Remove-Item $d7 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d7 | Out-Null
$ip = "$env:ProgramFiles\SnapKit"
$fakeSid = 'S-1-5-21-1111111111-2222222222-3333333333-1999'
$bases = [ordered]@{
    'LocalMachine' = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates'
    'CurrentUser'  = 'HKCU:\Software\Microsoft\SystemCertificates'
    'OtherUser'    = "Registry::HKEY_USERS\$fakeSid\Software\Microsoft\SystemCertificates" }
$trustStores = 'Root', 'TrustedPublisher'
$allStores = 'Root', 'AuthRoot', 'TrustedPublisher', 'CA', 'TrustedPeople', 'Disallowed', 'My'
Result 'sec7: cert/SnapKit.cer is the certificate the engine knows (SHA-1)' ((Get-FileHash $cer -Algorithm SHA1).Hash -eq $thumb)

# ---- static: nothing shipped adds a certificate any more
$shipped = @(Get-ChildItem (Join-Path $root 'scripts'), (Join-Path $root 'winpe') -File -Recurse | Where-Object { (Get-Content $_.FullName -Raw) -match '(?i)certutil[^\r\n]*-addstore|Import-Certificate' })
Result 'sec7: no shipped script / WinPE file adds a certificate; trust-cert.cmd is gone' ($shipped.Count -eq 0 -and -not (Test-Path (Join-Path $root 'scripts\trust-cert.cmd'))) ($shipped.Name -join ',')

# ---- a second loaded user profile (as on a PC where another user is signed in)
reg add 'HKLM\SOFTWARE\SkSec7Seed' /f 2>&1 | Out-Null
reg save 'HKLM\SOFTWARE\SkSec7Seed' "$d7\other.hiv" /y 2>&1 | Out-Null
reg delete 'HKLM\SOFTWARE\SkSec7Seed' /f 2>&1 | Out-Null
reg load "HKU\$fakeSid" "$d7\other.hiv" 2>&1 | Out-Null
Result 'sec7: second user profile hive loaded' (Test-Path "Registry::HKEY_USERS\$fakeSid")

function Where7($t) {
    $w = @()
    foreach ($b in $bases.Keys) { foreach ($s in $allStores) { if (Test-Path -LiteralPath "$($bases[$b])\$s\Certificates\$t") { $w += "$b\$s" } } }
    if (Test-Path "Cert:\LocalMachine\Root\$t") { $w += 'api:LocalMachine\Root' }
    if (Test-Path "Cert:\LocalMachine\TrustedPublisher\$t") { $w += 'api:LocalMachine\TrustedPublisher' }
    return $w
}
function TrustedAnywhere($t) { @(Where7 $t | Where-Object { $_ -notmatch 'Disallowed|\\My$' }) }
$native = @{ 'LocalMachine' = 'HKLM\SOFTWARE\Microsoft\SystemCertificates'; 'CurrentUser' = 'HKCU\Software\Microsoft\SystemCertificates'
             'OtherUser' = "HKU\$fakeSid\Software\Microsoft\SystemCertificates" }
function PutBlob($b, $s, $t, [byte[]]$blob) {
    $k = "$($bases[$b])\$s\Certificates\$t"
    reg add "$($native[$b])\$s\Certificates\$t" /f 2>&1 | Out-Null       # creates the missing parent keys too
    New-ItemProperty -LiteralPath $k -Name 'Blob' -PropertyType Binary -Value $blob -Force | Out-Null
}
function AllOtherCerts {
    $l = @()
    foreach ($b in $bases.Keys) { foreach ($s in $allStores) { Get-ChildItem -LiteralPath "$($bases[$b])\$s\Certificates" -ErrorAction SilentlyContinue | ForEach-Object { $n = $_.PSChildName.ToUpper(); if ($n -ne $thumb) { $l += "$b\$s\$n" } } } }
    return $l
}
function OthersKept($before) { $now = AllOtherCerts; $lost = @($before | Where-Object { $now -notcontains $_ }); if ($lost.Count) { Log "    certificates lost: $($lost -join ', ')" }; return $lost.Count -eq 0 }
# the state an older SnapKit left: trust-cert.cmd put it in LocalMachine Root + TrustedPublisher; the same certificate
# also in CurrentUser and in another user's profile (registry copy - no CurrentUser\Root confirmation prompt on CI)
function PlantOld {
    foreach ($s in $trustStores) { Run 'certutil.exe' @('-f', '-addstore', $s, $cer) | Out-Null }
    $blob = (Get-ItemProperty -LiteralPath "$($bases['LocalMachine'])\Root\Certificates\$thumb" -ErrorAction SilentlyContinue).Blob
    if ($blob) { foreach ($b in 'CurrentUser', 'OtherUser') { foreach ($s in $trustStores) { PutBlob $b $s $thumb $blob } } }
    return @(TrustedAnywhere $thumb).Count
}

# ---- decoys that must never be touched
$rsa = [Security.Cryptography.RSA]::Create(2048)
$req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=SnapKit (Anis Ansari), O=Anis Ansari, C=SA', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$dc = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(3))
$decoy = $dc.Thumbprint.ToUpper()
[IO.File]::WriteAllBytes("$d7\decoy.cer", $dc.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
foreach ($s in $trustStores) { Run 'certutil.exe' @('-f', '-addstore', $s, "$d7\decoy.cer") | Out-Null }
$dblob = (Get-ItemProperty -LiteralPath "$($bases['LocalMachine'])\Root\Certificates\$decoy" -ErrorAction SilentlyContinue).Blob
# not CurrentUser\Root: run 49772171908 showed Windows itself drops a CurrentUser root that was written straight into the
# registry (not in its ProtectedRoots list) during the test, before SnapKit ran - so that copy cannot be a stable control
if ($dblob) { PutBlob 'CurrentUser' 'TrustedPublisher' $decoy $dblob; foreach ($s in $trustStores) { PutBlob 'OtherUser' $s $decoy $dblob } }
# our certificate in the Personal (My) store - not a trust store, cert-clean must leave it; the copy in Disallowed is
# only logged (Windows updates that store itself)
Run 'certutil.exe' @('-f', '-addstore', 'My', $cer) | Out-Null
Run 'certutil.exe' @('-f', '-addstore', 'Disallowed', $cer) | Out-Null
$decoyAt = @(Where7 $decoy)
$myKey = "$($bases['LocalMachine'])\My\Certificates\$thumb"
Result 'sec7: decoy with the same name (other key) in Root + TrustedPublisher (LocalMachine, other user) + CurrentUser\TrustedPublisher; ours in LocalMachine\My' ($decoyAt.Count -ge 5 -and (Test-Path -LiteralPath $myKey)) ($decoyAt -join ',')
function Baseline {   # state right before each step (Windows may change certificate stores on its own between steps)
    $script:decoyAt = @(Where7 $decoy); $script:otherBefore = AllOtherCerts
    $script:ourCopies = @(Where7 $thumb | Where-Object { $_ -notmatch '^api:|Disallowed|\\My$' }).Count
    Log "    baseline: decoy at $($script:decoyAt -join ',') | our registry copies in trust stores: $script:ourCopies"
}
function DecoysIntact {
    $now = @(Where7 $decoy) -join ','; $my = Test-Path -LiteralPath $myKey
    $dis = Test-Path -LiteralPath "$($bases['LocalMachine'])\Disallowed\Certificates\$thumb"
    Log "    decoy now: $now | ours in LocalMachine\My: $my | ours in Disallowed (info only): $dis"
    return ($now -eq ($decoyAt -join ',')) -and $my
}

# ---- A. fresh silent install
foreach ($f in 'store', 'sys', 'usb', 'deploy', 'sec2', 'sec7') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
$reS = $true
Remove-Item "$vdir\sec7.vhdx" -Force -ErrorAction SilentlyContinue
$G = [char[]]'GHIKLMNOP' | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
$okG = NewVhd "$vdir\sec7.vhdx" 8192 'SEC7DATA' $G
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 80 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
Result "sec7: test disk ${G}: to protect" $okG
# a tiny valid restore image next to the setup (owned by an administrator) - the certificate test needs no real WinRE build
New-Item -ItemType Directory -Force "$d7\wimsrc\Windows\System32" | Out-Null
'SnapKit sec7 test image' | Set-Content "$d7\wimsrc\Windows\System32\sk-sec7.txt"
Run 'dism.exe' @('/Capture-Image', "/ImageFile:$d7\boot.wim", "/CaptureDir:$d7\wimsrc", '/Name:sk7') $null 600 | Out-Null
'sdi' | Set-Content "$d7\boot.sdi"
Copy-Item (Join-Path $bin 'SnapKitSetup.exe') "$d7\SnapKitSetup.exe" -Force
Baseline
"[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=auto`r`nDailyTime=none`r`n" | Set-Content "$d7\sec7.ini" -Encoding ascii
$t0 = Get-Date
$r = Run "$d7\SnapKitSetup.exe" @('/silent', '/config', "$d7\sec7.ini", '/log', "$logs\sec7-setup.log") $null 1800
Result 'sec7: silent setup succeeds' ($r.code -eq 0 -and (Test-Path "$ip\snapkit64.exe")) ("exit=$($r.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$w = @(TrustedAnywhere $thumb)
Result 'sec7: after setup the SnapKit certificate is in no Root / TrustedPublisher store (LocalMachine, CurrentUser, other user)' ($w.Count -eq 0) ($w -join ',')
Result 'sec7: setup ran cert-clean (nothing to remove) and never added a certificate' ($r.out -match 'does not trust it anywhere on this PC' -and $r.out -notmatch 'CertUtil: -addstore')
Result 'sec7: trust-cert.cmd and SnapKit.cer are not installed' (-not (Test-Path "$ip\trust-cert.cmd") -and -not (Test-Path "$ip\SnapKit.cer"))
Result 'sec7: decoys and other certificates untouched by setup' ((DecoysIntact) -and (OthersKept $otherBefore))

# ---- B. dry run lists, changes nothing
$n = PlantOld
Result 'sec7: old state planted (LocalMachine + CurrentUser + other user, Root + TrustedPublisher)' ($n -ge 6) ((TrustedAnywhere $thumb) -join ',')
Baseline
$dr = Run "$ip\snapkit64.exe" @('cert-clean', '--dryrun')
Result 'sec7: cert-clean --dryrun finds every copy and changes nothing' ($dr.code -eq 0 -and $ourCopies -ge 5 -and ([regex]::Matches($dr.out, 'found in')).Count -eq $ourCopies -and $dr.out -match 'CurrentUser' -and $dr.out -match [regex]::Escape($fakeSid) -and @(TrustedAnywhere $thumb).Count -eq $n) "found=$(([regex]::Matches($dr.out, 'found in')).Count)"

# ---- C. upgrade from a PC with the old certificate trusted + old files
Run "$ip\snapkit64.exe" @('progfiles', 'unlock') | Out-Null   # self-repair (2026-12-24): the program folder is locked after setup
Copy-Item $cer "$ip\SnapKit.cer" -Force
"@echo off`r`ncertutil -addstore -f Root `"%~dp0SnapKit.cer`"`r`n" | Set-Content "$ip\trust-cert.cmd" -Encoding ascii
Baseline
$u = Run (Join-Path $bin 'SnapKitSetup.exe') @('/update') $null 600
$w = @(TrustedAnywhere $thumb)
Result 'sec7: SnapKitSetup /update succeeds' ($u.code -eq 0 -and $u.out -match 'SnapKit is updated') "exit=$($u.code)"
Result 'sec7: upgrade removes the old certificate everywhere (LocalMachine, CurrentUser, other user)' ($w.Count -eq 0 -and $ourCopies -ge 5 -and ([regex]::Matches($u.out, 'removed from')).Count -eq $ourCopies) "copies=$ourCopies $($w -join ',')"
Result 'sec7: upgrade deletes the old trust-cert.cmd and SnapKit.cer' (-not (Test-Path "$ip\trust-cert.cmd") -and -not (Test-Path "$ip\SnapKit.cer") -and $u.out -match 'removed trust-cert\.cmd')
Result 'sec7: upgrade leaves the same-name decoy, LocalMachine\My copy and every other certificate alone' ((DecoysIntact) -and (OthersKept $otherBefore))
$again = Run "$ip\snapkit64.exe" @('cert-clean')
Result 'sec7: cert-clean again: nothing left to remove (0)' ($again.code -eq 0 -and $again.out -match 'nothing to remove')

# ---- D. uninstall removes it
$n = PlantOld
Baseline
$un = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd")
$w = @(TrustedAnywhere $thumb)
Result 'sec7: uninstall removes the old certificate everywhere' ($n -ge 6 -and $w.Count -eq 0 -and -not (Test-Path "$ip\snapkit64.exe")) ($w -join ',')
Result 'sec7: uninstall leaves the decoy, LocalMachine\My copy and every other certificate alone' ((DecoysIntact) -and (OthersKept $otherBefore))

# ---- clean up (decoys, Disallowed entry, hive, disk)
foreach ($s in $trustStores) { Run 'certutil.exe' @('-delstore', $s, $decoy) | Out-Null }
foreach ($s in 'My', 'Disallowed') { Run 'certutil.exe' @('-delstore', $s, $thumb) | Out-Null }
foreach ($b in 'CurrentUser', 'OtherUser') { foreach ($s in $trustStores) { Remove-Item -LiteralPath "$($bases[$b])\$s\Certificates\$decoy" -Recurse -Force -ErrorAction SilentlyContinue } }
[gc]::Collect(); Start-Sleep 1
reg unload "HKU\$fakeSid" 2>&1 | Out-Null
DiskPart @("select vdisk file=`"$vdir\sec7.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\sec7.vhdx" -Force -ErrorAction SilentlyContinue
if ($reS -and (Test-Path "$vdir\store.vhdx")) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
Remove-Item $d7 -Recurse -Force -ErrorAction SilentlyContinue
