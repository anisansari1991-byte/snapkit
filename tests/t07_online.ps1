# ---------------------------------------------------------------- 0.7 feature 2: online activation + auto update
# Standalone (needs only the smoke section: T: data drive, S: store, snapshot 'test base').
# The activation server is the REAL Worker code (server/src/core.js) run by Node on 127.0.0.1 with an in-memory store
# (server/dev/local.mjs) - no Cloudflare, no internet. Only TEST keys: licence master, server-answer key, update key
# (tests/keys). Fake motherboards come from raw SMBIOS tables (SK_LIC_TEST_SMBIOS), each scenario has its own marker
# names (SK_LIC_TEST_TAG) so it starts from a clean PC.
Log "---- 0.7 F2: online activation + auto update ----"
$skl = Join-Path $bin 'sklicense.exe'
$od = "$vdir\onl"; Remove-Item $od -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $od | Out-Null
$master = Join-Path $root 'tests\keys\test-license-master-private.txt'
$srvKey = Join-Path $root 'tests\keys\test-online-server-private.txt'
$updKey = Join-Path $root 'tests\keys\test-update-private.txt'
$admin = 'ci-admin-token-0123456789abcdef'
$sk32 = Join-Path $bin 'snapkit32.exe'   # defined here too: selective CI runs skip the section that sets it
function OSame($a, $b) { (Test-Path $a) -and (Test-Path $b) -and ((Get-FileHash $a).Hash -eq (Get-FileHash $b).Hash) }
$env:SK_LIC_TEST_BYPASS = '0'
$otags = @()
function OTag($t) { $script:otags += $t; $env:SK_LIC_TEST_TAG = $t; Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue }
function OSmbios($path, [byte[]]$uuid, $bbSerial, $sysSerial, $prod) {
    $b = [System.Collections.Generic.List[byte]]::new()
    function Strs($list, [string[]]$s) { foreach ($x in $s) { $list.AddRange([Text.Encoding]::ASCII.GetBytes($x)); $list.Add(0) }; $list.Add(0) }
    $t1 = [byte[]]::new(27); $t1[0] = 1; $t1[1] = 27; $t1[4] = 1; $t1[5] = 2; $t1[6] = 3; $t1[7] = 4; [Array]::Copy($uuid, 0, $t1, 8, 16)
    $b.AddRange($t1); Strs $b @('SnapKitTest', 'PC', '1.0', $sysSerial)
    $t2 = [byte[]]::new(15); $t2[0] = 2; $t2[1] = 15; $t2[4] = 1; $t2[5] = 2; $t2[6] = 3; $t2[7] = 4
    $b.AddRange($t2); Strs $b @('BoardMaker', $prod, '1.0', $bbSerial)
    $b.AddRange([byte[]](127, 4, 0, 0)); $b.Add(0); $b.Add(0)
    [IO.File]::WriteAllBytes($path, $b.ToArray())
}
OSmbios "$od\b1.bin" ([byte[]](11..26)) 'ONL-B1' 'ONL-S1' 'ONL-ONE'
OSmbios "$od\b2.bin" ([byte[]](41..56)) 'ONL-B2' 'ONL-S2' 'ONL-TWO'
OSmbios "$od\b3.bin" ([byte[]](71..86)) 'ONL-B3' 'ONL-S3' 'ONL-THREE'
function OBoard($n) { $env:SK_LIC_TEST_SMBIOS = "$od\$n.bin"; $env:SK_LIC_TEST_DISKSERIAL = 'DISK-ONL' }
function OReq() { $r = Run $sk @('license', 'request'); if ($r.out -match 'Request code: ([A-Z2-7-]+)') { return $Matches[1] }; return '' }
function OBoardHex() { $r = Run $sk @('license', 'machine'); if ($r.out -match 'Motherboard: ([0-9a-f]{16})') { return $Matches[1] }; return '' }
function OKey($serial) { $r = Run $skl @('key', '--pack', "$od\pack.pack", '--packkey', "$od\packkey.txt", '--serial', "$serial", '--request', (OReq)); return [string]($r.out -split "`n" | Where-Object { $_ -match '^SK1-' } | Select-Object -First 1) }
# 'test base' is sealed under the real board; OBoard fakes another board, so the seal says 'another PC' (46) - correct, not a licence refusal (88/89)
function VerOk($v) { return ($v.code -eq 0 -or ($v.code -eq 46 -and $v.out -match 'sealed on ANOTHER PC')) }
function OTsv() { $r = Run $sk @('license', 'status', '--tsv'); return ,(($r.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t") }
function OOnl() { $r = Run $sk @('license', 'online', '--tsv'); return ,(($r.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t") }
function OUpd($exe = $sk) { $r = Run $exe @('update', 'check', '--tsv'); $f = ($r.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t"; return @{ code = $r.code; f = $f; out = $r.out } }
function Api($method, $path, $body = $null, $port = 8787, [switch]$auth, $tok = $admin) {
    $h = @{}; if ($auth) { $h['Authorization'] = "Bearer $tok" }
    try {
        $p = @{ Uri = "http://127.0.0.1:$port$path"; Method = $method; Headers = $h; UseBasicParsing = $true; TimeoutSec = 20 }
        if ($body -is [string]) { $p.Body = [Text.Encoding]::UTF8.GetBytes($body); $p.ContentType = 'text/plain; charset=utf-8' } elseif ($body) { $p.Body = ($body | ConvertTo-Json -Compress); $p.ContentType = 'application/json' }
        $r = Invoke-WebRequest @p; return @{ code = [int]$r.StatusCode; text = [string]$r.Content }
    } catch { $c = 0; try { $c = [int]$_.Exception.Response.StatusCode } catch {}; $t = ''; try { $t = $_.ErrorDetails.Message } catch {}; return @{ code = $c; text = $t } }
}
function StoreHashO() { Get-ChildItem 'S:\' -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'System Volume Information' -and $_.Name -notmatch '^sk-(trial|license|block)-' } |
                        ForEach-Object { "{0}|{1}|{2}" -f $_.FullName, $_.Length, (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object }

# ---- 1. no private key in anything shipped (server-answer key, update key); the engine carries their PUBLIC halves
$secret = @(); foreach ($kf in $srvKey, $updKey) { $l = Get-Content $kf | Where-Object { $_ -match '^[0-9a-f]{64}$' }; if ($l.Count -ge 3) { $secret += $l[2] } }
$leaks = @()
foreach ($e in 'snapkit32.exe', 'snapkit64.exe', 'SnapKit.exe', 'SnapKit-x86.exe', 'skboot32.exe', 'skboot64.exe', 'SnapKitSetup.exe') {
    $p = Join-Path $bin $e; if (-not (Test-Path $p)) { $leaks += "missing $e"; continue }
    $txt = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($p))
    foreach ($d in $secret) { $raw = [byte[]]::new(32); for ($i = 0; $i -lt 32; $i++) { $raw[$i] = [Convert]::ToByte($d.Substring(2 * $i, 2), 16) }
        if ($txt.IndexOf($d, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $txt.Contains([Text.Encoding]::GetEncoding(28591).GetString($raw))) { $leaks += "$e contains a private key" } }
}
$hdr = Get-Content (Join-Path $root 'src\sk_build.h') -Raw   # sec fix 4: the TEST public keys live in sk_build.h (test builds only)
$mpub = [regex]::Match($hdr, 'define SK_TEST_LIC_PUBKEY_HEX +"([0-9a-f]{128})"').Groups[1].Value
$opub = [regex]::Match($hdr, 'define SK_TEST_ONLINE_PUBKEY_HEX +"([0-9a-f]{128})"').Groups[1].Value
$upub = [regex]::Match($hdr, 'define SK_TEST_UPDATE_PUBKEY_HEX +"([0-9a-f]{128})"').Groups[1].Value
$engTxt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($sk))
Result 'online: no server / update PRIVATE key in any shipped exe; engine carries both PUBLIC keys' ($secret.Count -eq 2 -and $leaks.Count -eq 0 -and $opub -and $upub -and $engTxt.Contains($opub) -and $engTxt.Contains($upub)) ($leaks -join '; ')

# ---- 2. local activation server = the Worker code on Node (no Cloudflare)
$node = (Get-Command node -ErrorAction SilentlyContinue).Source
$local = Join-Path $root 'server\dev\local.mjs'
function StartSrv($port, $keyFile, $updPub, $extraEnv = @{}) {
    foreach ($k in $extraEnv.Keys) { Set-Item "Env:$k" $extraEnv[$k] }
    $p = Start-Process $node -ArgumentList @("`"$local`"", $port, $mpub, "`"$keyFile`"", $updPub, $admin, 2) -PassThru -WindowStyle Hidden `
         -RedirectStandardOutput "$logs\online-server-$port.log" -RedirectStandardError "$logs\online-server-$port.err"
    foreach ($k in $extraEnv.Keys) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 500; if ((Api 'GET' '/v1/health' $null $port).code -eq 200) { break } }
    return $p
}
$srv = $null; if ($node) { $srv = StartSrv 8787 $srvKey $upub }
$h = Api 'GET' '/v1/health'
Result 'online: local test server (server/src/core.js on Node) answers /v1/health with the credit' ($node -and $h.code -eq 200 -and $h.text -match 'snapkit-activation' -and $h.text -match 'Anis Ansari') "node=$node"
Run $sk @('online', 'server', 'http://127.0.0.1:8787') | Out-Null
Run $skl @('genkey', "$od\packkey.txt") | Out-Null
$r = Run $skl @('pack', '--master', $master, '--packkey', "$od\packkey.txt", '--dist', '9', '--quota', '50', '--first', '2000')
($r.out -split "`n" | Where-Object { $_ -match '^SKPACK1-' } | Select-Object -First 1) | Set-Content "$od\pack.pack"

# ---- 3. first activation online binds the serial to this motherboard
OTag 'o1'; OBoard 'b1'
$b1 = OBoardHex; $k1 = OKey 2000
$a1 = Run $sk @('license', 'activate', $k1)
$f = OTsv; $o = OOnl
$rec = Api 'GET' '/v1/admin/key/2000' $null 8787 -auth
Result 'online activation: key accepted online, "Activated online", status licensed + online ok' ($a1.code -eq 0 -and $a1.out -match 'Activated online' -and $f[0] -eq 'licensed' -and $f[12] -eq 'ok' -and $f[13] -match '^\d{4}-\d\d-\d\d$' -and $o[0] -eq 'ok') ($f -join ' | ')
Result 'online activation: server bound serial 2000 to THIS motherboard (one key = one machine)' ($rec.code -eq 200 -and $rec.text -match "`"board`":`"$b1`"" -and $rec.text -match '"status":"active"') $rec.text
Run $sk @('license', 'remove') | Out-Null
$a1b = Run $sk @('license', 'activate', $k1)
Result 'online activation: same PC again (reinstall) is accepted' ($a1b.code -eq 0 -and $a1b.out -match 'Activated online')
$st0 = Run $sk @('license', 'online')
Result 'licence online status (CLI): CONFIRMED ONLINE + credit line' ($st0.code -eq 0 -and $st0.out -match 'CONFIRMED ONLINE' -and $st0.out -match 'Anis Ansari')

# ---- 4. the same serial on another motherboard = duplicate (refused, key not saved); offline use afterwards also stops
OTag 'o2'; OBoard 'b2'
$k2 = OKey 2000; $b2 = OBoardHex
$a2 = Run $sk @('license', 'activate', $k2)
$f2 = OTsv
Result 'serial reuse on a 2nd PC: activation refused (88) "already activated on another PC", key not saved, trial unchanged' ($a2.code -eq 88 -and $a2.out -match 'already activated on another PC' -and $f2[0] -eq 'trial' -and -not (Test-Path "$env:ProgramData\SnapKitLicense\licenseo2.txt"))
$a2o = Run $sk @('license', 'activate', $k2, '--offline'); $f2o = OTsv
$c2 = Run $sk @('verify', '1', '--store', 'auto')
Result 'duplicate key: forced offline activation is stopped too (signed marker) - status duplicate, work refused 88' ($a2o.code -eq 0 -and $f2o[0] -eq 'duplicate' -and $c2.code -eq 88 -and $c2.out -match 'activated on another PC')

# ---- 5. leak: a 3rd PC with the same serial -> blacklisted; the first PC stops at its next light check (snapshots untouched)
OTag 'o3'; OBoard 'b3'
$k3 = OKey 2000
$a3 = Run $sk @('license', 'activate', $k3)
$rec = Api 'GET' '/v1/admin/key/2000' $null 8787 -auth
Result 'leaked key: 3rd PC refused (89 "blocked") and the server blacklisted serial 2000 automatically' ($a3.code -eq 89 -and $a3.out -match 'blocked' -and $rec.text -match '"status":"blacklisted"' -and $rec.text -match 'leaked') $rec.text
OTag 'o1'; OBoard 'b1'
$tbase = SnapNum (Run $sk @('list', '--store', 'auto')).out 'test base'
$hs0 = StoreHashO
$ch = Run $sk @('license', 'check', '--force'); $f1 = OTsv
$cv = Run $sk @('verify', "$tbase", '--store', 'auto'); $cc = Run $sk @('create', 'T:', '--store', 'auto'); $cl = Run $sk @('list', '--store', 'auto')
$cu = OUpd
$hs1 = StoreHashO
Result 'blacklisted: first PC stops at its light check (89) - status blocked, verify + create refused 89' ($ch.code -eq 89 -and $f1[0] -eq 'blocked' -and $f1[12] -eq 'blocked' -and $cv.code -eq 89 -and $cc.code -eq 89 -and $cc.out -match 'blocked by SnapKit') ($f1 -join ' | ')
Result 'blacklisted: list still works, every snapshot file byte-identical (licence never touches snapshot data)' ($cl.code -eq 0 -and $cl.out -match 'test base' -and $hs0.Count -gt 0 -and (Compare-Object $hs0 $hs1).Count -eq 0) "$($hs0.Count) files"
Result 'blacklisted: update refused by SnapKit itself (89)' ($cu.code -eq 89 -and $cu.f[0] -eq 'refused')
$markers = @(Get-ChildItem 'S:\snapkit' -Force -Filter 'sk-block-*o1.dat' -ErrorAction SilentlyContinue)
Result 'blacklisted: signed block marker kept beside the licence (ProgramData + store + registry), not inside snapshots' ((Test-Path "$env:ProgramData\SnapKitLicense\online-blocko1.dat") -and $markers.Count -eq 1 -and $null -ne (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Classes\SnapKit.Licenseo1' -Name B -ErrorAction SilentlyContinue))

# ---- 6. admin: token required; Anis unblocks -> the PC works again after its next check
$u0 = Api 'POST' '/v1/admin/unblock' @{ serial = 2000 } 8787 -auth -tok 'wrong-token-wrong-token-xx'
$u1 = Api 'POST' '/v1/admin/unblock' @{ serial = 2000 } 8787 -auth
$cg = Run $sk @('license', 'check', '--force'); $fg = OTsv; $vg = Run $sk @('verify', "$tbase", '--store', 'auto', '--trust-unverified')
Result 'admin calls need the admin token (401 without it)' ($u0.code -eq 401 -and $u1.code -eq 200)
Result 'unblocked by admin: light check confirms again, block markers removed, verify works (0)' ($cg.code -eq 0 -and $fg[0] -eq 'licensed' -and $fg[12] -eq 'ok' -and (VerOk $vg) -and -not (Test-Path "$env:ProgramData\SnapKitLicense\online-blocko1.dat"))
$bl = Api 'POST' '/v1/admin/blacklist' @{ serial = 2999; reason = 'refund' } 8787 -auth
Result 'admin can blacklist a serial before it is used' ($bl.code -eq 200 -and $bl.text -match '"status":"blacklisted"')

# ---- 7. no internet -> offline activation (fallback), confirmed later by the light check
OTag 'o4'; OBoard 'b1'
Run $sk @('online', 'server', 'http://127.0.0.1:8799') | Out-Null
$k4 = OKey 2001
$a4 = Run $sk @('license', 'activate', $k4); $f4 = OTsv
$vv = Run $sk @('verify', "$tbase", '--store', 'auto', '--trust-unverified')
Result 'no server reachable: offline activation still works ("Activated offline"), status licensed, online pending' ($a4.code -eq 0 -and $a4.out -match 'Activated offline' -and $f4[0] -eq 'licensed' -and $f4[12] -eq 'pending' -and (VerOk $vv)) ($f4 -join ' | ')
Run $sk @('online', 'server', 'http://127.0.0.1:8787') | Out-Null
$n1 = Run $sk @('license', 'check'); $c4 = Run $sk @('license', 'check', '--force'); $f4b = OTsv; $n2 = Run $sk @('license', 'check')
Result 'internet back: the light check confirms the offline activation online; next check not due right away' ($c4.code -eq 0 -and $c4.out -match 'confirmed by the SnapKit server' -and $f4b[12] -eq 'ok' -and $n2.out -match 'not due yet')

# ---- 8. a fake server (answers signed with another key) is ignored: it can neither block nor confirm
Run $skl @('genkey', "$od\fake.txt") | Out-Null
$fpub = ((Run $skl @('pub', "$od\fake.txt")).out -split "`n" | Where-Object { $_ -match '^[0-9a-f]{128}$' } | Select-Object -First 1)
$fake = if ($node) { StartSrv 8788 "$od\fake.txt" $fpub } else { $null }
Api 'POST' '/v1/admin/blacklist' @{ serial = 2001; reason = 'fake' } 8788 -auth | Out-Null
Run $sk @('online', 'server', 'http://127.0.0.1:8788') | Out-Null
$cf = Run $sk @('license', 'check', '--force'); $ff = OTsv
Result 'fake server: its "blacklisted" answer is not signed by SnapKit -> ignored, licence keeps working' ($cf.code -eq 0 -and $cf.out -match 'not signed by the SnapKit server' -and $ff[0] -eq 'licensed')
Run $sk @('online', 'server', 'http://127.0.0.1:8787') | Out-Null

# ---- 9. light daily task (background priority) + tick
$tk = Run $sk @('online', 'tick')
$t1 = Run $sk @('online', 'task', 'on'); $q1 = Run 'schtasks.exe' @('/query', '/tn', 'SnapKit Online Check', '/v', '/fo', 'list')
$t0 = Run $sk @('online', 'task', 'off'); $q0 = Run 'schtasks.exe' @('/query', '/tn', 'SnapKit Online Check')
Result 'light check: "online tick" runs quietly; daily task "SnapKit Online Check" (SYSTEM, online tick) created and removed' ($tk.code -eq 0 -and $t1.code -eq 0 -and $q1.code -eq 0 -and $q1.out -match 'online tick' -and $t0.code -eq 0 -and $q0.code -ne 0)
$ic = Get-Content (Join-Path $root 'scripts\install.cmd') -Raw; $uc = Get-Content (Join-Path $root 'scripts\uninstall.cmd') -Raw
Result 'install.cmd turns the light check task on, uninstall.cmd removes it' ($ic -match 'online task on' -and $uc -match 'SnapKit Online Check')

# ---- 10. auto update: signed manifest, download, signature + SHA-256, install
OTag 'o1'; OBoard 'b1'
$n0 = OUpd
Result 'update check before anything is published: "no update has been published yet" (0)' ($n0.code -eq 0 -and $n0.f[0] -eq 'none')
$setup = Join-Path $bin 'SnapKitSetup.exe'
"Faster restore and online activation" | Set-Content "$od\notes-en.txt" -Encoding utf8
"استعادة أسرع وتفعيل عبر الإنترنت" | Set-Content "$od\notes-ar.txt" -Encoding utf8
$m = Run $skl @('manifest', '--key', $updKey, '--version', '9.9.9', '--url', '/v1/download/SnapKitSetup-9.9.9.exe', '--file', $setup, '--notes-en-file', "$od\notes-en.txt", '--notes-ar-file', "$od\notes-ar.txt", '--out', "$od\good.txt")
Run $skl @('manifest', '--key', "$od\fake.txt", '--version', '9.9.9', '--url', '/v1/download/SnapKitSetup-9.9.9.exe', '--file', $setup, '--out', "$od\fake-signed.txt") | Out-Null
$up = $null; try { $up = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/v1/admin/file/SnapKitSetup-9.9.9.exe' -Method Put -InFile $setup -Headers @{ Authorization = "Bearer $admin" } -UseBasicParsing -TimeoutSec 60 } catch {}
$mf = Api 'POST' '/v1/admin/manifest' ([IO.File]::ReadAllText("$od\fake-signed.txt")) 8787 -auth
$mg = Api 'POST' '/v1/admin/manifest' ([IO.File]::ReadAllText("$od\good.txt")) 8787 -auth
Result 'publish: setup file stored on the server, a manifest signed with another key is rejected, the signed one accepted' ($m.code -eq 0 -and $up -and [int]$up.StatusCode -eq 200 -and $mf.code -eq 400 -and $mg.code -eq 200) "fake=$($mf.code) good=$($mg.code)"
$a = OUpd
$size = (Get-Item $setup).Length
Result 'update check: "available" 9.9.9 with size + English notes (signature verified)' ($a.code -eq 0 -and $a.f[0] -eq 'available' -and $a.f[1] -eq '0.7' -and $a.f[2] -eq '9.9.9' -and $a.f[3] -eq "$size" -and $a.f[4] -match 'Faster restore') ($a.f -join ' | ')
$a32 = OUpd $sk32
Result 'update check works from the 32-bit engine too' ($a32.code -eq 0 -and $a32.f[0] -eq 'available')
# GUI: Updates screen EN + AR, loading the real engine's answer
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $env:SK_SELFTEST_UPDATE = 'available'
    $gf = "$logs\gui-selftest-update-$gx.txt"
    $gp = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$gf`"") -PassThru
    if (-not $gp.WaitForExit(180000)) { try { $gp.Kill() } catch {} }
    Remove-Item Env:SK_SELFTEST_UPDATE
    $gt = if (Test-Path $gf) { Get-Content $gf -Raw -Encoding UTF8 } else { '' }
    ($gt -split "`r?`n") | Where-Object { $_ -match '0\.7 F2|failure' } | ForEach-Object { Log "    | $_" }
    Result "GUI $gx : Updates screen + online licence texts EN + AR (RTL), credit, loads 'available' from the engine" ($gt -match '\b0 failure' -and ([regex]::Matches($gt, 'PASS\s+0\.7 F2 GUI: Updates screen \(version')).Count -eq 2 -and $gt -match "PASS\s+0\.7 F2 GUI: Updates screen loads 'available'" -and ([regex]::Matches($gt, 'PASS\s+0\.7 F2 GUI: Activate screen shows online')).Count -eq 2)
}
# wrong SHA-256 in a (validly signed) manifest -> download refused, nothing installed
Run $skl @('manifest', '--key', $updKey, '--version', '9.9.9', '--url', '/v1/download/SnapKitSetup-9.9.9.exe', '--file', $skl, '--out', "$od\badhash.txt") | Out-Null
Api 'POST' '/v1/admin/manifest' ([IO.File]::ReadAllText("$od\badhash.txt")) 8787 -auth | Out-Null
$env:SK_UPD_TEST_NOLAUNCH = '1'; $ib = Run $sk @('update', 'install', '--yes'); Remove-Item Env:SK_UPD_TEST_NOLAUNCH
Result 'update install: downloaded file not matching the signed size / SHA-256 is refused (4), nothing left to run' ($ib.code -eq 4 -and $ib.out -match 'does not match the signed manifest' -and -not (Test-Path "$env:ProgramData\SnapKit\update\SnapKitSetup-9.9.9.exe"))
Api 'POST' '/v1/admin/manifest' ([IO.File]::ReadAllText("$od\good.txt")) 8787 -auth | Out-Null
# a manifest NOT signed by the SnapKit update key (fake server) is refused by SnapKit itself
if ($fake) { try { Invoke-WebRequest -Uri 'http://127.0.0.1:8788/v1/admin/file/x.exe' -Method Put -InFile $setup -Headers @{ Authorization = "Bearer $admin" } -UseBasicParsing | Out-Null } catch {} }
Api 'POST' '/v1/admin/manifest' ([IO.File]::ReadAllText("$od\fake-signed.txt")) 8788 -auth | Out-Null
Run $sk @('online', 'server', 'http://127.0.0.1:8788') | Out-Null
$fu = OUpd
Run $sk @('online', 'server', 'http://127.0.0.1:8787') | Out-Null
Result 'update: a manifest not signed by the SnapKit UPDATE key is refused ("NOT signed by SnapKit")' ($fu.code -ne 0 -and $fu.f[0] -eq 'error' -and $fu.out -match 'NOT signed by SnapKit')
# changed (cracked) engine copy: no update
New-Item -ItemType Directory -Force "$od\tamper" | Out-Null
$tb = [IO.File]::ReadAllBytes($sk); $at = [Text.Encoding]::GetEncoding(28591).GetString($tb).IndexOf('Meta Platforms'); if ($at -lt 0) { $at = [int]($tb.Length / 2) }
$tb[$at] = $tb[$at] -bxor 0x20; [IO.File]::WriteAllBytes("$od\tamper\snapkit64.exe", $tb)
$tu = OUpd "$od\tamper\snapkit64.exe"
Result 'update: a changed (cracked) engine copy is refused at update (87)' ($tu.code -eq 87 -and $tu.f[0] -eq 'refused')
# server side: blacklisted serial / duplicate PC / non-original build get no update
$sd = Api 'GET' "/v1/update?raw=1&ver=0.7&serial=2000&board=$b2"
$genuine = if ($node) { StartSrv 8789 $srvKey $upub @{ SK_GENUINE_SELF = ('0' * 64) } } else { $null }
Api 'POST' '/v1/admin/manifest' ([IO.File]::ReadAllText("$od\good.txt")) 8789 -auth | Out-Null
Run $sk @('online', 'server', 'http://127.0.0.1:8789') | Out-Null
$gu = OUpd
Run $sk @('online', 'server', 'http://127.0.0.1:8787') | Out-Null
Result 'server refuses updates for a key used on another PC (403) and for a non-original build (87)' ($sd.code -eq 403 -and $sd.text -match 'duplicate' -and $gu.code -eq 87 -and $gu.out -match 'not an original build')
# real install: SnapKitSetup.exe /update into a test install folder (program files only)
$inst = "$od\inst"; New-Item -ItemType Directory -Force $inst | Out-Null
Copy-Item $sk32 "$inst\snapkit64.exe"; Copy-Item $sk32 "$inst\snapkit32.exe"; Copy-Item (Join-Path $bin 'SnapKit.exe') "$inst\SnapKit.exe"
'old' | Set-Content "$inst\snapshot-now.cmd"; 'keep me' | Set-Content "$inst\drives.txt"
Run $sk @('update', 'dir', $inst) | Out-Null
$iu = Run $sk @('update', 'install', '--yes', '--wait') $null 900
$ulog = if (Test-Path "$env:ProgramData\SnapKit\update\update.log") { Get-Content "$env:ProgramData\SnapKit\update\update.log" -Raw } else { '' }
($ulog -split "`r?`n") | Select-Object -Last 15 | ForEach-Object { Log "    | $_" }
$same64 = OSame "$inst\snapkit64.exe" $sk; $same32 = OSame "$inst\snapkit32.exe" $sk32
$scr = (Get-Content "$inst\snapshot-now.cmd" -Raw) -match 'Anis Ansari'
$olds = @(Get-ChildItem $inst -Filter '*.old' -ErrorAction SilentlyContinue)
Result 'update install: verified download, SnapKitSetup /update replaced engine 32 + 64 + scripts in the install folder' ($iu.code -eq 0 -and $iu.out -match 'Verified: size and SHA-256 match' -and $same64 -and $same32 -and $scr -and $ulog -match 'SnapKit is updated') "64=$same64 32=$same32 scripts=$scr"
Result 'update install: other files kept (drives.txt), no .old left, version.txt 0.7' ((Get-Content "$inst\drives.txt" -Raw) -match 'keep me' -and $olds.Count -eq 0 -and (Test-Path "$inst\version.txt") -and (Get-Content "$inst\version.txt" -Raw) -match '0\.7')
$su = Run $setup @('/update', '/dir', "$od\nothing-here")
Result 'SnapKitSetup /update refuses a folder without SnapKit (11)' ($su.code -eq 11 -and $su.out -match 'not installed')
$au0 = Run $sk @('update', 'auto', 'off'); $au1 = Run $sk @('update', 'auto'); Run $sk @('update', 'auto', 'on') | Out-Null; $au2 = Run $sk @('update', 'auto')
Result 'automatic updates switch: off / on (default on)' ($au1.out -match 'Automatic updates: off' -and $au2.out -match 'Automatic updates: on')
$ev = Api 'GET' '/v1/admin/events?serial=2000' $null 8787 -auth
Result 'server event log: first activation, duplicate, auto-blacklist, unblock, refused update recorded' ($ev.text -match '"activate"' -and $ev.text -match 'duplicate' -and $ev.text -match 'blacklist-auto' -and $ev.text -match '"unblock"' -and $ev.text -match 'update-refused')

# ---- cleanup: servers, settings, test markers, licences (the bypass marker stays for later sections)
foreach ($p in $srv, $fake, $genuine) { if ($p) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} } }
Run $sk @('online', 'server', 'default') | Out-Null; Run $sk @('update', 'dir', 'default') | Out-Null
Remove-Item "$env:ProgramData\SnapKit\update" -Recurse -Force -ErrorAction SilentlyContinue
foreach ($tg in ($otags | Select-Object -Unique)) {
    Remove-Item "HKLM:\SOFTWARE\Classes\SnapKit.License$tg" -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($f in "$env:ProgramData\SnapKit\trial$tg.dat", "$env:ProgramData\SnapKitLicense\trial$tg.dat", "$env:ProgramData\SnapKitLicense\license$tg.txt",
                   "$env:ProgramData\SnapKitLicense\online$tg.txt", "$env:ProgramData\SnapKitLicense\online-block$tg.dat", "$env:ProgramData\SnapKitLicense\inst$tg.txt") {
        if (Test-Path $f) { (Get-Item $f -Force).Attributes = 'Normal'; Remove-Item $f -Force -ErrorAction SilentlyContinue } }
    foreach ($mk in @(Get-ChildItem 'S:\snapkit' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^sk-(trial|license|block)-[0-9a-f]{16}$tg\.(dat|txt)$" })) { $mk.Attributes = 'Normal'; Remove-Item $mk.FullName -Force }
}
foreach ($v in 'SK_LIC_TEST_TAG', 'SK_LIC_SHIFT_DAYS', 'SK_LIC_TEST_SMBIOS', 'SK_LIC_TEST_DISKSERIAL') { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
$env:SK_LIC_TEST_BYPASS = '1'
