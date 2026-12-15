# ---------------------------------------------------------------- 0.6 feature 5: encrypted copy to the customer's own Google Drive
# Standalone (needs only the smoke section: T: test disk). A LOCAL mock of Google OAuth + Drive v3 (tests/mock_gdrive.py) - no real
# Google account, no internet. Covers: loopback sign-in with PKCE (browser simulated), device-code sign-in, DPAPI storage, cloud
# password + restore-password key slots, resumable upload (interrupted, 503, short write), incremental chain, token refresh,
# resumable download + decrypt + byte-identical + verify, tamper detection, battery / metered pause, auto after the daily
# snapshot, keep-N prune, delete refusal, disconnect + revoked token, audit log, GUI (EN + AR).
Log "---- 0.6: encrypted copy to own Google Drive (cloud) ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
$md = "$env:TEMP\sk-gdmock"; Remove-Item $md -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $md | Out-Null
$cid = 'snapkit-ci-1234.apps.googleusercontent.com'; $csec = 'GOCSPX-ciSecretOnlyForMockServer'
$cpw = 'CloudPass-2468'; $rpw = 'RestorePw-1357'
$py = (Get-Command python -ErrorAction SilentlyContinue).Source; if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
$gmock = Start-Process $py -ArgumentList @((Join-Path $PSScriptRoot 'mock_gdrive.py'), '8766', $md, $cid, $csec) -PassThru -WindowStyle Hidden
Start-Sleep 3
function GStats() { if (Test-Path "$md\stats.json") { Get-Content "$md\stats.json" -Raw | ConvertFrom-Json } else { [pscustomobject]@{ puts = 0; sessions = 0 } } }
function GFiles() {
    if (-not (Test-Path "$md\meta.json")) { return @() }
    $m = Get-Content "$md\meta.json" -Raw | ConvertFrom-Json
    @($m.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object { $_.mimeType -ne 'application/vnd.google-apps.folder' } | Sort-Object id)
}
function GFolders() { if (-not (Test-Path "$md\meta.json")) { return @() }; $m = Get-Content "$md\meta.json" -Raw | ConvertFrom-Json; @($m.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object { $_.mimeType -eq 'application/vnd.google-apps.folder' }) }
function GFaults($o) { if ($o) { $o | ConvertTo-Json -Compress | Set-Content "$md\faults.json" -Encoding ascii } else { Remove-Item "$md\faults.json" -ErrorAction SilentlyContinue } }
function ReadShared($f) { try { $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'); $sr = [IO.StreamReader]::new($fs); $t = $sr.ReadToEnd(); $sr.Close(); return $t } catch { return '' } }
function FlipByte($f, $off) { $fs = [IO.File]::Open($f, 'Open', 'ReadWrite'); $fs.Position = $off; $b = $fs.ReadByte(); $fs.Position = $off; $fs.WriteByte($b -bxor 0x5A); $fs.Close() }
function HasBytes($f, $text, $from, $len) {
    $fs = [IO.File]::OpenRead($f); $fs.Position = $from; $buf = New-Object byte[] $len; $n = $fs.Read($buf, 0, $len); $fs.Close()
    return ([Text.Encoding]::ASCII.GetString($buf, 0, $n)).Contains($text)
}
function U32At($f, $off) { $fs = [IO.File]::OpenRead($f); $fs.Position = $off; $b = New-Object byte[] 4; $null = $fs.Read($b, 0, 4); $fs.Close(); [BitConverter]::ToUInt32($b, 0) }
Result 'cloud: local mock Google OAuth + Drive server running (no real account)' ($gmock -and -not $gmock.HasExited)

# clean start
foreach ($f in 'cloud.dat', 'cloudkey.dat', 'test-on-battery', 'test-metered') { Remove-Item "$pd\$f" -Force -ErrorAction SilentlyContinue }
Remove-Item "$pd\cloud" -Recurse -Force -ErrorAction SilentlyContinue
foreach ($e in 'SK_CLOUD_CLIENT_ID', 'SK_CLOUD_SECRET', 'SK_CLOUD_PASSWORD', 'SK_CLOUD_STOP_AFTER', 'SK_CLOUD_CHUNK_KB') { Remove-Item "Env:$e" -ErrorAction SilentlyContinue }
Run $sk @('cloud','api','http://127.0.0.1:8766') | Out-Null
$r = Run $sk @('cloud','status'); Result 'cloud status: not connected (exit 1)' ($r.code -eq 1 -and $r.out -match 'not connected')
$r = Run $sk @('cloud','connect'); Result 'cloud connect without a client id is refused with a hint' ($r.code -eq 1 -and $r.out -match 'client id')
$r = Run $sk @('cloud','list'); Result 'cloud list when not connected: exit 60' ($r.code -eq 60)

# ---- sign-in: installed-app loopback flow (PKCE); the "browser" is simulated with Invoke-WebRequest
$env:SK_CLOUD_CLIENT_ID = $cid; $env:SK_CLOUD_SECRET = $csec; $env:SK_CLOUD_NOBROWSER = '1'; $env:SK_CLOUD_TIMEOUT = '120'
$co = "$md\connect.out"
$p = Start-Process $sk -ArgumentList @('cloud','connect') -PassThru -NoNewWindow -RedirectStandardOutput $co -RedirectStandardError "$md\connect.err"
$null = $p.Handle
$url = $null; for ($i = 0; $i -lt 60 -and -not $url; $i++) { Start-Sleep -Milliseconds 500; if ((ReadShared $co) -match 'AUTH-URL: (\S+)') { $url = $Matches[1] } }
Log "  auth url: $url"
Result 'connect: Google consent URL with PKCE S256, drive.file scope, offline access, 127.0.0.1 redirect' ($url -and $url -match 'code_challenge_method=S256' -and $url -match 'code_challenge=' -and
    $url -match 'scope=https%3A%2F%2Fwww\.googleapis\.com%2Fauth%2Fdrive\.file' -and $url -match 'access_type=offline' -and $url -match 'redirect_uri=http%3A%2F%2F127\.0\.0\.1%3A\d+' -and $url -match '&state=[0-9a-f]{32}')
$port = if ($url -match 'redirect_uri=http%3A%2F%2F127\.0\.0\.1%3A(\d+)') { $Matches[1] } else { '1' }
$bad = try { (Invoke-WebRequest -Uri "http://127.0.0.1:$port/?code=evil&state=0000" -UseBasicParsing -TimeoutSec 15).Content } catch { "ERR $_" }
Result 'connect: an answer with the wrong state is ignored (no sign-in)' ($bad -match 'ignored' -and -not $p.HasExited)
$page = try { (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5).Content } catch { "ERR $_" }
Log "  browser page: $page"
$p.WaitForExit(60000) | Out-Null
$out = (ReadShared $co) + (ReadShared "$md\connect.err"); $out -split "`r?`n" | ForEach-Object { Log "    $_" }
Result 'connect: browser comes back to 127.0.0.1, SnapKit connected (EN + AR page)' ($page -match 'SnapKit is connected' -and $p.HasExited -and $p.ExitCode -eq 0 -and $out -match 'Connected to Google Drive')
Result 'connect: code exchanged once with the PKCE verifier (checked by the mock)' ((GStats).code_exchanges -eq 1)
Result 'connect: folder "SnapKit Backups" made in the Drive' ((GFolders | Where-Object { $_.name -eq 'SnapKit Backups' }).Count -eq 1)
Result 'connect: warns that no password can open the copies on a new PC yet' ($out -match 'cloud password')
Remove-Item Env:SK_CLOUD_CLIENT_ID, Env:SK_CLOUD_SECRET, Env:SK_CLOUD_NOBROWSER, Env:SK_CLOUD_TIMEOUT -ErrorAction SilentlyContinue
$raw = [IO.File]::ReadAllBytes("$pd\cloud.dat"); $txt = [Text.Encoding]::ASCII.GetString($raw)
Result 'cloud.dat is DPAPI-encrypted (no client secret, client id or refresh token in clear)' ($raw.Length -gt 100 -and $txt -notmatch 'GOCSPX' -and $txt -notmatch 'snapkit-ci-1234' -and $txt -notmatch 'rt-0')
$r = Run $sk @('cloud','status'); Result 'cloud status: connected, client id masked' ($r.code -eq 0 -and $r.out -match 'CONNECTED' -and $r.out -notmatch 'snapkit-ci-1234\.apps' -and $r.out -match 'NOTHING YET')

# ---- own store + first snapshot
$lC = [char[]](72..89) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
$okC = NewVhd "$vdir\cloudst.vhdx" 4096 'SKCLOUD' $lC
Run $sk @('store-init', "${lC}:") | Out-Null
$st = "${lC}:\snapkit"
"cloud test 1" | Set-Content 'T:\cloudtest.txt'
$r = Run $sk @('create','T:','--store',"${lC}:",'--desc','cloud-full','--keep','20')
$f1 = Get-ChildItem "$st\T_*.ski" | Sort-Object LastWriteTime | Select-Object -Last 1
Result 'cloud: test store + full snapshot of T:' ($okC -and $r.code -eq 0 -and $f1) "$(if ($f1) { [math]::Round($f1.Length/1MB,1) }) MB"
$r = Run $sk @('cloud','upload',$f1.FullName); Result 'upload refused while no cloud password and no restore password (exit 64)' ($r.code -eq 64 -and (GStats).sessions -eq 0)
$env:SK_CLOUD_PASSWORD = 'short'; $r = Run $sk @('cloud','password'); Result 'cloud password: too short refused' ($r.code -eq 1)
$env:SK_CLOUD_PASSWORD = $cpw; $r = Run $sk @('cloud','password'); Remove-Item Env:SK_CLOUD_PASSWORD
$kt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$pd\cloudkey.dat"))
Result 'cloud password set; cloudkey.dat encrypted (no password in clear)' ($r.code -eq 0 -and $kt -notmatch 'CloudPass')
$r = Run $sk @('cloud','status'); Result 'cloud status: copies open on a new PC with the cloud password' ($r.out -match 'Opens on a new PC with: the cloud password')

# ---- resumable upload: interrupted (power off), then continued with a 503 and a short write on the way
$env:SK_CLOUD_CHUNK_KB = '1024'; $env:SK_CLOUD_STOP_AFTER = '3'
$r = Run $sk @('cloud','upload',$f1.FullName); Remove-Item Env:SK_CLOUD_STOP_AFTER
$s0 = GStats
Result 'upload interrupted after 3 parts: exit 62, state kept, nothing finished in the Drive' ($r.code -eq 62 -and $r.out -match 'continues from here' -and (Get-ChildItem "$pd\cloud\up_*.state").Count -eq 1 -and (GFiles).Count -eq 0 -and $s0.puts -eq 3)
GFaults @{ fail503 = @($s0.puts + 2); short = @($s0.puts + 4) }
$t0 = Get-Date
$r = Run $sk @('cloud','upload',$f1.FullName) $null 1200
GFaults $null
$s1 = GStats; $g = @(GFiles)
$plain = $f1.Length; $want = 4096 + $plain + 16 * [math]::Ceiling($plain / 4MB)
Result 'upload continued from the byte Google had (same session, not from 0)' ($r.code -eq 0 -and $r.out -match 'Continuing the interrupted upload' -and $s1.sessions -eq 1 -and $s1.status_queries -ge 1 -and $s1.put_bytes -lt ($want * 1.2)) ("{0:N0}s, sent {1:N0} of {2:N0} bytes" -f ((Get-Date) - $t0).TotalSeconds, $s1.put_bytes, $want)
Result 'upload: HTTP 503 retried, short write (Google kept part) re-sent' ($r.out -match 'Network problem \(HTTP 503' -and $r.out -match 'Google kept')
Result 'upload: one encrypted copy in the folder, exact container size, state removed' ($g.Count -eq 1 -and [int64]$g[0].size -eq $want -and $g[0].name -eq ($f1.Name + '.skc') -and (Get-ChildItem "$pd\cloud\up_*.state" -ErrorAction SilentlyContinue).Count -eq 0)
$cf1 = "$md\files\$($g[0].id).bin"
Result 'container: SKCLOUD1 header, snapshot bytes encrypted (no SNAPKIT1 inside the data)' ((HasBytes $cf1 'SKCLOUD1' 0 8) -and -not (HasBytes $cf1 'SNAPKIT1' 4096 (2MB)) -and ((U32At $cf1 20) -band 1) -eq 1)
Result 'upload: Drive appProperties carry snapshot id / drive / label (no secrets)' ($g[0].appProperties.snapkit -eq '1' -and $g[0].appProperties.drive -eq 'T:' -and $g[0].appProperties.label -eq 'cloud-full' -and $g[0].appProperties.snapId.Length -eq 32)

# ---- incremental: only the new snapshot goes up (its parent is already in the cloud)
$b = New-Object byte[] 3MB; (New-Object Random 7).NextBytes($b); [IO.File]::WriteAllBytes('T:\cloudinc.bin', $b)
$r = Run $sk @('create','T:','--store',"${lC}:",'--desc','cloud-inc','--keep','20')
$f2 = Get-ChildItem "$st\T_*.ski" | Sort-Object LastWriteTime | Select-Object -Last 1
$r = Run $sk @('cloud','upload','latest','--for','T:'); $g = @(GFiles)
$inc = $g | Where-Object { $_.appProperties.label -eq 'cloud-inc' }; $full = $g | Where-Object { $_.appProperties.label -eq 'cloud-full' }
Result 'upload latest: only the incremental uploaded, parent link kept' ($r.code -eq 0 -and $r.out -match '1 uploaded' -and $g.Count -eq 2 -and $inc -and $inc.appProperties.parentId -eq $full.appProperties.snapId)
$r = Run $sk @('cloud','list','--tsv'); $rows = @($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" })
Result 'cloud list: 2 copies (full + inc), both also local' ($r.code -eq 0 -and $rows.Count -eq 2 -and $rows[1] -match "`tinc`tlocal`t" -and $rows[0] -match "`tfull`tlocal`t")
GFaults @{ expire_access = 1 }; $tr0 = (GStats).token_refresh
$r = Run $sk @('cloud','list'); GFaults $null
Result 'expired access token: refreshed with the saved refresh token and retried' ($r.code -eq 0 -and (GStats).token_refresh -gt $tr0 -and (GStats).r401 -ge 1)

# ---- download: snapshots gone from this PC -> both back from the cloud (resumed after a cut line), identical, verified
$keepDir = "$vdir\cloudkeep"; Remove-Item $keepDir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $keepDir | Out-Null
$h1 = (Get-FileHash $f1.FullName).Hash; $h2 = (Get-FileHash $f2.FullName).Hash
Move-Item $f1.FullName, $f2.FullName $keepDir
GFaults @{ cut_download = 1048576; cut_times = 3 }
$r = Run $sk @('cloud','download','2','--store',"${lC}:") $null 1200
GFaults $null
Result 'download inc #2: parent downloaded too, decrypted + checked, verify OK' ($r.code -eq 0 -and ([regex]::Matches($r.out, 'decrypted and checked')).Count -eq 2 -and $r.out -match 'OK - the snapshot is back')
Result 'download resumed after cut connections (HTTP Range)' ((GStats).range_downloads -ge 2)
Result 'downloaded snapshots byte-identical to the originals' ((Test-Path $f1.FullName) -and (Test-Path $f2.FullName) -and (Get-FileHash $f1.FullName).Hash -eq $h1 -and (Get-FileHash $f2.FullName).Hash -eq $h2 -and
    (Get-ChildItem "$st\*.part", "$st\*.cloudtmp" -ErrorAction SilentlyContinue).Count -eq 0)
$r = Run $sk @('verify', $f2.FullName); Result 'restored-from-cloud incremental verifies with its chain' ($r.code -eq 0)

# ---- tamper detection
$cfi = "$md\files\$($inc.id).bin"
Remove-Item $f2.FullName -Force
FlipByte $cfi 5000
$r = Run $sk @('cloud','download',"$($inc.id)",'--store',"${lC}:")
Result 'changed data in the cloud copy is refused (AES-GCM), nothing left behind' ($r.code -eq 65 -and $r.out -match 'changed or damaged' -and -not (Test-Path $f2.FullName) -and (Get-ChildItem "$st\*.part", "$st\*.cloudtmp" -ErrorAction SilentlyContinue).Count -eq 0)
FlipByte $cfi 5000; FlipByte $cfi 600
$r = Run $sk @('cloud','download',"$($inc.id)",'--store',"${lC}:")
Result 'changed header of the cloud copy is refused (HMAC)' ($r.code -eq 65 -and $r.out -match 'header of the copy was changed' -and -not (Test-Path $f2.FullName))
FlipByte $cfi 600
# ---- a NEW PC: no cloud key here -> the cloud password opens the copy
Move-Item "$pd\cloudkey.dat" "$md\cloudkey.bak" -Force
$env:SK_CLOUD_PASSWORD = 'wrong-password-1'; $r = Run $sk @('cloud','download',"$($inc.id)",'--store',"${lC}:")
Result 'new PC: wrong cloud password refused (exit 20)' ($r.code -eq 20 -and $r.out -match 'wrong password' -and -not (Test-Path $f2.FullName))
$env:SK_CLOUD_PASSWORD = $cpw; $r = Run $sk @('cloud','download',"$($inc.id)",'--store',"${lC}:"); Remove-Item Env:SK_CLOUD_PASSWORD
Result 'new PC: cloud password opens the copy, identical + verified' ($r.code -eq 0 -and (Test-Path $f2.FullName) -and (Get-FileHash $f2.FullName).Hash -eq $h2)
Move-Item "$md\cloudkey.bak" "$pd\cloudkey.dat" -Force

# ---- restore-password slot (SnapKit master key): opens a copy on a new PC with the restore password
$r = Run $sk @('password','set','--new',$rpw); $okPw = $r.code -eq 0
"cloud test 3" | Set-Content 'T:\cloudtest3.txt'
Run $sk @('create','T:','--store',"${lC}:",'--desc','cloud-3','--keep','20') | Out-Null
$f3 = Get-ChildItem "$st\T_*.ski" | Sort-Object LastWriteTime | Select-Object -Last 1; $h3 = (Get-FileHash $f3.FullName).Hash
$r = Run $sk @('cloud','upload','latest','--for','T:'); $c3 = GFiles | Where-Object { $_.appProperties.label -eq 'cloud-3' }
Result 'upload with a restore password: master-key slot in the header too' ($okPw -and $r.code -eq 0 -and $c3 -and ((U32At "$md\files\$($c3.id).bin" 20) -band 3) -eq 3)
Move-Item "$pd\cloudkey.dat" "$md\cloudkey.bak" -Force; Move-Item "$pd\recovery.key" "$md\recovery.bak" -Force
Remove-Item $f3.FullName -Force
$env:SK_CLOUD_PASSWORD = $rpw; $r = Run $sk @('cloud','download',"$($c3.id)",'--store',"${lC}:"); Remove-Item Env:SK_CLOUD_PASSWORD
Result 'new PC: the restore password opens the copy (master-key slot)' ($r.code -eq 0 -and (Test-Path $f3.FullName) -and (Get-FileHash $f3.FullName).Hash -eq $h3)
Move-Item "$md\cloudkey.bak" "$pd\cloudkey.dat" -Force; Move-Item "$md\recovery.bak" "$pd\recovery.key" -Force
Run $sk @('password','clear','--password',$rpw) | Out-Null

# ---- battery / metered connection: upload waits (--max-wait gives up for the test), then goes on
"cloud test 4" | Set-Content 'T:\cloudtest4.txt'
Run $sk @('create','T:','--store',"${lC}:",'--desc','cloud-4','--keep','20') | Out-Null
$ses = (GStats).sessions
New-Item -ItemType File -Force "$pd\test-on-battery" | Out-Null
$r = Run $sk @('cloud','upload','latest','--for','T:','--max-wait','4'); Remove-Item "$pd\test-on-battery" -Force
Result 'on battery: upload pauses (exit 63, nothing sent)' ($r.code -eq 63 -and $r.out -match 'running on battery' -and (GStats).sessions -eq $ses)
New-Item -ItemType File -Force "$pd\test-metered" | Out-Null
$r = Run $sk @('cloud','upload','latest','--for','T:','--max-wait','4')
Result 'metered connection: upload pauses (exit 63)' ($r.code -eq 63 -and $r.out -match 'metered' -and (GStats).sessions -eq $ses)
Run $sk @('cloud','metered','allow') | Out-Null
$ts = Run $sk @('cloud','status','--tsv'); Result 'status --tsv shows the metered setting for the GUI (allow)' (($ts.out.Trim() -split "`t")[6] -eq 'allow')
$r = Run $sk @('cloud','upload','latest','--for','T:'); Run $sk @('cloud','metered','pause') | Out-Null; Remove-Item "$pd\test-metered" -Force
Result 'metered allowed: upload goes on' ($r.code -eq 0 -and (GFiles | Where-Object { $_.appProperties.label -eq 'cloud-4' }))

# ---- automatic upload after the daily (scheduled) snapshot
$r = Run $sk @('cloud','auto','on'); $okA = $r.code -eq 0
"cloud test auto" | Set-Content 'T:\cloudtestauto.txt'
$r = Run $sk @('create','T:','--store',"${lC}:",'--tag','scheduled','--desc','cloud-auto','--keep','20')
$ok = $false; for ($i = 0; $i -lt 120 -and -not $ok; $i++) { Start-Sleep 1; $ok = [bool](GFiles | Where-Object { $_.appProperties.label -eq 'cloud-auto' }) }
for ($i = 0; $i -lt 30; $i++) { if (-not (Get-CimInstance Win32_Process -Filter "Name='snapkit64.exe'" | Where-Object { $_.CommandLine -match 'cloud upload' })) { break }; Start-Sleep 1 }
Result 'auto on: the daily snapshot is uploaded by itself in the background' ($okA -and $r.code -eq 0 -and $r.out -match 'upload started in the background' -and $ok)
Run $sk @('cloud','auto','off') | Out-Null

# ---- keep N + prune (a kept incremental keeps its parents), delete refusal
$r = Run $sk @('create','T:','--store',"${lC}:",'--full','--desc','cloud-full2','--keep','20')
$r = Run $sk @('cloud','upload','latest','--for','T:'); $n6 = (GFiles).Count
Result 'upload keeps the newest 3 per drive + their parents (nothing deleted yet)' ($r.code -eq 0 -and $n6 -eq 6)
$r = Run $sk @('cloud','list','--tsv'); $fullRow = @($r.out -split "`n" | Where-Object { $_ -match "`tcloud-full$" }) | Select-Object -First 1
$fullNum = if ($fullRow -match '^(\d+)\t') { $Matches[1] } else { '0' }
$r = Run $sk @('cloud','delete',$fullNum); Result 'cloud delete refuses a copy that a newer incremental needs (25)' ($r.code -eq 25 -and (GFiles).Count -eq 6)
$r = Run $sk @('cloud','prune','--keep','1','--dry-run'); Result 'prune --dry-run lists 5, deletes nothing' ($r.code -eq 0 -and $r.out -match ': 5 would be deleted' -and (GFiles).Count -eq 6)
$r = Run $sk @('cloud','prune','--keep','1'); $g = @(GFiles)
Result 'prune --keep 1: only the newest (full) copy stays' ($r.code -eq 0 -and $g.Count -eq 1 -and $g[0].appProperties.label -eq 'cloud-full2')

# ---- disconnect (token revoked), stale token, device-code sign-in finds the same folder again
Copy-Item "$pd\cloud.dat" "$md\cloud.dat.bak" -Force
$r = Run $sk @('cloud','disconnect')
Result 'disconnect: Google access revoked, sign-in removed, copies stay' ($r.code -eq 0 -and $r.out -match 'revoked' -and (GStats).revoked -eq 1 -and -not (Test-Path "$pd\cloud.dat") -and (GFiles).Count -eq 1)
Copy-Item "$md\cloud.dat.bak" "$pd\cloud.dat" -Force
$r = Run $sk @('cloud','list'); Result 'revoked / expired Google sign-in: exit 61 with "connect again"' ($r.code -eq 61 -and $r.out -match 'connect' -and $r.out -match 'again')
Remove-Item "$pd\cloud.dat", "$md\cloud.dat.bak" -Force
$env:SK_CLOUD_CLIENT_ID = $cid; $env:SK_CLOUD_SECRET = $csec
$r = Run $sk @('cloud','connect','--device') $null 120
Remove-Item Env:SK_CLOUD_CLIENT_ID, Env:SK_CLOUD_SECRET
Result 'device-code sign-in: code shown, waits for approval, connected' ($r.code -eq 0 -and $r.out -match 'SKMO-CK01' -and $r.out -match 'google\.com/device' -and $r.out -match 'Connected to Google Drive')
$r = Run $sk @('cloud','list','--tsv'); Result 'after a new sign-in the existing SnapKit folder + copy are found' ($r.code -eq 0 -and @($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" }).Count -eq 1 -and (GFolders).Count -eq 1)

# ---- audit + GUI
$a = Run $sk @('audit','0','--tsv')
Result 'audit: cloud connect / upload / download / failed download / delete recorded' ($a.out -match "`tcloud-connect`tok`t" -and $a.out -match "`tcloud-upload`tok`t" -and $a.out -match "`tcloud-download`tok`t" -and
    $a.out -match "`tcloud-download`tfail\(65\)`t" -and $a.out -match "`tcloud-delete`tok`t" -and $a.out -match "`tcloud-upload`tfail\(64\)`t")
Result 'audit never holds the client secret, tokens or passwords' ($a.out -notmatch 'GOCSPX' -and $a.out -notmatch "`trt-0" -and $a.out -notmatch 'CloudPass' -and $a.out -notmatch 'RestorePw')
$env:SK_SELFTEST_CLOUD = '1'   # the GUI screen must load the 1 copy now in the mock Drive through the real engine
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui06-cloud-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    ($t2 -split "`r?`n") | Where-Object { $_ -match '0\.6 F5 GUI|FAIL' } | ForEach-Object { Log "    $_" }
    Result "GUI $gx : Google Drive copy button + form EN + AR, secrets by environment" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.6: Protection dialog - Google Drive copy')).Count -eq 2 -and $t2 -match 'PASS\s+0\.6: Google Drive copy - secrets go by environment')
    Result "GUI $gx : Google Drive screen EN + AR - copies list, Download/Restore, Delete, phone code, keep / auto / metered" (([regex]::Matches($t2, 'PASS\s+0\.6 F5 GUI: Google Drive copy screen')).Count -eq 2 -and ([regex]::Matches($t2, 'PASS\s+0\.6 F5 GUI: copies list filled')).Count -eq 2 -and $t2 -match 'PASS\s+0\.6 F5 GUI: copy rows')
    Result "GUI $gx : step-by-step helper for the free Google key (EN + AR), Save sends only changes, plain status" (([regex]::Matches($t2, 'PASS\s+0\.6 F5 GUI: step-by-step helper')).Count -eq 2 -and $t2 -match 'PASS\s+0\.6 F5 GUI: Save sends only what changed' -and $t2 -match 'PASS\s+0\.6 F5 GUI: plain status text')
    Result "GUI $gx : the screen loads status + the cloud copy from the real engine (mock Drive)" ($t2 -match 'PASS\s+0\.6 F5 GUI: screen loads status \+ 1 copy')
}
Remove-Item Env:SK_SELFTEST_CLOUD -ErrorAction SilentlyContinue

# ---- clean up
Run $sk @('cloud','disconnect') | Out-Null
foreach ($f in 'cloud.dat', 'cloudkey.dat') { Remove-Item "$pd\$f" -Force -ErrorAction SilentlyContinue }
Run $sk @('cloud','api','') | Out-Null
if ($gmock -and -not $gmock.HasExited) { Stop-Process -Id $gmock.Id -Force -ErrorAction SilentlyContinue }
DiskPart @("select vdisk file=`"$vdir\cloudst.vhdx`"", "detach vdisk") | Out-Null
Remove-Item 'T:\cloudtest*.txt', 'T:\cloudinc.bin' -Force -ErrorAction SilentlyContinue
