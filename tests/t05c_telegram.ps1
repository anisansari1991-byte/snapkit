# ---------------------------------------------------------------- 0.5c feature 9: Telegram alerts + PIN commands (local mock server)
Log "---- 0.5c: Telegram alerts + commands ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
$md = "$env:TEMP\sk-tgmock"; Remove-Item $md -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $md | Out-Null
$tok = '123456789:AAtestTOKENforSnapKitCI_onlyMockServer'
$py = (Get-Command python -ErrorAction SilentlyContinue).Source; if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
$mock = Start-Process $py -ArgumentList @((Join-Path $PSScriptRoot 'mock_telegram.py'), '8765', $tok, $md) -PassThru -WindowStyle Hidden
Start-Sleep 3
function Sent() { if (Test-Path "$md\sent.jsonl") { @(Get-Content "$md\sent.jsonl" | ForEach-Object { ($_ | ConvertFrom-Json) }) } else { @() } }
Result 'telegram: local mock Bot API server running (no real token)' ($mock -and -not $mock.HasExited)
Run $sk @('telegram','api','http://127.0.0.1:8765') | Out-Null
$r = Run $sk @('telegram','status'); Result 'telegram status: not set up (exit 1)' ($r.code -eq 1)
$env:SK_TG_TOKEN = 'not-a-token'; $r = Run $sk @('telegram','set','--chat','4242'); Result 'telegram set refuses a malformed token' ($r.code -eq 1)
$env:SK_TG_TOKEN = $tok; $env:SK_TG_PIN = '246813'
$r = Run $sk @('telegram','set','--chat','4242'); Remove-Item Env:SK_TG_TOKEN, Env:SK_TG_PIN
Result 'telegram set: token + chat id + PIN saved' ($r.code -eq 0 -and $r.out -match 'PIN set')
$raw = [IO.File]::ReadAllBytes("$pd\telegram.dat"); $txt = [Text.Encoding]::ASCII.GetString($raw)
Result 'telegram.dat is DPAPI-encrypted (no token, chat id or PIN in clear)' ($raw.Length -gt 100 -and $txt -notmatch 'AAtestTOKEN' -and $txt -notmatch '4242' -and $txt -notmatch '246813')
$r = Run $sk @('telegram','status'); Result 'telegram status: set up, token masked' ($r.code -eq 0 -and $r.out -match '123456789:\*\*\*' -and $r.out -notmatch 'AAtestTOKEN' -and $r.out -match 'Chat: 4242')
$a = Run $sk @('audit','0','--tsv'); Result 'audit never holds the token or the PIN' ($a.out -notmatch 'AAtestTOKEN' -and $a.out -notmatch '246813')
$r = Run $sk @('telegram','test'); $s = Sent
Result 'telegram test: message reaches the (mock) Bot API for chat 4242' ($r.code -eq 0 -and $s.Count -ge 1 -and $s[-1].chat_id -eq '4242' -and $s[-1].text -match 'SnapKit test message')
# alerts: every alert that goes to alerts.log (low space, disk health, verify, shield) also goes to Telegram; snapshot failure
$c0 = (Sent).Count
Run $sk @('telegram','alert','Low space on the snapshot store S: (test)') | Out-Null
$s = Sent; $al = Get-Content "$pd\alerts.log" -Raw
Result 'alert: an alerts.log alert is also sent to Telegram' ($s.Count -gt $c0 -and ($s | Where-Object { $_.text -match 'Low space on the snapshot store S: \(test\)' }).Count -ge 1 -and $al -match 'Low space on the snapshot store S: \(test\)')
$c0 = (Sent).Count
Run $sk @('create','Q:','--store','S:\tgtest') | Out-Null
$s = Sent; Result 'alert: failed snapshot sent to Telegram' ($s.Count -gt $c0 -and ($s | Where-Object { $_.text -match 'Snapshot FAILED' }).Count -ge 1)
# commands with PIN through getUpdates
New-Item -ItemType Directory -Force 'S:\tgtest' | Out-Null
Run $sk @('telegram','store','S:\tgtest') | Out-Null; Run $sk @('telegram','drives','T:') | Out-Null
$ups = @(
  @{ update_id = 101; message = @{ message_id = 7; from = @{ id = 4242 }; chat = @{ id = 4242; type = 'private' }; text = '/status 246813' } },
  @{ update_id = 102; message = @{ message_id = 7; from = @{ id = 4242 }; chat = @{ id = 4242; type = 'private' }; text = '/status 1111' } },
  @{ update_id = 103; message = @{ message_id = 8; from = @{ id = 9999 }; chat = @{ id = 9999; type = 'private' }; text = '/status 246813' } },
  @{ update_id = 104; message = @{ message_id = 7; from = @{ id = 4242 }; chat = @{ id = 4242; type = 'private' }; text = '/snapshot 246813' } })
$ups | ConvertTo-Json -Depth 5 | Set-Content "$md\updates.json" -Encoding utf8
$c0 = (Sent).Count
$r = Run $sk @('telegram','listen','90') $null 300
$s = @(Sent | Select-Object -Skip $c0); $s | ForEach-Object { Log "  sent: $($_.chat_id) $($_.text)" }
Result 'command /status with the right PIN answers with the status' (($s | Where-Object { $_.text -match 'status' -and $_.text -match 'snapshot\(s\)' }).Count -ge 1)
Result 'command with a wrong PIN is refused' (($s | Where-Object { $_.text -eq 'Wrong PIN.' }).Count -eq 1)
Result 'commands from another chat are ignored (no reply to 9999)' (($s | Where-Object { $_.chat_id -ne '4242' }).Count -eq 0)
Result 'command /snapshot with PIN takes a snapshot and reports it' (($s | Where-Object { $_.text -match 'Snapshot finished OK' }).Count -eq 1 -and ((Run $sk @('list','--store','S:\tgtest')).out -match 'Telegram'))
$a = Run $sk @('audit','12','--tsv'); Result 'telegram commands recorded in the audit log (ok + wrong PIN)' ($a.out -match "`ttelegram`tok`t/status" -and $a.out -match "`ttelegram`tfail\(pin\)`t" -and $a.out -match "`ttelegram`tok`t/snapshot")
$r = Run $sk @('telegram','listen','8') $null 60; $s2 = @(Sent | Select-Object -Skip ($c0 + $s.Count))
Result 'updates are not handled twice (offset kept)' ($s2.Count -eq 0)
# 5 wrong PINs lock the commands
$ups = 201..206 | ForEach-Object { @{ update_id = $_; message = @{ message_id = 7; from = @{ id = 4242 }; chat = @{ id = 4242; type = 'private' }; text = '/status 0000' } } }
$ups += @{ update_id = 207; message = @{ message_id = 7; from = @{ id = 4242 }; chat = @{ id = 4242; type = 'private' }; text = '/status 246813' } }
$ups | ConvertTo-Json -Depth 5 | Set-Content "$md\updates.json" -Encoding utf8
$c1 = (Sent).Count; Run $sk @('telegram','listen','20') $null 120 | Out-Null; $s3 = @(Sent | Select-Object -Skip $c1)
Result '5 wrong PINs lock the commands for 15 minutes (even the right PIN then)' (($s3 | Where-Object { $_.text -match 'locked for 15 minutes' }).Count -ge 1 -and ($s3 | Where-Object { $_.text -match 'snapshot\(s\)' }).Count -eq 0)
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-tg-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $gx : Telegram alerts button + form strings EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Protection dialog - Telegram')).Count -eq 2)
}
$r = Run $sk @('telegram','clear'); Result 'telegram clear removes the settings' ($r.code -eq 0 -and -not (Test-Path "$pd\telegram.dat"))
Run $sk @('telegram','api') | Out-Null; Run $sk @('telegram','store','default') | Out-Null; Run $sk @('telegram','drives','auto') | Out-Null
for ($k = 0; $k -lt 2; $k++) { $r = Run $sk @('list','--store','S:\tgtest'); $m2 = SnapNum $r.out 'Telegram'; if ($m2) { Run $sk @('delete',"$m2",'--store','S:\tgtest') | Out-Null } }
Remove-Item 'S:\tgtest',$md -Recurse -Force -ErrorAction SilentlyContinue
Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
