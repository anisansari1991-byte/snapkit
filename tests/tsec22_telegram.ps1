# sec fix 22 (audit L1) - Telegram commands:
#  - only from the owner's PRIVATE chat with the bot (chat type private and sender = that chat); group chats and other
#    senders are ignored; "telegram set" refuses a group chat id (negative) or anything that is not a number;
#  - the message that carried the PIN is deleted (deleteMessage) right after it was read;
#  - each new lock after 5 wrong PINs lasts twice as long (15, 30, 60 ... minutes, max 24 h); a right PIN resets it.
# Dot-sourced by run-tests.ps1 (TSEC list). Local mock Bot API (tests/mock_telegram.py), TEST build only.
Log "---- sec fix 22: Telegram private chat only, PIN message deleted, growing lockout"
$pd22 = Join-Path $env:ProgramData 'SnapKit'; $md22 = "$env:TEMP\sk-tgmock22"
Remove-Item $md22 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $md22 | Out-Null
$tok22 = '123456789:AAtestTOKENforSnapKitCI_onlyMockServer'
$py22 = (Get-Command python -ErrorAction SilentlyContinue).Source; if (-not $py22) { $py22 = (Get-Command py -ErrorAction SilentlyContinue).Source }
$mock22 = Start-Process $py22 -ArgumentList @((Join-Path $PSScriptRoot 'mock_telegram.py'), '8766', $tok22, $md22) -PassThru -WindowStyle Hidden
Start-Sleep 3
function Sent22() { if (Test-Path "$md22\sent.jsonl") { @(Get-Content "$md22\sent.jsonl" | ForEach-Object { ($_ | ConvertFrom-Json) }) } else { @() } }
function Ups22($list) { ConvertTo-Json -InputObject @($list) -Depth 6 | Set-Content "$md22\updates.json" -Encoding utf8 }
function Msg22($id, $chat, $type, $from, $text, $mid) { @{ update_id = $id; message = @{ message_id = $mid; from = @{ id = $from }; chat = @{ id = $chat; type = $type }; text = $text } } }
Run $sk @('telegram', 'api', 'http://127.0.0.1:8766') | Out-Null
$env:SK_TG_TOKEN = $tok22; $env:SK_TG_PIN = '246813'
$g1 = Run $sk @('telegram', 'set', '--chat', '-1001234567'); $g2 = Run $sk @('telegram', 'set', '--chat', 'abc')
$ok = Run $sk @('telegram', 'set', '--chat', '4242'); Remove-Item Env:SK_TG_TOKEN, Env:SK_TG_PIN
Result 'sec22 A1: telegram set refuses a group chat id and a non-number, takes the private chat id' ($g1.code -eq 1 -and ($g1.out -join ' ') -match 'private chat' -and $g2.code -eq 1 -and $ok.code -eq 0) ($g1.out -join ' ')

Ups22 @((Msg22 301 4242 'private' 4242 '/status 246813' 31), (Msg22 302 4242 'group' 5555 '/status 246813' 32), (Msg22 303 4242 'private' 5555 '/status 246813' 33), (Msg22 304 (-4242) 'supergroup' 4242 '/status 246813' 34))
$c0 = (Sent22).Count; Run $sk @('telegram', 'listen', '10') $null 120 | Out-Null
$s = @(Sent22 | Select-Object -Skip $c0); $s | ForEach-Object { Log "  sent: $($_.chat_id) $($_.message_id) $($_.text)" }
$st = @($s | Where-Object { $_.text -match 'snapshot\(s\)' })
Result 'sec22 B1: /status from the owner''s private chat answered, group chat / other sender / supergroup ignored' ($st.Count -eq 1)
$del = @($s | Where-Object { $_.message_id })
Result 'sec22 B2: the message with the PIN is deleted from the chat (deleteMessage for message 31 only)' ($del.Count -eq 1 -and $del[0].message_id -eq 31 -and $del[0].chat_id -eq '4242') ($del | ForEach-Object { $_.message_id })

Ups22 (@(401..405 | ForEach-Object { Msg22 $_ 4242 'private' 4242 '/status 000000' (100 + $_) }) + @((Msg22 406 4242 'private' 4242 '/status 246813' 506)))
$c1 = (Sent22).Count; Run $sk @('telegram', 'listen', '10') $null 120 | Out-Null; $s1 = @(Sent22 | Select-Object -Skip $c1)
Result 'sec22 C1: 5 wrong PINs -> first lock is 15 minutes (the right PIN is refused while locked)' (($s1 | Where-Object { $_.text -match 'locked for 15 minutes' }).Count -ge 1 -and ($s1 | Where-Object { $_.text -match 'snapshot\(s\)' }).Count -eq 0)
# let the first lock run out (move its end into the past), then 5 more wrong PINs
$ini22 = "$pd22\settings.ini"; (Get-Content $ini22) -replace '^tglock=.*$', 'tglock=1' | Set-Content $ini22 -Encoding utf8
Ups22 (@(501..505 | ForEach-Object { Msg22 $_ 4242 'private' 4242 '/status 111111' (100 + $_) }) + @((Msg22 506 4242 'private' 4242 '/status 246813' 606)))
$c2 = (Sent22).Count; Run $sk @('telegram', 'listen', '10') $null 120 | Out-Null; $s2 = @(Sent22 | Select-Object -Skip $c2)
Result 'sec22 C2: the next lock lasts twice as long (30 minutes)' (($s2 | Where-Object { $_.text -match 'locked for 30 minutes' }).Count -ge 1) (($s2 | Where-Object { $_.text } | ForEach-Object { $_.text }) -join ' | ')
Run $sk @('telegram', 'unlock') | Out-Null
Ups22 @((Msg22 601 4242 'private' 4242 '/status 246813' 701))
$c3 = (Sent22).Count; Run $sk @('telegram', 'listen', '8') $null 120 | Out-Null; $s3 = @(Sent22 | Select-Object -Skip $c3)
$iniTxt22 = Get-Content $ini22 -Raw
Result 'sec22 C3: after unlock a right PIN works and the lock count starts again' (($s3 | Where-Object { $_.text -match 'snapshot\(s\)' }).Count -eq 1 -and $iniTxt22 -notmatch 'tglocks=[1-9]')
Run $sk @('telegram', 'clear') | Out-Null; Run $sk @('telegram', 'api') | Out-Null
Stop-Process -Id $mock22.Id -Force -ErrorAction SilentlyContinue; Remove-Item $md22 -Recurse -Force -ErrorAction SilentlyContinue
