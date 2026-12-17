# sec fix 16 (audit M5) - restore password and Telegram PIN strength:
#  - restore password: at least 8 characters, hint for easy ones, new files use PBKDF2 600,000 rounds (was 150,000),
#    files made by older versions still open with their own count, a crafted huge count is refused (no hang);
#  - Telegram PIN: 6+ digits, numbers only;  - GUI: hint + checks in English and Arabic.
# Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke store S: (auth.dat copy).
Log "---- sec fix 16: password + PIN strength, PBKDF2 600k"
$pdA = Join-Path $env:ProgramData 'SnapKit\auth.dat'
Remove-Item Env:SK_PASSWORD, Env:SK_NEW_PASSWORD, Env:SK_TG_PIN, Env:SK_TG_TOKEN -ErrorAction SilentlyContinue
function Iters($f) { if (Test-Path $f) { $b = [IO.File]::ReadAllBytes($f); if ($b.Length -eq 512) { return [BitConverter]::ToUInt32($b, 40) } }; return -1 }
$st0 = Run $sk @('password', 'status')
Log "  password set before the test: $($st0.code -eq 0)"

# ---- A. restore password
$r = Run $sk @('password', 'set', '--new', 'abc1234'); $s = Run $sk @('password', 'status')
Result 'sec16 A1: a 7-character password is refused (8 needed), nothing set' ($r.code -eq 1 -and $r.out -match '8 characters' -and $s.code -eq 1) ($r.out)
$r = Run $sk @('password', 'set', '--new', '12345678')
Result 'sec16 A2: an easy 8-character password is allowed but gets a plain hint' ($r.code -eq 0 -and $r.out -match 'easy to guess') ($r.out)
Run $sk @('password', 'clear', '--password', '12345678') | Out-Null
$r = Run $sk @('password', 'set', '--new', 'Shop-opens-at-9')
$sCopy = Get-ChildItem 'S:\snapkit\auth.dat' -ErrorAction SilentlyContinue | Select-Object -First 1
Result 'sec16 A3: a good password: set without a hint; the file uses 600,000 PBKDF2 rounds (also the store copy)' ($r.code -eq 0 -and $r.out -notmatch 'easy to guess' -and (Iters $pdA) -eq 600000 -and (-not $sCopy -or (Iters $sCopy.FullName) -eq 600000)) "ProgramData $(Iters $pdA), store $(if ($sCopy) { Iters $sCopy.FullName } else { 'none' })"
$t0 = Get-Date; $env:SK_PASSWORD = 'Shop-opens-at-9'; $ok = Run $sk @('password', 'check'); $env:SK_PASSWORD = 'Shop-opens-at-8'; $bad = Run $sk @('password', 'check'); Remove-Item Env:SK_PASSWORD
$secs = ((Get-Date) - $t0).TotalSeconds
Result 'sec16 A4: right password OK, wrong one refused (20); two checks with 600k rounds stay quick' ($ok.code -eq 0 -and $bad.code -eq 20 -and $secs -lt 20) ("{0:N1}s" -f $secs)

# ---- B. older files still open; a crafted huge round count does not hang
$bak = "$env:TEMP\sk16-auth.bak"; Copy-Item $pdA $bak -Force
function Craft($pw, [uint32]$iters, $realIters) {
    $b = [IO.File]::ReadAllBytes($bak); $salt = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Fill($salt)
    $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new([Text.Encoding]::UTF8.GetBytes($pw), $salt, $realIters, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $kek = $kdf.GetBytes(32); $v = [Security.Cryptography.SHA256]::HashData([byte[]]([Text.Encoding]::ASCII.GetBytes('SKVERIFY') + $kek))
    [Array]::Copy($salt, 0, $b, 24, 16); [Array]::Copy([BitConverter]::GetBytes($iters), 0, $b, 40, 4); [Array]::Copy($v, 0, $b, 44, 32)
    [IO.File]::WriteAllBytes($pdA, $b)
}
Craft 'Old-Pass-150k' 150000 150000
$env:SK_PASSWORD = 'Old-Pass-150k'; $r = Run $sk @('password', 'check'); Remove-Item Env:SK_PASSWORD
Result 'sec16 B1: a password file made by an older version (150,000 rounds) still opens' ($r.code -eq 0 -and (Iters $pdA) -eq 150000) ($r.out)
Craft 'Huge-Count-1' 4000000000 1000
$t0 = Get-Date; $env:SK_PASSWORD = 'Huge-Count-1'; $r = Run $sk @('password', 'check') $null 120; Remove-Item Env:SK_PASSWORD; $secs = ((Get-Date) - $t0).TotalSeconds
Result 'sec16 B2: a crafted file with 4 billion rounds is refused at once (no hang)' ($r.code -eq 20 -and $secs -lt 15) ("{0:N1}s exit $($r.code)" -f $secs)
Copy-Item $bak $pdA -Force; Remove-Item $bak -Force -ErrorAction SilentlyContinue
$r = Run $sk @('password', 'clear', '--password', 'Shop-opens-at-9'); Result 'sec16 B3: original password file back (clear with the good password works)' ($r.code -eq 0)

# ---- C. Telegram PIN
$env:SK_TG_TOKEN = '123456789:AAtestTOKENsec16xxxxxxxxxxxx'
$env:SK_TG_PIN = '2468'; $r1 = Run $sk @('telegram', 'set', '--chat', '4242')
$env:SK_TG_PIN = '24681a'; $r2 = Run $sk @('telegram', 'set', '--chat', '4242')
$env:SK_TG_PIN = '246813'; $r3 = Run $sk @('telegram', 'set', '--chat', '4242'); $ts = Run $sk @('telegram', 'status')
Remove-Item Env:SK_TG_PIN, Env:SK_TG_TOKEN -ErrorAction SilentlyContinue
Result 'sec16 C1: Telegram PIN: 4 digits and letters refused, 6 digits accepted' ($r1.code -eq 1 -and $r1.out -match '6 digits' -and $r2.code -eq 1 -and $r3.code -eq 0 -and $ts.out -match 'PIN: set') "codes $($r1.code) $($r2.code) $($r3.code)"
Run $sk @('telegram', 'clear') | Out-Null

# ---- D. GUI
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$gx.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $sec = @(($t -split "`r?`n") | Where-Object { $_ -match 'sec16:' })
    Result "sec16 D: $gx - password hint, 8-character rule, weak warning, 6-digit PIN (English + Arabic)" ($sec.Count -eq 2 -and @($sec | Where-Object { $_ -match '^PASS' }).Count -eq 2) ($sec -join ' | ')
}
