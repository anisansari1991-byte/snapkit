# sec fix 17 (audit M6) - vendor reset codes cannot be replayed: the request nonce is bound to the current password
# state (+ change counter + day + a secret kept in reset.req), valid 7 days, and used requests are remembered.
# Dot-sourced by run-tests.ps1 (TSEC list). Uses the TEST reset key (tests/keys) with skreset.exe from this build.
Log "---- sec fix 17: reset codes bound to the password state, 7-day expiry, used list"
$pd17 = Join-Path $env:ProgramData 'SnapKit'; $req = "$pd17\reset.req"; $auth = "$pd17\auth.dat"
$skr17 = Join-Path $bin 'skreset.exe'; $key17 = Join-Path $root 'tests\keys\test-reset-private.txt'
$t17 = "$env:TEMP\sk-sec17"; Remove-Item $t17 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $t17 | Out-Null
Remove-Item Env:SK_PASSWORD, Env:SK_NEW_PASSWORD -ErrorAction SilentlyContinue
function NewCode17 {
    $r = Run $sk @('reset-request'); $rc = ''; foreach ($l in ($r.out -split "`n")) { if ($l -match '^Request code:\s*(\S+)') { $rc = $Matches[1] } }
    $s = Run $skr17 @('sign', $rc, '--key', $key17); $code = ''; foreach ($l in ($s.out -split "`n")) { if ($l -match '^Reset code:\s*(\S+)') { $code = $Matches[1] } }
    return @{ req = $rc; code = $code; out = $r.out }
}
function PwOk17($pw) { $env:SK_PASSWORD = $pw; $r = Run $sk @('password', 'check'); Remove-Item Env:SK_PASSWORD; return $r.code -eq 0 }
$okSet = (Run $sk @('password', 'set', '--new', 'Reset-Test-1')).code -eq 0

# ---- A. normal reset, then replaying the old request + code
$c1 = NewCode17
Result 'sec17 A1: reset request (19-byte code as before) + vendor tool signs it; the PC keeps a 31-byte reset.req' ($okSet -and $c1.code -and (Get-Item $req -ErrorAction SilentlyContinue).Length -eq 31 -and $c1.out -match '7 days') "req=$($c1.req)"
Copy-Item $req "$t17\req1" -Force
$r = Run $sk @('reset-apply', $c1.code, '--new', 'Reset-Test-2')
Result 'sec17 A2: the reset code works once (new password set)' ($r.code -eq 0 -and (PwOk17 'Reset-Test-2')) ($r.out)
Copy-Item "$t17\req1" $req -Force
$r = Run $sk @('reset-apply', $c1.code, '--new', 'Reset-Test-X')
Result 'sec17 A3: the old reset.req written back + the old code: refused (22), the password is unchanged' ($r.code -eq 22 -and $r.out -match 'older request' -and (PwOk17 'Reset-Test-2')) ($r.out)

# ---- B. same password state forced back (auth.dat + reset.req restored): the used list still refuses the code
$c2 = NewCode17
Copy-Item $req "$t17\req2" -Force; Copy-Item $auth "$t17\auth2" -Force
$r = Run $sk @('reset-apply', $c2.code, '--new', 'Reset-Test-3')
$ok3 = $r.code -eq 0 -and (PwOk17 'Reset-Test-3')
Copy-Item "$t17\auth2" $auth -Force; Copy-Item "$t17\req2" $req -Force
$r = Run $sk @('reset-apply', $c2.code, '--new', 'Reset-Test-Y')
Result 'sec17 B1: even with the old password file put back, a used reset code is refused (22, already used)' ($ok3 -and $r.code -eq 22 -and $r.out -match 'already used') ($r.out)
$used = if (Test-Path "$pd17\reset.used") { @(Get-Content "$pd17\reset.used").Count } else { 0 }
Result 'sec17 B2: used requests are remembered (reset.used)' ($used -ge 2) "$used entries"
Run $sk @('password', 'set', '--new', 'Reset-Test-4', '--password', 'Reset-Test-2') | Out-Null   # the restored auth.dat has Reset-Test-2
$pwNow = if (PwOk17 'Reset-Test-4') { 'Reset-Test-4' } elseif (PwOk17 'Reset-Test-2') { 'Reset-Test-2' } else { 'Reset-Test-3' }
Log "  current password: $pwNow"

# ---- C. a password change after the request kills the request
$c3 = NewCode17
$r = Run $sk @('password', 'set', '--new', 'Reset-Test-5', '--password', $pwNow)
$r2 = Run $sk @('reset-apply', $c3.code, '--new', 'Reset-Test-Z')
Result 'sec17 C1: request made, then the password changed: the code no longer works (22)' ($r.code -eq 0 -and $r2.code -eq 22 -and $r2.out -match 'older request' -and (PwOk17 'Reset-Test-5')) ($r2.out)

# ---- D. older request file format, expiry
Set-Content $req -Value ([byte[]](1..19)) -AsByteStream
$r = Run $sk @('reset-apply', $c3.code, '--new', 'Reset-Test-Q')
Result 'sec17 D1: a reset.req in the old 19-byte form is refused (make a new request)' ($r.code -eq 22 -and $r.out -match 'reset-request') ($r.out)
$c4 = NewCode17
$clockMoved = $false
try {
    Set-Date -Date (Get-Date).AddDays(8) | Out-Null; $clockMoved = $true
    $r = Run $sk @('reset-apply', $c4.code, '--new', 'Reset-Test-E')
} finally { if ($clockMoved) { Set-Date -Date (Get-Date).AddDays(-8) | Out-Null } }
Result 'sec17 D2: a request older than 7 days is refused (clock moved 8 days for this check)' ($clockMoved -and $r.code -eq 22 -and $r.out -match '7 days' -and (PwOk17 'Reset-Test-5')) ($r.out)
$a = Run $sk @('audit', '40', '--tsv')
Result 'sec17 D3: refused reset codes are in the audit log' (([regex]::Matches($a.out, "`treset-apply`tfail\(22\)`t")).Count -ge 3)
Run $sk @('password', 'clear', '--password', 'Reset-Test-5') | Out-Null
Remove-Item $req, $t17 -Recurse -Force -ErrorAction SilentlyContinue
