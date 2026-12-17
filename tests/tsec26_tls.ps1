# sec fix 26 (audit L9) - network connections:
#  - Windows 8.1 and newer: the engine talks TLS 1.2 / 1.3 only (Telegram, Google Drive, activation / update server);
#    Windows 7 / 8 keep TLS 1.0 / 1.1 as a fallback (TLS 1.2 there needs KB3140245) - not on CI;
#  - the GitHub actions of the CI workflow are pinned to full commit ids (a moved tag cannot change what runs).
# "snapkit tls-check <url>" exists in TEST builds only (prints "HTTP <code>", HTTP 0 = no connection).
# Dot-sourced by run-tests.ps1 (TSEC list). Needs internet (badssl.com test servers + api.github.com).
Log "---- sec fix 26: TLS 1.2 / 1.3 only on Windows 8.1 and newer, actions pinned"
function Tls26($u) { $r = Run $sk @('tls-check', $u) $null 90; $c = if ($r.out -match 'HTTP (\d+)') { [int]$Matches[1] } else { -1 }; return $c }
$g26 = Tls26 'https://api.github.com/'
$t12 = Tls26 'https://tls-v1-2.badssl.com:1012/'
$t10 = Tls26 'https://tls-v1-0.badssl.com:1010/'
$t11 = Tls26 'https://tls-v1-1.badssl.com:1011/'
# does Windows itself still allow TLS 1.0 here? (only to show how strong A3 is - logged, not a condition)
$os10 = 'unknown'
try { $tc = [Net.Sockets.TcpClient]::new('tls-v1-0.badssl.com', 1010); $ss = [Net.Security.SslStream]::new($tc.GetStream(), $false, { $true })
      $ss.AuthenticateAsClient('tls-v1-0.badssl.com', $null, [Security.Authentication.SslProtocols]::Tls, $false); $os10 = "yes ($($ss.SslProtocol))"; $ss.Dispose(); $tc.Dispose() } catch { $os10 = "no ($($_.Exception.GetBaseException().Message))" }
$ver26 = [Environment]::OSVersion.Version
Result 'sec26 A1: a normal TLS 1.2 / 1.3 server works (api.github.com, tls-v1-2.badssl.com)' ($g26 -gt 0 -and $t12 -gt 0) "Windows $ver26; api.github.com HTTP $g26, tls-v1-2 HTTP $t12"
Result 'sec26 A2: a TLS 1.0-only or TLS 1.1-only server is refused (HTTP 0) on Windows 8.1+' ($ver26 -ge [Version]'6.3' -and $t10 -eq 0 -and $t11 -eq 0 -and $t12 -gt 0) "tls-v1-0 HTTP $t10, tls-v1-1 HTTP $t11; Windows itself allows TLS 1.0: $os10"
$wf26 = Get-Content (Join-Path $PSScriptRoot '..\.github\workflows\test.yml')
$uses26 = @($wf26 | Where-Object { $_ -match '^\s*-?\s*uses:\s*(\S+)' } | ForEach-Object { ($_ -replace '^\s*-?\s*uses:\s*', '') -replace '\s.*$', '' })
$bad26 = @($uses26 | Where-Object { $_ -notmatch '@[0-9a-f]{40}$' })
Result 'sec26 B1: every GitHub action in the CI workflow is pinned to a full commit id' ($uses26.Count -ge 5 -and $bad26.Count -eq 0) "$($uses26.Count) uses; not pinned: $($bad26 -join ', ')"
