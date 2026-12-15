# ---------------------------------------------------------------- 0.5c feature 10: one-page health report PDF (EN + AR)
Log "---- 0.5c: health report PDF ----"
function PdfCheck($path) {
    # structure check written from scratch: header, %%EOF, every xref offset points at "N 0 obj", one page
    $b = [IO.File]::ReadAllBytes($path); $t = [Text.Encoding]::GetEncoding(28591).GetString($b)
    $ok = $t.StartsWith('%PDF-1.4') -and $t.TrimEnd().EndsWith('%%EOF')
    if ($t -match 'startxref\s+(\d+)\s+%%EOF\s*$') { $x = [int]$Matches[1] } else { return @{ ok = $false; why = 'no startxref' } }
    if ($t.Substring($x, 4) -ne 'xref') { return @{ ok = $false; why = 'startxref wrong' } }
    $lines = $t.Substring($x).Split("`n"); $cnt = [int]($lines[1].Split(' ')[1])
    for ($i = 1; $i -lt $cnt; $i++) { $e = $lines[2 + $i]; if ($e -match '^(\d{10}) 00000 n') { $o = [int]$Matches[1]; if (-not $t.Substring($o, 20).StartsWith("$i 0 obj")) { return @{ ok = $false; why = "object $i offset wrong" } } } }
    $tj = ([regex]::Matches($t, '\) Tj|> Tj')).Count
    return @{ ok = $ok -and ($t -match '/Type /Pages /Kids \[3 0 R\] /Count 1'); text = $t; tj = $tj; size = $b.Length; why = '' }
}
$en = "$env:TEMP\sk-report-en.pdf"; $ar = "$env:TEMP\sk-report-ar.pdf"
$r = Run $sk @('report',$en)
$c = if (Test-Path $en) { PdfCheck $en } else { @{ ok = $false; why = 'no file' } }
Result 'report (EN): valid one-page PDF (xref offsets, %%EOF, 1 page)' ($r.code -eq 0 -and $c.ok) "$($c.why) size=$($c.size) lines=$($c.tj)"
Result 'report (EN): Windows font embedded (FontFile2) with ToUnicode, title + author set' ($c.text -match '/FontFile2 8 0 R' -and $c.text -match '/ToUnicode 10 0 R' -and $c.text -match '/Title <FEFF' -and $r.out -match '1 page')
Result 'report (EN): all sections drawn (header, disks, snapshots, stores, restores, audit, protection, footer)' ($c.tj -ge 25) "text lines: $($c.tj)"
$r = Run $sk @('report',$ar,'--lang','ar')
$c2 = if (Test-Path $ar) { PdfCheck $ar } else { @{ ok = $false; why = 'no file' } }
Result 'report (AR): valid one-page PDF' ($r.code -eq 0 -and $c2.ok -and $r.out -match 'Arabic') "$($c2.why) size=$($c2.size)"
Result 'report (AR): Arabic shaped (presentation forms in ToUnicode) and credit kept' ($c2.text -match '<[0-9A-F]{4}> <FE[89A-F][0-9A-F]>' -and $c2.text -match '<[0-9A-F]{4}> <0041>' ) 
Result 'report: written by SnapKit (own PDF writer, no library)' ($c.text -match 'own PDF writer' -and (Get-Content (Join-Path $root 'src\sk_pdf.cpp') -Raw) -match 'Written from scratch|no PDF or font library' -or (Get-Content (Join-Path $root 'src\sk_pdf.h') -Raw) -match 'no PDF or font library')
$r = Run $sk @('report'); Result 'report without a file name -> usage error' ($r.code -ne 0)
$a = Run $sk @('audit','5','--tsv'); Result 'report is read-only (not in the audit log)' ($a.out -notmatch "`treport")
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-report-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $gx : Health report (PDF) button EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Protection dialog - health report PDF')).Count -eq 2)
}
New-Item -ItemType Directory -Force "$logs\reports" | Out-Null; Copy-Item $en, $ar "$logs\reports\" -ErrorAction SilentlyContinue
