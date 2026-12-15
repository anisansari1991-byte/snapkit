#!/bin/sh
# Linux unit test of the PDF writer (CI build job): builds an English and an Arabic page with DejaVu Sans, then checks
# the text with pdftotext (poppler). Developed by Anis Ansari - anis.ansari1991@gmail.com
set -e
cd "$(dirname "$0")"
FONT=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
[ -f "$FONT" ] || { echo "no DejaVu font"; exit 1; }
g++ -std=c++17 -O1 -Wall pdf_unit.cpp ../../src/sk_pdf.cpp -o /tmp/pdf_unit
/tmp/pdf_unit "$FONT" /tmp/sk-en.pdf /tmp/sk-ar.pdf
pdftotext /tmp/sk-en.pdf /tmp/sk-en.txt; pdftotext /tmp/sk-ar.pdf /tmp/sk-ar.txt
grep -q "SnapKit Health Report" /tmp/sk-en.txt
grep -q "anis.ansari1991@gmail.com" /tmp/sk-en.txt
python3 - <<'PY'
import unicodedata
t = unicodedata.normalize('NFKC', open('/tmp/sk-ar.txt', encoding='utf-8').read())
for w in ['\u062a\u0642\u0631\u064a\u0631', '\u0635\u062d\u0629', '\u0627\u0644\u0644\u0642\u0637\u0627\u062a', 'SnapKit', '\u0644\u0627 \u064a\u0648\u062c\u062f']:
    assert w in t, 'missing ' + repr(w) + ' in ' + repr(t)
print('pdftotext Arabic: OK')
PY
pdfinfo /tmp/sk-ar.pdf | grep -q "Pages: *1"
echo "PDF writer unit test: PASS"
