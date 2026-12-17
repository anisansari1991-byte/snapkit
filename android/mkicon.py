# Writes a simple 192x192 launcher icon (key on a coloured rounded square) as PNG, Python standard library only.
# usage: mkicon.py <out.png> <r,g,b>   Developed by Anis Ansari (anis.ansari1991@gmail.com).
import sys, zlib, struct
out, col = sys.argv[1], tuple(int(x) for x in sys.argv[2].split(','))
S = 192
def inside_round(x, y, r=36):
    cx = min(max(x, r), S - 1 - r); cy = min(max(y, r), S - 1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r
def key(x, y):
    d2 = (x - 64) ** 2 + (y - 96) ** 2
    if 18 ** 2 <= d2 <= 34 ** 2: return True                    # ring
    if 94 <= x <= 160 and 88 <= y <= 104: return True           # stem
    if 130 <= x <= 142 and 104 <= y <= 126: return True         # teeth
    if 150 <= x <= 160 and 104 <= y <= 120: return True
    return False
rows = b''
for y in range(S):
    row = b'\x00'
    for x in range(S):
        if not inside_round(x, y): row += b'\x00\x00\x00\x00'
        elif key(x, y): row += b'\xff\xff\xff\xff'
        else: row += bytes(col) + b'\xff'
    rows += row
def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', S, S, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(rows, 9)) + chunk(b'IEND', b'')
open(out, 'wb').write(png)
