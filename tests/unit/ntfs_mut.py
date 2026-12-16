#!/usr/bin/env python3
# sec fix 8 (H7): makes crafted NTFS images from tests/fixtures/ntfs/base.img (raw, not gzip) for the reader tests.
# Used by the Linux harness (tests/unit/ntfs_test.sh) and the Windows test (tests/tsec8_ntfs.ps1).
# Developed by Anis Ansari - anis.ansari1991@gmail.com
#   ntfs_mut.py list                         case names, one per line: "<name> <expect>"  expect = openfail | walk
#   ntfs_mut.py make <base.img> <out> <case> one crafted image
#   ntfs_mut.py fuzz <base.img> <out> <seed> random byte changes inside the MFT records (Linux harness only)
# openfail = the volume must be refused as damaged / crafted; walk = it may open, but every bad record / file is refused
# on its own (a read error or a skipped entry) - never a crash, never a huge allocation, never an endless loop.
import random, struct, sys

def load(p): return bytearray(open(p, 'rb').read())

class Img:
    def __init__(self, d):
        self.d = d
        self.bps = struct.unpack_from('<H', d, 11)[0]; self.bpc = self.bps * d[13]
        self.mft = struct.unpack_from('<Q', d, 0x30)[0] * self.bpc
        cpr = struct.unpack('b', bytes([d[0x40]]))[0]
        self.rs = cpr * self.bpc if cpr > 0 else 1 << (-cpr)
    def unfix(self, off):
        d = self.d; uo, uc = struct.unpack_from('<HH', d, off + 4)
        for i in range(1, uc):
            e = off + i * 512 - 2; d[e:e + 2] = d[off + uo + i * 2: off + uo + i * 2 + 2]
    def refix(self, off):
        d = self.d; uo, uc = struct.unpack_from('<HH', d, off + 4); usn = bytes(d[off + uo: off + uo + 2])
        for i in range(1, uc):
            e = off + i * 512 - 2; d[off + uo + i * 2: off + uo + i * 2 + 2] = d[e:e + 2]; d[e:e + 2] = usn
    def recoff(self, r): return self.mft + r * self.rs
    def attrs(self, off):
        d = self.d; a = off + struct.unpack_from('<H', d, off + 0x14)[0]; out = []
        while a + 8 <= off + self.rs and struct.unpack_from('<I', d, a)[0] != 0xFFFFFFFF:
            t, ln = struct.unpack_from('<II', d, a)
            if ln < 16: break
            out.append((t, a, ln)); a += ln
        return out
    def find(self, name):        # record number whose $FILE_NAME is name (fixups undone while looking)
        for r in range(4096):
            off = self.recoff(r)
            if off + self.rs > len(self.d): break
            if self.d[off:off + 4] != b'FILE': continue
            self.unfix(off)
            hit = False
            for t, a, ln in self.attrs(off):
                if t == 0x30:
                    v = a + struct.unpack_from('<H', self.d, a + 0x14)[0]; nl = self.d[v + 0x40]
                    if self.d[v + 0x42: v + 0x42 + nl * 2].decode('utf-16le', 'replace') == name: hit = True
            self.refix(off)
            if hit: return r
        raise SystemExit('record not found: ' + name)
    def edit(self, r, fn):       # fn(off) changes record r with its fixups undone
        off = self.recoff(r); self.unfix(off); fn(off); self.refix(off)
    def attr(self, off, typ, nth=0):
        n = 0
        for t, a, ln in self.attrs(off):
            if t == typ:
                if n == nth: return a, ln
                n += 1
        raise SystemExit('attribute %x not found' % typ)

def p16(d, o, v): struct.pack_into('<H', d, o, v & 0xFFFF)
def p32(d, o, v): struct.pack_into('<I', d, o, v & 0xFFFFFFFF)
def p64(d, o, v): struct.pack_into('<Q', d, o, v & 0xFFFFFFFFFFFFFFFF)

def runlist(im, off, typ=0x80):
    a, ln = im.attr(off, typ); assert im.d[a + 8], 'not non-resident'
    return a, ln, a + struct.unpack_from('<H', im.d, a + 0x20)[0]

def setrun(im, off, b):       # replace the runlist of the first non-resident $DATA with bytes b (zero padded)
    a, ln, rl = runlist(im, off)
    assert rl + len(b) <= a + ln, 'runlist does not fit'
    for i in range(rl, a + ln): im.d[i] = 0
    im.d[rl:rl + len(b)] = bytes(b)

def case(im, name):
    d = im.d
    BIG = 'Reports'; FILE_BIG = 'big.bin'; FILE_RES = 'hello.txt'
    if name == 'bs_spc_shift':   d[0x0D] = 0x81; return                    # 1 << 127 (old undefined shift)
    if name == 'bs_spc_zero':    d[0x0D] = 0; return
    if name == 'bs_cpr_shift':   d[0x40] = 0x80; return                    # 1 << 128
    if name == 'bs_cpr_zero':    d[0x40] = 0; return
    if name == 'bs_bps_odd':     p16(d, 0x0B, 3); return
    if name == 'bs_bps_huge':    p16(d, 0x0B, 0x8000); return
    if name == 'bs_mftlcn_huge': p64(d, 0x30, 1 << 60); return
    if name == 'bs_mftlcn_end':  p64(d, 0x30, struct.unpack_from('<Q', d, 0x28)[0] // d[13] + 5); return
    if name == 'bs_totsec_zero': p64(d, 0x28, 0); return
    if name == 'bs_totsec_huge': p64(d, 0x28, (1 << 64) - 1); return
    if name == 'mft0_size_huge':
        im.edit(0, lambda o: p64(d, im.attr(o, 0x80)[0] + 0x30, 1 << 62)); return
    if name == 'mft0_run_huge':   im.edit(0, lambda o: setrun(im, o, [0x15, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04])); return   # 2^40 clusters
    if name == 'mft0_run_lcn_out': im.edit(0, lambda o: setrun(im, o, [0x41, 0x27, 0xFF, 0xFF, 0xFF, 0x7F])); return          # lcn 2^31
    if name == 'mft0_runoff_bad':
        im.edit(0, lambda o: p16(d, im.attr(o, 0x80)[0] + 0x20, 0xFFF0)); return
    if name == 'mft0_attr_wrap':                                            # off + len wraps a 32-bit sum
        im.edit(0, lambda o: p32(d, im.attrs(o)[0][1] + 4, 0xFFFFFFF8)); return
    if name == 'mft0_fixup_count':
        o = im.recoff(0); p16(d, o + 6, 0x7FFF); return
    if name == 'mft0_fixup_off':
        o = im.recoff(0); p16(d, o + 4, 1000); return
    if name == 'mft0_fixup_mismatch':
        o = im.recoff(0); d[o + 510] ^= 0xFF; return
    if name == 'mft0_used_huge':
        im.edit(0, lambda o: p32(d, o + 0x18, 0xFFFFFFFF)); return
    if name == 'mft0_ao_bad':
        im.edit(0, lambda o: p16(d, o + 0x14, 0xFFF8)); return
    if name == 'truncated':
        del d[im.mft + 8 * im.rs:]; return
    # ---- one file record (the volume opens; that file / folder is refused on its own)
    r_big = im.find(FILE_BIG); r_res = im.find(FILE_RES); r_rep = im.find(BIG)
    if name == 'rec_attr_wrap':     im.edit(r_big, lambda o: p32(d, im.attrs(o)[0][1] + 4, 0xFFFFFFF8)); return
    if name == 'rec_attr_len_zero': im.edit(r_big, lambda o: p32(d, im.attrs(o)[0][1] + 4, 0)); return
    if name == 'rec_attr_len_odd':  im.edit(r_big, lambda o: p32(d, im.attrs(o)[1][1] + 4, im.attrs(o)[1][2] + 3)); return
    if name == 'rec_used_huge':     im.edit(r_big, lambda o: p32(d, o + 0x18, 0x7FFFFFFF)); return
    if name == 'rec_ao_bad':        im.edit(r_big, lambda o: p16(d, o + 0x14, 0x3FF)); return
    if name == 'rec_fixup_count':   o = im.recoff(r_big); p16(d, o + 6, 0xFFFF); return
    if name == 'fn_vl_huge':        im.edit(r_big, lambda o: p32(d, im.attr(o, 0x30)[0] + 0x10, 0xFFFFFFF0)); return   # audit :162
    if name == 'fn_vo_huge':        im.edit(r_big, lambda o: p16(d, im.attr(o, 0x30)[0] + 0x14, 0xFFFF)); return
    if name == 'fn_nl_over':
        def f(o):
            a, ln = im.attr(o, 0x30); v = a + struct.unpack_from('<H', d, a + 0x14)[0]; d[v + 0x40] = 255
        im.edit(r_big, f); return
    if name == 'si_vo_huge':        im.edit(r_big, lambda o: p16(d, im.attr(o, 0x10)[0] + 0x14, 0xFFF0)); return
    if name == 'data_res_vl_huge':  im.edit(r_res, lambda o: p32(d, im.attr(o, 0x80)[0] + 0x10, 0xFFFFFF00)); return   # audit :230
    if name == 'data_res_vo_huge':  im.edit(r_res, lambda o: p16(d, im.attr(o, 0x80)[0] + 0x14, 0xFFF0)); return
    if name == 'data_nonres_short':                                         # non-resident flag on a 0x18-byte attribute
        def f(o):
            a, ln = im.attr(o, 0x80); d[a + 8] = 1
        im.edit(r_res, f); return
    if name == 'data_size_huge':
        def f(o):
            a, ln = im.attr(o, 0x80); p64(d, a + 0x30, 1 << 62); p64(d, a + 0x38, 1 << 62); p64(d, a + 0x28, 1 << 62)
        im.edit(r_big, f); return
    if name == 'data_init_gt_size':
        def f(o):
            a, ln = im.attr(o, 0x80); p64(d, a + 0x38, 1 << 40)
        im.edit(r_big, f); return
    if name == 'data_runoff_bad':   im.edit(r_big, lambda o: p16(d, im.attr(o, 0x80)[0] + 0x20, 0xFFFF)); return
    if name == 'data_runoff_low':   im.edit(r_big, lambda o: p16(d, im.attr(o, 0x80)[0] + 0x20, 0x10)); return
    if name == 'data_run_len_huge': im.edit(r_big, lambda o: setrun(im, o, [0x15, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x10])); return
    if name == 'data_run_len_zero': im.edit(r_big, lambda o: setrun(im, o, [0x21, 0x00, 0x69, 0x01])); return
    if name == 'data_run_lcn_out':  im.edit(r_big, lambda o: setrun(im, o, [0x41, 0x4A, 0xFF, 0xFF, 0xFF, 0x7F])); return
    if name == 'data_run_lcn_neg':  im.edit(r_big, lambda o: setrun(im, o, [0x21, 0x4A, 0x00, 0x80])); return
    if name == 'data_run_two_neg':  im.edit(r_big, lambda o: setrun(im, o, [0x11, 0x10, 0x20, 0x11, 0x10, 0xC0])); return   # 2nd run lcn -32
    if name == 'data_run_hdr_bad':                                          # 9-byte length field
        def f(o):
            a, ln, rl = runlist(im, o); d[rl] = 0x19
        im.edit(r_big, f); return
    if name == 'data_run_overflow_vcn':                                     # starting vcn near 2^64
        im.edit(r_big, lambda o: p64(d, im.attr(o, 0x80)[0] + 0x10, (1 << 64) - 2)); return
    if name == 'data_run_noend':                                            # runlist with no terminator up to the end
        def f(o):
            a, ln, rl = runlist(im, o)
            for i in range(rl, a + ln): d[i] = 0x11
        im.edit(r_big, f); return
    if name == 'dir_self_parent':                                           # folder "Reports" is its own parent
        def f(o):
            a, ln = im.attr(o, 0x30); v = a + struct.unpack_from('<H', d, a + 0x14)[0]
            p64(d, v, (struct.unpack_from('<Q', d, v)[0] & ~0xFFFFFFFFFFFF) | r_rep)
        im.edit(r_rep, f); return
    if name == 'dir_loop':                                                  # Documents' parent = Reports (its own child)
        r_doc = im.find('Documents')
        def f(o):
            a, ln = im.attr(o, 0x30); v = a + struct.unpack_from('<H', d, a + 0x14)[0]
            p64(d, v, r_rep)
        im.edit(r_doc, f); return
    if name in ('dir_link_self', 'dir_link_cycle'):                         # a folder gets a 2nd name (its $SECURITY_DESCRIPTOR
        tgt = r_rep if name == 'dir_link_self' else im.find('Documents')     # retyped as $FILE_NAME): parent = itself / its child
        def f(o):
            a, ln = im.attr(o, 0x50); vo = struct.unpack_from('<H', d, a + 0x14)[0]
            assert ln - vo >= 0x48
            p32(d, a, 0x30); p32(d, a + 0x10, 0x48); v = a + vo
            for i in range(0x48): d[v + i] = 0
            p64(d, v, r_rep); d[v + 0x40] = 3; d[v + 0x41] = 1; d[v + 0x42: v + 0x48] = 'zzz'.encode('utf-16le')
        im.edit(tgt, f); return
    if name == 'fn_vo_vl_wrap':                                             # vo + vl wraps 32 bits (audit :162, 64 KiB over-read)
        def f(o):
            a, ln = im.attr(o, 0x30); p16(d, a + 0x14, 0xFF00); p32(d, a + 0x10, 0x100000000 - 0xFF00 + 0x20)
        im.edit(r_big, f); return
    if name == 'data_res_wrap':                                             # vo + vl wraps (audit :230, gigabytes read)
        def f(o):
            a, ln = im.attr(o, 0x80); vo = struct.unpack_from('<H', d, a + 0x14)[0]; p32(d, a + 0x10, 0x100000000 - vo + 8)
        im.edit(r_res, f); return
    if name == 'dir_reparent':                                              # folder "Reports" moved under the root
        def f(o):
            a, ln = im.attr(o, 0x30); v = a + struct.unpack_from('<H', d, a + 0x14)[0]
            p64(d, v, 5)
        im.edit(r_rep, f); return
    if name == 'ext_base_self':     im.edit(r_big, lambda o: p64(d, o + 0x20, r_big)); return
    if name == 'ext_base_huge':     im.edit(r_big, lambda o: p64(d, o + 0x20, 0xFFFFFFFFFFFF)); return
    if name == 'ext_base_root':     im.edit(r_big, lambda o: p64(d, o + 0x20, 5)); return
    raise SystemExit('unknown case ' + name)

CASES = [
    ('bs_spc_shift', 'openfail'), ('bs_spc_zero', 'openfail'), ('bs_cpr_shift', 'openfail'), ('bs_cpr_zero', 'openfail'),
    ('bs_bps_odd', 'openfail'), ('bs_bps_huge', 'openfail'), ('bs_mftlcn_huge', 'openfail'), ('bs_mftlcn_end', 'openfail'),
    ('bs_totsec_zero', 'openfail'), ('bs_totsec_huge', 'openfail'),
    ('mft0_size_huge', 'openfail'), ('mft0_run_huge', 'openfail'), ('mft0_run_lcn_out', 'openfail'), ('mft0_runoff_bad', 'openfail'),
    ('mft0_attr_wrap', 'openfail'), ('mft0_fixup_count', 'openfail'), ('mft0_fixup_off', 'openfail'), ('mft0_fixup_mismatch', 'openfail'),
    ('mft0_used_huge', 'walk'), ('mft0_ao_bad', 'openfail'), ('truncated', 'openfail'),
    ('rec_attr_wrap', 'walk'), ('rec_attr_len_zero', 'walk'), ('rec_attr_len_odd', 'walk'), ('rec_used_huge', 'walk'), ('rec_ao_bad', 'walk'),
    ('rec_fixup_count', 'walk'), ('fn_vl_huge', 'walk'), ('fn_vo_huge', 'walk'), ('fn_nl_over', 'walk'), ('si_vo_huge', 'walk'),
    ('data_res_vl_huge', 'walk'), ('data_res_vo_huge', 'walk'), ('data_nonres_short', 'walk'), ('data_size_huge', 'walk'),
    ('data_init_gt_size', 'walk'), ('data_runoff_bad', 'walk'), ('data_runoff_low', 'walk'), ('data_run_len_huge', 'walk'),
    ('data_run_len_zero', 'walk'), ('data_run_lcn_out', 'walk'), ('data_run_lcn_neg', 'walk'), ('data_run_two_neg', 'walk'), ('data_run_hdr_bad', 'walk'),
    ('data_run_overflow_vcn', 'walk'), ('data_run_noend', 'walk'),
    ('dir_self_parent', 'walk'), ('dir_link_self', 'walk'), ('dir_link_cycle', 'walk'), ('fn_vo_vl_wrap', 'walk'), ('data_res_wrap', 'walk'), ('dir_loop', 'walk'), ('dir_reparent', 'walk'),
    ('ext_base_self', 'walk'), ('ext_base_huge', 'walk'), ('ext_base_root', 'walk'),
]

def main():
    a = sys.argv[1:]
    if a and a[0] == 'list':
        for n, e in CASES: print(n, e)
        return
    if len(a) == 4 and a[0] == 'make':
        im = Img(load(a[1])); case(im, a[3]); open(a[2], 'wb').write(im.d); return
    if len(a) == 4 and a[0] == 'fuzz':
        im = Img(load(a[1])); rnd = random.Random(int(a[3]))
        lo, hi = im.mft, min(len(im.d), im.mft + 128 * im.rs)
        for _ in range(rnd.randint(1, 40)):
            o = rnd.randrange(lo, hi)
            im.d[o] = rnd.choice([0, 0xFF, 0x7F, 0x80, rnd.randrange(256)])
        open(a[2], 'wb').write(im.d); return
    raise SystemExit('usage: ntfs_mut.py list | make <base> <out> <case> | fuzz <base> <out> <seed>')

if __name__ == '__main__':
    main()
