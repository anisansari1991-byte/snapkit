// SnapKit licence formats - the same bytes as src/sk_lic.h (Windows engine + tools/sklicense), so keys made on the phone
// activate in SnapKit. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
//
//   pack  (153): ver=1 | dist u32 | quota u32 | first u32 | last u32 | device[8] | packPub[64] | masterSig[64]
//   key    (85): serial u32 | edition u8 | features u16 | expiryDay u16 (0 = never) | board[8] | disk[4] | packSig[64]
//   licence text: "SK1-" + base32('L' | pack | key)          request code: base32(2 | board[8] | disk[4] | check[2])
//   master signs SHA-256("SNAPKIT-PACK-1" | pack[0..89));  pack key signs SHA-256("SNAPKIT-KEY-1" | SHA-256(pack) | key[0..21))
// New in 0.7 F3 (phone only, SnapKit never reads it): credit pack request from a distributor's phone to Anis's master app
//   "SKPREQ1-" + base32(1 | device[8] | packPub[64] | check[2]), check = SHA-256(first 73 bytes)[0..2)
package com.snapkit.core;

import java.util.Arrays;

public final class Lic {
    private Lic() {}
    public static final int PACK_BODY = 89, PACK_LEN = 153, KEY_BODY = 21, KEY_LEN = 85, LIC_LEN = 1 + PACK_LEN + KEY_LEN, REQ_LEN = 15, PREQ_LEN = 75;
    public static final int ED_HOME = 1, ED_PRO = 2, ED_BUSINESS = 3, F_ALL = 0xFFFF;
    public static final long DAY0_UNIX = 1767225600L;   // 2026-01-01 00:00 UTC

    public static final class Pack {
        public int ver = 1; public long dist, quota, first, last;
        public byte[] device = new byte[8], pub = new byte[64], sig = new byte[64];
        public long credits() { long r = last - first + 1; return Math.max(0, Math.min(quota, r)); }
    }
    public static final class Key {
        public long serial; public int edition = ED_PRO, features = F_ALL, expiry = 0;
        public byte[] board = new byte[8], disk = new byte[4], sig = new byte[64];
    }
    public static final class Request { public byte[] board = new byte[8], disk = new byte[4]; }
    public static final class PackRequest { public byte[] device = new byte[8], pub = new byte[64]; }

    static void put16(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >> 8); }
    static void put32(byte[] b, int o, long v) { for (int i = 0; i < 4; i++) b[o + i] = (byte) (v >> (8 * i)); }
    static int get16(byte[] b, int o) { return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8); }
    static long get32(byte[] b, int o) { long v = 0; for (int i = 3; i >= 0; i--) v = (v << 8) | (b[o + i] & 0xFF); return v; }

    public static byte[] packBytes(Pack k) {
        byte[] o = new byte[PACK_LEN];
        o[0] = (byte) k.ver; put32(o, 1, k.dist); put32(o, 5, k.quota); put32(o, 9, k.first); put32(o, 13, k.last);
        System.arraycopy(k.device, 0, o, 17, 8); System.arraycopy(k.pub, 0, o, 25, 64); System.arraycopy(k.sig, 0, o, 89, 64);
        return o;
    }
    public static Pack packFrom(byte[] in, int off) {
        Pack k = new Pack();
        k.ver = in[off] & 0xFF; k.dist = get32(in, off + 1); k.quota = get32(in, off + 5); k.first = get32(in, off + 9); k.last = get32(in, off + 13);
        k.device = Arrays.copyOfRange(in, off + 17, off + 25); k.pub = Arrays.copyOfRange(in, off + 25, off + 89); k.sig = Arrays.copyOfRange(in, off + 89, off + 153);
        return k;
    }
    public static byte[] keyBytes(Key k) {
        byte[] o = new byte[KEY_LEN];
        put32(o, 0, k.serial); o[4] = (byte) k.edition; put16(o, 5, k.features); put16(o, 7, k.expiry);
        System.arraycopy(k.board, 0, o, 9, 8); System.arraycopy(k.disk, 0, o, 17, 4); System.arraycopy(k.sig, 0, o, 21, 64);
        return o;
    }
    public static Key keyFrom(byte[] in, int off) {
        Key k = new Key();
        k.serial = get32(in, off); k.edition = in[off + 4] & 0xFF; k.features = get16(in, off + 5); k.expiry = get16(in, off + 7);
        k.board = Arrays.copyOfRange(in, off + 9, off + 17); k.disk = Arrays.copyOfRange(in, off + 17, off + 21); k.sig = Arrays.copyOfRange(in, off + 21, off + 85);
        return k;
    }
    public static byte[] packHash(Pack p) {
        return Sha.sha256(Sha.ascii("SNAPKIT-PACK-1"), Arrays.copyOf(packBytes(p), PACK_BODY));
    }
    public static byte[] keyHash(Pack p, Key k) {
        return Sha.sha256(Sha.ascii("SNAPKIT-KEY-1"), Sha.sha256(packBytes(p)), Arrays.copyOf(keyBytes(k), KEY_BODY));
    }
    static String clean(String t) {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < t.length(); i++) { char c = t.charAt(i); if (c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '-') s.append(c); }
        return s.toString();
    }
    private static String strip(String s, String prefix) {
        return s.length() >= prefix.length() && s.substring(0, prefix.length()).equalsIgnoreCase(prefix) ? s.substring(prefix.length()) : s;
    }

    public static String licText(Pack p, Key k) {
        byte[] b = new byte[LIC_LEN]; b[0] = 'L';
        System.arraycopy(packBytes(p), 0, b, 1, PACK_LEN); System.arraycopy(keyBytes(k), 0, b, 1 + PACK_LEN, KEY_LEN);
        return "SK1-" + Base32.group(Base32.enc(b));
    }
    /** {pack, key} or null */
    public static Object[] licParse(String text) {
        String s = clean(text);
        if (s.length() > 3 && s.substring(0, 3).equalsIgnoreCase("SK1")) s = s.substring(3);
        byte[] b = Base32.dec(s);
        if (b == null || b.length != LIC_LEN || b[0] != 'L') return null;
        Pack p = packFrom(b, 1);
        return p.ver == 1 ? new Object[] {p, keyFrom(b, 1 + PACK_LEN)} : null;
    }
    public static String packText(Pack p) { return "SKPACK1-" + Base32.group(Base32.enc(packBytes(p))); }
    public static Pack packParse(String text) {
        byte[] b = Base32.dec(strip(clean(text), "SKPACK1"));
        if (b == null || b.length != PACK_LEN) return null;
        Pack p = packFrom(b, 0);
        return p.ver == 1 ? p : null;
    }
    public static String requestText(Request r) {
        byte[] b = new byte[REQ_LEN]; b[0] = 2;
        System.arraycopy(r.board, 0, b, 1, 8); System.arraycopy(r.disk, 0, b, 9, 4);
        byte[] h = Sha.sha256(Arrays.copyOf(b, 13)); b[13] = h[0]; b[14] = h[1];
        return Base32.group(Base32.enc(b));
    }
    /** request code typed by a customer: 0 ok, 1 not a request code, 2 typo (checksum) */
    public static int requestParse(String text, Request out) {
        byte[] b = Base32.dec(clean(text));
        if (b == null || b.length != REQ_LEN || b[0] != 2) return 1;
        byte[] h = Sha.sha256(Arrays.copyOf(b, 13));
        if (h[0] != b[13] || h[1] != b[14]) return 2;
        System.arraycopy(b, 1, out.board, 0, 8); System.arraycopy(b, 9, out.disk, 0, 4);
        return 0;
    }
    /** canonical form (upper case, grouped) so the same customer code is always recognised */
    public static String requestCanonical(String text) {
        Request r = new Request();
        return requestParse(text, r) == 0 ? requestText(r) : null;
    }
    public static String packRequestText(PackRequest r) {
        byte[] b = new byte[PREQ_LEN]; b[0] = 1;
        System.arraycopy(r.device, 0, b, 1, 8); System.arraycopy(r.pub, 0, b, 9, 64);
        byte[] h = Sha.sha256(Arrays.copyOf(b, 73)); b[73] = h[0]; b[74] = h[1];
        return "SKPREQ1-" + Base32.group(Base32.enc(b));
    }
    /** 0 ok, 1 not a pack request, 2 typo */
    public static int packRequestParse(String text, PackRequest out) {
        byte[] b = Base32.dec(strip(clean(text), "SKPREQ1"));
        if (b == null || b.length != PREQ_LEN || b[0] != 1) return 1;
        byte[] h = Sha.sha256(Arrays.copyOf(b, 73));
        if (h[0] != b[73] || h[1] != b[74]) return 2;
        System.arraycopy(b, 1, out.device, 0, 8); System.arraycopy(b, 9, out.pub, 0, 64);
        return P256.onCurve(out.pub) ? 0 : 1;
    }
    /** days since 2026-01-01 for "YYYY-MM-DD"; 0 = not a date in 2026..2205 (2026-01-01 gives 1, like sklicense) */
    public static int parseDay(String s) {
        s = s.trim();
        if (!s.matches("\\d{4}-\\d{1,2}-\\d{1,2}")) return 0;
        String[] f = s.split("-");
        int y = Integer.parseInt(f[0]), mo = Integer.parseInt(f[1]), d = Integer.parseInt(f[2]);
        if (y < 2026 || mo < 1 || mo > 12 || d < 1 || d > daysIn(y, mo)) return 0;
        long day = daysFromCivil(y, mo, d) - daysFromCivil(2026, 1, 1);
        if (day > 65535) return 0;
        return (int) Math.max(1, day);
    }
    static int daysIn(int y, int m) {
        int[] n = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        boolean leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        return m == 2 && leap ? 29 : n[m - 1];
    }
    static long daysFromCivil(int y, int m, int d) {   // days since 1970-01-01 (proleptic Gregorian)
        y -= m <= 2 ? 1 : 0;
        long era = (y >= 0 ? y : y - 399) / 400, yoe = y - era * 400;
        long doy = (153L * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        return era * 146097 + doe - 719468;
    }
    public static String dayText(int day) {
        if (day == 0) return "never";
        long z = daysFromCivil(2026, 1, 1) + day;   // civil from days
        z += 719468; long era = (z >= 0 ? z : z - 146096) / 146097, doe = z - era * 146097;
        long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        long mp = (5 * doy + 2) / 153, d = doy - (153 * mp + 2) / 5 + 1, m = mp + (mp < 10 ? 3 : -9);
        if (m <= 2) y++;
        return String.format(java.util.Locale.ROOT, "%04d-%02d-%02d", y, m, d);
    }
    public static String editionName(int e) { return e == ED_HOME ? "Home" : e == ED_PRO ? "Pro" : e == ED_BUSINESS ? "Business" : "Custom"; }
}
