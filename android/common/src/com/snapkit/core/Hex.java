// SnapKit Android tools - hex helpers. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

public final class Hex {
    private Hex() {}
    private static final char[] H = "0123456789abcdef".toCharArray();
    public static String enc(byte[] b) { return enc(b, 0, b.length); }
    public static String enc(byte[] b, int off, int n) {
        StringBuilder s = new StringBuilder(n * 2);
        for (int i = off; i < off + n; i++) { s.append(H[(b[i] >> 4) & 15]); s.append(H[b[i] & 15]); }
        return s.toString();
    }
    /** null when the text is not hex (spaces and new lines are skipped) */
    public static byte[] dec(String s) {
        StringBuilder t = new StringBuilder();
        for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (c != ' ' && c != '\n' && c != '\r' && c != '\t') t.append(c); }
        if (t.length() % 2 != 0) return null;
        byte[] out = new byte[t.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(t.charAt(2 * i), 16), lo = Character.digit(t.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
