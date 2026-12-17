// SnapKit Android tools - base32 exactly like src/sk_crypto.cpp (RFC 4648 A-Z 2-7, no padding; decode ignores '-' and
// spaces, is case-insensitive and reads 0 as O, 1 as I, 8 as B). Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.core;

import java.io.ByteArrayOutputStream;

public final class Base32 {
    private Base32() {}
    private static final String B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    public static String enc(byte[] p) {
        StringBuilder s = new StringBuilder(); int acc = 0, bits = 0;
        for (byte x : p) {
            acc = (acc << 8) | (x & 0xFF); bits += 8;
            while (bits >= 5) { s.append(B32.charAt((acc >> (bits - 5)) & 31)); bits -= 5; }
            acc &= 0xFFFF;
        }
        if (bits > 0) s.append(B32.charAt((acc << (5 - bits)) & 31));
        return s.toString();
    }
    /** null when a character is not base32 */
    public static byte[] dec(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(); int acc = 0, bits = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            if (c >= 'a' && c <= 'z') c = (char) (c - 32);
            if (c == '0') c = 'O'; else if (c == '1') c = 'I'; else if (c == '8') c = 'B';
            int v;
            if (c >= 'A' && c <= 'Z') v = c - 'A'; else if (c >= '2' && c <= '7') v = c - '2' + 26; else return null;
            acc = ((acc << 5) | v) & 0xFFFF; bits += 5;
            if (bits >= 8) { out.write((acc >> (bits - 8)) & 0xFF); bits -= 8; }
        }
        return out.toByteArray();
    }
    public static String group(String s) {
        StringBuilder r = new StringBuilder();
        for (int i = 0; i < s.length(); i++) { if (i > 0 && i % 5 == 0) r.append('-'); r.append(s.charAt(i)); }
        return r.toString();
    }
}
