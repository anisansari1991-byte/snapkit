// SnapKit Android tools - SHA-256, HMAC-SHA256 and PBKDF2-HMAC-SHA256 (own loop: Android 5 has no PBKDF2WithHmacSHA256).
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class Sha {
    private Sha() {}
    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) d.update(p);
            return d.digest();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static byte[] ascii(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < b.length; i++) b[i] = (byte) s.charAt(i);
        return b;
    }
    public static byte[] utf8(String s) {
        try { return s.getBytes("UTF-8"); } catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static Mac hmac(byte[] key) {
        try { Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(key, "HmacSHA256")); return m; }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static byte[] hmac(byte[] key, byte[]... parts) {
        Mac m = hmac(key);
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }
    /** PBKDF2-HMAC-SHA256, 32-byte output (one block) */
    public static byte[] pbkdf2(byte[] password, byte[] salt, int iter) {
        Mac m = hmac(password);
        m.update(salt); m.update(new byte[] {0, 0, 0, 1});
        byte[] u = m.doFinal(), t = u.clone();
        for (int i = 1; i < iter; i++) {
            u = m.doFinal(u);
            for (int j = 0; j < 32; j++) t[j] ^= u[j];
        }
        return t;
    }
    public static boolean same(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }
}
