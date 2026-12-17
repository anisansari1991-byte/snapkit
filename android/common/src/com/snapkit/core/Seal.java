// SnapKit Android tools - AES-256-GCM sealing (12-byte random nonce | ciphertext | 16-byte tag) and random bytes.
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class Seal {
    private Seal() {}
    public static final SecureRandom RND = new SecureRandom();
    public static byte[] random(int n) { byte[] b = new byte[n]; RND.nextBytes(b); return b; }
    public static byte[] seal(byte[] key, byte[] aad, byte[] plain) {
        try {
            byte[] nonce = random(12);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            c.updateAAD(aad);
            byte[] ct = c.doFinal(plain), out = new byte[12 + ct.length];
            System.arraycopy(nonce, 0, out, 0, 12); System.arraycopy(ct, 0, out, 12, ct.length);
            return out;
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    /** null when the key is wrong or the data was changed */
    public static byte[] open(byte[] key, byte[] aad, byte[] sealed) {
        if (sealed == null || sealed.length < 28) return null;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, sealed, 0, 12));
            c.updateAAD(aad);
            return c.doFinal(sealed, 12, sealed.length - 12);
        } catch (Exception e) { return null; }
    }
}
