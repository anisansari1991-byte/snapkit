// Android Keystore lock for the saved state (Android 6 and newer): one AES-256-GCM key per saved generation, made inside
// the phone's key store (hardware backed where the phone has it); the key of the previous generation is deleted after
// each save. Files copied to another phone, or put back from an older backup, cannot be opened any more.
// Android 5 / 5.1 have no Keystore AES keys: the state is then protected by the PIN only (weaker, shown in the app).
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.ui;

import android.os.Build;
import com.snapkit.core.DeviceWrap;
import com.snapkit.core.VaultException;

final class AndroidDeviceWrap implements DeviceWrap {
    private final String prefix;
    AndroidDeviceWrap(String kind) { prefix = "snapkit-" + kind + "-"; }
    public boolean strong() { return Build.VERSION.SDK_INT >= 23; }
    public byte[] wrap(long gen, byte[] data) throws VaultException {
        if (!strong()) return data.clone();
        try { return Ks.wrap(prefix + gen, data); }
        catch (Exception e) { throw new VaultException(VaultException.IO, "key store: " + e); }
    }
    public byte[] unwrap(long gen, byte[] data) throws VaultException {
        if (!strong()) return data.clone();
        return Ks.unwrap(prefix + gen, data);
    }
    public void forgetBelow(long gen) {
        if (!strong()) return;
        try { Ks.forgetBelow(prefix, gen); } catch (Exception ignored) {}
    }

    /** Android 6+ only (kept in its own class so older phones never load these classes) */
    static final class Ks {
        static java.security.KeyStore ks() throws Exception { java.security.KeyStore k = java.security.KeyStore.getInstance("AndroidKeyStore"); k.load(null); return k; }
        static byte[] wrap(String alias, byte[] data) throws Exception {
            java.security.KeyStore k = ks();
            if (!k.containsAlias(alias)) {
                javax.crypto.KeyGenerator g = javax.crypto.KeyGenerator.getInstance(android.security.keystore.KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                g.init(new android.security.keystore.KeyGenParameterSpec.Builder(alias,
                        android.security.keystore.KeyProperties.PURPOSE_ENCRYPT | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256).build());
                g.generateKey();
            }
            javax.crypto.SecretKey key = (javax.crypto.SecretKey) k.getKey(alias, null);
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, key);
            byte[] iv = c.getIV(), ct = c.doFinal(data), out = new byte[1 + iv.length + ct.length];
            out[0] = (byte) iv.length; System.arraycopy(iv, 0, out, 1, iv.length); System.arraycopy(ct, 0, out, 1 + iv.length, ct.length);
            return out;
        }
        static byte[] unwrap(String alias, byte[] data) throws VaultException {
            java.security.KeyStore k;
            javax.crypto.SecretKey key;
            try { k = ks(); if (!k.containsAlias(alias)) throw new VaultException(VaultException.ROLLBACK, "no key"); key = (javax.crypto.SecretKey) k.getKey(alias, null); }
            catch (VaultException e) { throw e; }
            catch (Exception e) { throw new VaultException(VaultException.IO, "key store: " + e); }
            int n = data.length > 0 ? data[0] & 0xFF : 0;
            if (n < 12 || n > 16 || data.length < 1 + n + 16) throw new VaultException(VaultException.TAMPERED, "changed");
            try {
                javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                c.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, data, 1, n));
                return c.doFinal(data, 1 + n, data.length - 1 - n);
            } catch (Exception e) { throw new VaultException(VaultException.TAMPERED, "changed"); }
        }
        static void forgetBelow(String prefix, long gen) throws Exception {
            java.security.KeyStore k = ks();
            java.util.ArrayList<String> del = new java.util.ArrayList<String>();
            for (java.util.Enumeration<String> e = k.aliases(); e.hasMoreElements(); ) {
                String a = e.nextElement();
                if (!a.startsWith(prefix)) continue;
                try { if (Long.parseLong(a.substring(prefix.length())) < gen) del.add(a); } catch (NumberFormatException ignored) {}
            }
            for (String a : del) k.deleteEntry(a);
        }
    }
}
