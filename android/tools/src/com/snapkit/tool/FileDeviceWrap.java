// Test stand-in for the Android Keystore: one AES key per generation kept in a separate folder ("the phone's keystore",
// which an app-data backup does not contain). Same behaviour as AndroidDeviceWrap. Developed by Anis Ansari.
package com.snapkit.tool;

import com.snapkit.core.DeviceWrap;
import com.snapkit.core.Seal;
import com.snapkit.core.Sha;
import com.snapkit.core.VaultException;
import java.io.File;

final class FileDeviceWrap implements DeviceWrap {
    final File dir;
    final boolean strong;
    FileDeviceWrap(File dir, boolean strong) { this.dir = dir; this.strong = strong; dir.mkdirs(); }
    public boolean strong() { return strong; }
    private static final byte[] AAD = Sha.ascii("SNAPKIT-DEVWRAP-1");
    public byte[] wrap(long gen, byte[] data) throws VaultException {
        if (!strong) return data.clone();
        File f = new File(dir, "k" + gen);
        byte[] k = FileStore.read(f);
        if (k == null) { k = Seal.random(32); new FileStore(dir).put("k" + gen, k); }
        return Seal.seal(k, AAD, data);
    }
    public byte[] unwrap(long gen, byte[] data) throws VaultException {
        if (!strong) return data.clone();
        byte[] k = FileStore.read(new File(dir, "k" + gen));
        if (k == null) throw new VaultException(VaultException.ROLLBACK, "no key for generation " + gen);
        byte[] p = Seal.open(k, AAD, data);
        if (p == null) throw new VaultException(VaultException.TAMPERED, "changed");
        return p;
    }
    public void forgetBelow(long gen) {
        if (!strong) return;
        File[] l = dir.listFiles();
        if (l == null) return;
        for (File f : l) {
            String n = f.getName();
            if (n.matches("k\\d+")) { long g = Long.parseLong(n.substring(1)); if (g < gen) f.delete(); }
        }
    }
}
