// Test / desktop stand-in for the phone storage: one file per blob in a folder ("phone data").
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.tool;

import com.snapkit.core.Store;
import com.snapkit.core.VaultException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

final class FileStore implements Store {
    final File dir;
    FileStore(File dir) { this.dir = dir; dir.mkdirs(); }
    public byte[] get(String name) { return read(new File(dir, name)); }
    public void put(String name, byte[] value) throws VaultException {
        File t = new File(dir, name + ".tmp"), f = new File(dir, name);
        try { FileOutputStream o = new FileOutputStream(t); o.write(value); o.getFD().sync(); o.close(); }
        catch (Exception e) { throw new VaultException(VaultException.IO, "cannot write " + f); }
        if (!t.renameTo(f)) { f.delete(); if (!t.renameTo(f)) throw new VaultException(VaultException.IO, "cannot write " + f); }
    }
    public void delete(String name) { new File(dir, name).delete(); }
    static byte[] read(File f) {
        if (!f.isFile()) return null;
        try { FileInputStream in = new FileInputStream(f); byte[] b = new byte[(int) f.length()]; int n = 0; while (n < b.length) { int k = in.read(b, n, b.length - n); if (k < 0) break; n += k; } in.close(); return b; }
        catch (Exception e) { return null; }
    }
}
