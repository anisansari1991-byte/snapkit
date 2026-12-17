// The three copies of the app state go to three different places: name ending ".a" -> app files, ".b" -> no-backup
// files, ".c" -> private preferences. Written with a temp file + rename (files) or commit() (preferences).
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.ui;

import android.content.Context;
import android.content.SharedPreferences;
import com.snapkit.core.Hex;
import com.snapkit.core.Store;
import com.snapkit.core.VaultException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

final class AndroidStore implements Store {
    private final File a, b;
    private final SharedPreferences c;
    AndroidStore(Context ctx, String kind) {
        a = new File(ctx.getFilesDir(), kind); a.mkdirs();
        b = new File(ctx.getNoBackupFilesDir(), kind); b.mkdirs();
        c = ctx.getSharedPreferences("skstate-" + kind, Context.MODE_PRIVATE);
    }
    private File dir(String name) { return name.endsWith(".b") ? b : a; }
    public byte[] get(String name) {
        if (name.endsWith(".c")) { String s = c.getString(name, null); return s == null ? null : Hex.dec(s); }
        File f = new File(dir(name), name);
        if (!f.isFile()) return null;
        try {
            FileInputStream in = new FileInputStream(f); byte[] d = new byte[(int) f.length()]; int n = 0;
            while (n < d.length) { int k = in.read(d, n, d.length - n); if (k < 0) break; n += k; }
            in.close(); return d;
        } catch (Exception e) { return null; }
    }
    public void put(String name, byte[] value) throws VaultException {
        if (name.endsWith(".c")) { if (!c.edit().putString(name, Hex.enc(value)).commit()) throw new VaultException(VaultException.IO, "cannot save"); return; }
        File t = new File(dir(name), name + ".tmp"), f = new File(dir(name), name);
        try { FileOutputStream o = new FileOutputStream(t); o.write(value); o.getFD().sync(); o.close(); }
        catch (Exception e) { throw new VaultException(VaultException.IO, "cannot save"); }
        if (!t.renameTo(f)) throw new VaultException(VaultException.IO, "cannot save");
    }
    public void delete(String name) {
        if (name.endsWith(".c")) c.edit().remove(name).commit(); else new File(dir(name), name).delete();
    }
}
