// skcore-cli - runs the SAME licence code as the two Android apps on a desktop Java (CI cross-check against the Windows
// engine, and the Linux self-test). Never shipped. A "phone" is a folder: data/ (app files), keystore/ (Keystore stand-in),
// androidid (the phone's ANDROID_ID), weak (present = Android 5 style phone without Keystore).
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.tool;

import com.snapkit.core.*;
import java.io.File;
import java.io.FileOutputStream;

public final class Cli {
    static String[] a;
    static String opt(String n, String def) { for (int i = 0; i + 1 < a.length; i++) if (a[i].equals(n)) return a[i + 1]; return def; }
    static boolean flag(String n) { for (String x : a) if (x.equals(n)) return true; return false; }
    static String text(String v) {   // "@file" reads the value from a file
        if (v != null && v.startsWith("@")) { byte[] b = FileStore.read(new File(v.substring(1))); return b == null ? "" : new String(b).trim(); }
        return v;
    }
    static int edition() { String e = opt("--edition", "pro"); return e.equals("home") ? Lic.ED_HOME : e.equals("business") ? Lic.ED_BUSINESS : Lic.ED_PRO; }
    static int expiry() throws VaultException {
        String e = opt("--expires", "");
        if (e.isEmpty()) return 0;
        int d = Lic.parseDay(e);
        if (d == 0) throw new VaultException(VaultException.BAD_INPUT, "--expires needs YYYY-MM-DD (2026 or later)");
        return d;
    }
    static Vault vault(File phone, String kind) {
        boolean weak = new File(phone, "weak").exists();
        return new Vault(new FileStore(new File(phone, "data")), new FileDeviceWrap(new File(phone, "keystore"), !weak), kind);
    }
    static String androidId(File phone) { byte[] b = FileStore.read(new File(phone, "androidid")); return b == null ? "" : new String(b).trim(); }
    static void write(File f, String s) throws Exception { f.getParentFile().mkdirs(); FileOutputStream o = new FileOutputStream(f); o.write(s.getBytes("UTF-8")); o.close(); }
    static long now() { return System.currentTimeMillis() / 1000; }

    public static void main(String[] args) {
        a = args;
        if (a.length == 0) { System.err.println("usage: skcore-cli selftest | master-* | dist-* | genkey (see Cli.java)"); System.exit(1); }
        try { System.exit(run(a[0])); }
        catch (VaultException e) { System.out.println("ERROR " + e.code + ": " + e.detail); System.exit(e.code); }
        catch (Exception e) { System.out.println("ERROR 1: " + e); System.exit(1); }
    }
    static int run(String cmd) throws Exception {
        if (cmd.equals("selftest")) return SelfTest.run();
        if (cmd.equals("genkey")) {
            byte[] p = P256.generate(Seal.RND);
            write(new File(a[1]), MasterCore.KEY_MAGIC + "\n" + Hex.enc(p, 0, 32) + "\n" + Hex.enc(p, 32, 32) + "\n" + Hex.enc(p, 64, 32) + "\n");
            System.out.println("PUBLIC KEY: " + Hex.enc(p, 0, 64));
            return 0;
        }
        if (cmd.equals("build-info")) { System.out.println("master " + BuildInfo.MASTER_PUB_HEX + " test " + BuildInfo.TEST + " version " + BuildInfo.VERSION); return 0; }
        File phone = new File(opt("--phone", "."));
        String pin = opt("--pin", "");
        if (cmd.startsWith("master-")) {
            Vault v = vault(phone, "master");
            if (cmd.equals("master-setup")) {
                if (flag("--weak")) write(new File(phone, "weak"), "1");
                v = vault(phone, "master");
                v.create(pin);
                MasterCore m = new MasterCore(v, DistCore.deviceId("master-" + androidId(phone)));
                String pub = flag("--new") ? m.createNew() : opt("--import", null) != null ? m.importKeyText(text("@" + opt("--import", "")))
                           : m.restoreBackup(text(opt("--restore", "")), opt("--password", ""));
                System.out.println("PUBLIC KEY: " + pub);
                return 0;
            }
            v.unlock(pin);
            MasterCore m = new MasterCore(v, DistCore.deviceId("master-" + androidId(phone)));
            if (cmd.equals("master-pub")) { System.out.println("PUBLIC KEY: " + m.publicHex()); return 0; }
            if (cmd.equals("master-backup")) { System.out.println(m.backup(opt("--password", ""))); return 0; }
            if (cmd.equals("master-pack")) {
                long first = Long.parseLong(opt("--first", Long.toString(m.suggestFirst())));
                System.out.println(m.makePack(text(opt("--preq", "")), Long.parseLong(opt("--dist", "0")), Long.parseLong(opt("--quota", "0")), first, now()));
                return 0;
            }
            if (cmd.equals("master-key")) {
                Issued x = m.makeKey(text(opt("--request", "")), edition(), expiry(), now());
                System.out.println(x.text); System.out.println("serial " + x.serial + " distributor " + x.dist + (x.reused ? " reused" : ""));
                return 0;
            }
        }
        if (cmd.startsWith("dist-")) {
            if (cmd.equals("dist-setup")) {
                if (flag("--weak")) write(new File(phone, "weak"), "1");
                write(new File(phone, "androidid"), opt("--android-id", "phone"));
                vault(phone, "dist").create(pin);
            }
            Vault v = vault(phone, "dist");
            v.unlock(pin);
            byte[] mpub = Hex.dec(opt("--master-pub", BuildInfo.MASTER_PUB_HEX));
            DistCore d = new DistCore(v, DistCore.deviceId(androidId(phone)), mpub);
            if (v.repaired) System.out.println("NOTE repaired a damaged / older copy");
            if (cmd.equals("dist-setup")) { System.out.println("device " + d.deviceHex()); return 0; }
            if (cmd.equals("dist-request")) { System.out.println(d.creditRequest()); return 0; }
            if (cmd.equals("dist-import")) { Lic.Pack p = d.importPack(text(opt("--pack", ""))); System.out.println("added " + p.credits() + " keys, serials " + p.first + "-" + p.last + ", distributor " + p.dist); return 0; }
            if (cmd.equals("dist-status")) { System.out.println("credits " + d.creditsLeft() + " of " + d.creditsTotal() + " distributor " + d.distributor() + " generation " + v.generation()); return 0; }
            if (cmd.equals("dist-key")) {
                Issued x = d.makeKey(text(opt("--request", "")), edition(), expiry(), now());
                System.out.println(x.text); System.out.println("serial " + x.serial + " distributor " + x.dist + (x.reused ? " reused" : "") + " left " + d.creditsLeft());
                return 0;
            }
        }
        System.out.println("unknown command " + cmd);
        return 1;
    }
}
