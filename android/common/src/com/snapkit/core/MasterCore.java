// SnapKit MASTER app logic (Anis only). Holds the master private key inside the PIN-locked vault and
//   * signs credit packs for distributors (from the distributor phone's SKPREQ1 request: device id + pack public key),
//     keeping a register so two packs never share serials,
//   * makes activation keys itself through its own pack (distributor number 1, serials 1 - 99 999),
//   * exports / restores an encrypted backup of the master key (own password, PBKDF2 + AES-GCM).
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class MasterCore {
    public static final long OWN_DIST = 1, OWN_FIRST = 1, OWN_LAST = 99999, MAX_SERIAL = 0xFFFFFFFFL, MAX_QUOTA = 1000000;
    public static final String KEY_MAGIC = "SKLIC-P256-PRIVATE-V1";
    private final Vault v;
    private final byte[] device;

    public MasterCore(Vault v, byte[] deviceId) { this.v = v; this.device = deviceId.clone(); }
    private Rec r() { return v.rec(); }
    public boolean hasMaster() { return r().get("master") != null; }
    private byte[] priv() throws VaultException {
        byte[] p = Hex.dec(r().get("master", ""));
        if (p == null || p.length != 96) throw new VaultException(VaultException.NOT_SET_UP, "no master key");
        return p;
    }
    private void setMaster(byte[] p) throws VaultException {
        if (hasMaster()) throw new VaultException(VaultException.BAD_INPUT, "a master key is already set");
        if (!P256.validPrivate(p)) throw new VaultException(VaultException.BAD_INPUT, "not a valid master key");
        r().put("master", Hex.enc(p));
        v.save();
    }
    public String createNew() throws VaultException { setMaster(P256.generate(Seal.RND)); return publicHex(); }
    /** text of a key file made by sklicense genkey ("SKLIC-P256-PRIVATE-V1" + hex X, Y, d) */
    public String importKeyText(String text) throws VaultException {
        String t = text.trim();
        if (!t.startsWith(KEY_MAGIC)) throw new VaultException(VaultException.BAD_INPUT, "not a SnapKit licence key file");
        byte[] p = Hex.dec(t.substring(KEY_MAGIC.length()));
        if (p == null || p.length != 96) throw new VaultException(VaultException.BAD_INPUT, "damaged key file");
        setMaster(p); return publicHex();
    }
    public String restoreBackup(String text, String password) throws VaultException { setMaster(openBackup(text, password)); return publicHex(); }
    public String publicHex() throws VaultException { return Hex.enc(priv(), 0, 64); }

    // ---- backup "SKMBAK1-" + base32(1 | salt16 | iter u32 BE | AES-GCM(PBKDF2(password), master 96 bytes))
    static final byte[] BAK_AAD = Sha.ascii("SNAPKIT-MASTER-BACKUP-1");
    public static boolean backupPasswordOk(String pw) { return pw != null && pw.length() >= 10; }
    public String backup(String password) throws VaultException {
        if (!backupPasswordOk(password)) throw new VaultException(VaultException.BAD_INPUT, "backup password needs 10 or more characters");
        byte[] salt = Seal.random(16), k = Sha.pbkdf2(Sha.utf8(password), salt, Vault.PIN_ITER), p = priv();
        byte[] sealed = Seal.seal(k, BAK_AAD, p);
        Arrays.fill(k, (byte) 0); Arrays.fill(p, (byte) 0);
        byte[] b = new byte[1 + 16 + 4 + sealed.length];
        b[0] = 1; System.arraycopy(salt, 0, b, 1, 16); Vault.putInt(b, 17, Vault.PIN_ITER); System.arraycopy(sealed, 0, b, 21, sealed.length);
        return "SKMBAK1-" + Base32.group(Base32.enc(b));
    }
    public static byte[] openBackup(String text, String password) throws VaultException {
        String s = Lic.clean(text);
        if (s.length() > 7 && s.substring(0, 7).equalsIgnoreCase("SKMBAK1")) s = s.substring(7);
        byte[] b = Base32.dec(s);
        if (b == null || b.length != 1 + 16 + 4 + 12 + 96 + 16 || b[0] != 1) throw new VaultException(VaultException.BAD_INPUT, "not a SnapKit master backup");
        int iter = Vault.getInt(b, 17);
        if (iter < 1000 || iter > 10000000) throw new VaultException(VaultException.BAD_INPUT, "damaged backup");
        byte[] k = Sha.pbkdf2(Sha.utf8(password == null ? "" : password), Arrays.copyOfRange(b, 1, 17), iter);
        byte[] p = Seal.open(k, BAK_AAD, Arrays.copyOfRange(b, 21, b.length));
        Arrays.fill(k, (byte) 0);
        if (p == null || !P256.validPrivate(p)) throw new VaultException(VaultException.WRONG_PIN, "wrong backup password");
        return p;
    }

    // ---- credit packs for distributors
    public static final class PackEntry { public long dist, first, last, quota, time; public String preqPub, text; }
    public List<PackEntry> packs() {
        List<PackEntry> l = new ArrayList<PackEntry>();
        long n = r().num("reg.count");
        for (long i = 0; i < n; i++) {
            String[] f = r().get("reg." + i, "").split("\\|");
            if (f.length < 7) continue;
            PackEntry e = new PackEntry();
            try { e.dist = Long.parseLong(f[0]); e.first = Long.parseLong(f[1]); e.last = Long.parseLong(f[2]); e.quota = Long.parseLong(f[3]); e.time = Long.parseLong(f[4]); }
            catch (NumberFormatException x) { continue; }
            e.preqPub = f[5]; e.text = f[6]; l.add(e);
        }
        return l;
    }
    public long suggestFirst() {
        long m = OWN_LAST;
        for (PackEntry e : packs()) m = Math.max(m, e.last);
        return m + 1;
    }
    public String makePack(String preqText, long dist, long quota, long first, long now) throws VaultException {
        Lic.PackRequest q = new Lic.PackRequest();
        int pr = Lic.packRequestParse(preqText, q);
        if (pr == 2) throw new VaultException(VaultException.BAD_INPUT, "typo in the distributor's request code");
        if (pr != 0) throw new VaultException(VaultException.BAD_INPUT, "not a distributor request code (SKPREQ1-...)");
        String pubHex = Hex.enc(q.pub);
        for (PackEntry e : packs()) if (e.preqPub.equals(pubHex)) return e.text;   // same request again: the same pack
        if (dist < 2 || dist > MAX_SERIAL) throw new VaultException(VaultException.BAD_INPUT, "distributor number must be 2 or more (1 is Anis)");
        if (quota < 1 || quota > MAX_QUOTA) throw new VaultException(VaultException.BAD_INPUT, "number of keys must be 1 - 1000000");
        long last = first + quota - 1;
        if (first <= OWN_LAST || last > MAX_SERIAL) throw new VaultException(VaultException.BAD_INPUT, "first serial must be " + (OWN_LAST + 1) + " or more");
        for (PackEntry e : packs())
            if (first <= e.last && e.first <= last) throw new VaultException(VaultException.BAD_INPUT, "serials " + e.first + "-" + e.last + " already belong to distributor " + e.dist);
        Lic.Pack p = new Lic.Pack();
        p.dist = dist; p.quota = quota; p.first = first; p.last = last; p.device = q.device; p.pub = q.pub;
        byte[] m = priv(), h = Lic.packHash(p);
        p.sig = P256.sign(m, h);
        boolean ok = P256.verify(Arrays.copyOf(m, 64), h, p.sig);
        Arrays.fill(m, (byte) 0);
        if (!ok) throw new VaultException(VaultException.IO, "signature self-check failed");
        String text = Lic.packText(p);
        long n = r().num("reg.count");
        r().put("reg." + n, dist + "|" + first + "|" + last + "|" + quota + "|" + now + "|" + pubHex + "|" + text);
        r().put("reg.count", n + 1);
        v.save();
        return text;
    }

    // ---- keys made by Anis himself (own pack, distributor 1)
    private Lic.Pack ownPack() throws VaultException {
        String t = r().get("own.pack");
        if (t != null) return Lic.packParse(t);
        byte[] k = P256.generate(Seal.RND);
        Lic.Pack p = new Lic.Pack();
        p.dist = OWN_DIST; p.quota = OWN_LAST - OWN_FIRST + 1; p.first = OWN_FIRST; p.last = OWN_LAST; p.device = device.clone();
        p.pub = Arrays.copyOf(k, 64);
        byte[] m = priv();
        p.sig = P256.sign(m, Lic.packHash(p));
        Arrays.fill(m, (byte) 0);
        r().put("own.priv", Hex.enc(k)); r().put("own.pack", Lic.packText(p)); r().put("own.used", 0);
        Arrays.fill(k, (byte) 0);
        return p;
    }
    public List<Issued> keys() {
        List<Issued> l = new ArrayList<Issued>();
        long n = r().num("keys.count");
        for (long i = 0; i < n; i++) { Issued x = Issued.fromLine(r().get("keys." + i, ""), false); if (x != null) l.add(x); }
        return l;
    }
    public Issued makeKey(String request, int edition, int expiry, long now) throws VaultException {
        Lic.Request q = new Lic.Request();
        int rr = Lic.requestParse(request, q);
        if (rr == 2) throw new VaultException(VaultException.BAD_INPUT, "typo in the request code");
        if (rr != 0) throw new VaultException(VaultException.BAD_INPUT, "not a SnapKit request code");
        String canon = Lic.requestText(q);
        for (Issued x : keys()) if (x.request.equals(canon) && x.edition == edition && x.expiry == expiry) return Issued.fromLine(x.line(), true);
        Lic.Pack p = ownPack();
        long used = r().num("own.used");
        if (p.first + used > p.last) throw new VaultException(VaultException.NO_CREDITS, "own serials used up");
        long serial = p.first + used;
        byte[] k = Hex.dec(r().get("own.priv"));
        String text = Issued.sign(p, k, serial, q, edition, expiry);
        Arrays.fill(k, (byte) 0);
        Issued x = new Issued(text, canon, serial, p.dist, now, edition, expiry, false);
        long n = r().num("keys.count");
        r().put("own.used", used + 1); r().put("keys." + n, x.line()); r().put("keys.count", n + 1);
        v.save();
        return x;
    }
}
