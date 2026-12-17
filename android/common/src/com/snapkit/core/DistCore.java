// SnapKit DISTRIBUTOR key maker logic. The phone makes its own pack key (the private half never leaves the phone) and
// sends Anis a request (device id + pack public key). Anis's master app signs a credit pack for exactly that key and
// device. The app accepts a pack only when the master signature is right (master PUBLIC key built in), the pack is for
// this phone and for a key it asked for; then it makes at most N keys (serials first, first+1, ...). The counter lives
// in the tamper-evident vault (3 copies + Android Keystore key per save): a changed copy, an older copy or the app's data
// on another phone is refused.
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class DistCore {
    private final Vault v;
    private final byte[] device, masterPub;

    public DistCore(Vault v, byte[] deviceId, byte[] masterPub) throws VaultException {
        this.v = v; this.device = deviceId.clone(); this.masterPub = masterPub.clone();
        String d = r().get("device");
        if (d == null) { r().put("device", Hex.enc(device)); v.save(); }
        else if (!d.equals(Hex.enc(device))) throw new VaultException(VaultException.TAMPERED, "this data belongs to another phone");
    }
    private Rec r() { return v.rec(); }
    public static byte[] deviceId(String androidId) { return Arrays.copyOf(Sha.sha256(Sha.ascii("SNAPKIT-DEVICE-1|"), Sha.utf8(androidId == null ? "" : androidId)), 8); }
    public String deviceHex() { return Hex.enc(device); }

    /** request code for Anis (the same one until a pack for it is imported) */
    public String creditRequest() throws VaultException {
        String pk = r().get("pend.priv");
        byte[] k;
        if (pk == null) { k = P256.generate(Seal.RND); r().put("pend.priv", Hex.enc(k)); v.save(); }
        else k = Hex.dec(pk);
        Lic.PackRequest q = new Lic.PackRequest();
        q.device = device.clone(); q.pub = Arrays.copyOf(k, 64);
        Arrays.fill(k, (byte) 0);
        return Lic.packRequestText(q);
    }

    public int packCount() { return (int) r().num("packs"); }
    public Lic.Pack pack(int i) { return Lic.packParse(r().get("pack." + i + ".text", "")); }
    public long used(int i) { return r().num("pack." + i + ".used"); }
    public long creditsLeft() { long s = 0; for (int i = 0; i < packCount(); i++) { Lic.Pack p = pack(i); if (p != null) s += Math.max(0, p.credits() - used(i)); } return s; }
    public long creditsTotal() { long s = 0; for (int i = 0; i < packCount(); i++) { Lic.Pack p = pack(i); if (p != null) s += p.credits(); } return s; }
    public long distributor() { for (int i = packCount() - 1; i >= 0; i--) { Lic.Pack p = pack(i); if (p != null) return p.dist; } return 0; }

    /** returns the pack read from the text (for the "added N keys" message) */
    public Lic.Pack importPack(String text) throws VaultException {
        Lic.Pack p = Lic.packParse(text);
        if (p == null) throw new VaultException(VaultException.BAD_INPUT, "not a SnapKit credit pack (SKPACK1-...)");
        if (!P256.verify(masterPub, Lic.packHash(p), p.sig)) throw new VaultException(VaultException.PACK_REFUSED, "not signed by Anis Ansari's master key");
        if (!Arrays.equals(p.device, device)) throw new VaultException(VaultException.PACK_REFUSED, "this credit pack is for another phone");
        if (p.quota < 1 || p.last < p.first || p.last - p.first + 1 > p.quota) throw new VaultException(VaultException.PACK_REFUSED, "pack serial range does not fit");
        for (int i = 0; i < packCount(); i++) { Lic.Pack o = pack(i); if (o != null && Arrays.equals(o.pub, p.pub)) throw new VaultException(VaultException.PACK_REFUSED, "this credit pack was already added"); }
        String pk = r().get("pend.priv");
        byte[] k = pk == null ? null : Hex.dec(pk);
        if (k == null || !Arrays.equals(Arrays.copyOf(k, 64), p.pub)) throw new VaultException(VaultException.PACK_REFUSED, "this credit pack was not requested by this app (ask for credits again)");
        int n = packCount();
        r().put("pack." + n + ".text", Lic.packText(p)); r().put("pack." + n + ".priv", Hex.enc(k)); r().put("pack." + n + ".used", 0);
        r().put("packs", n + 1); r().remove("pend.priv");
        Arrays.fill(k, (byte) 0);
        v.save();
        return p;
    }

    public List<Issued> keys() {
        List<Issued> l = new ArrayList<Issued>();
        long n = r().num("hist.count");
        for (long i = 0; i < n; i++) { Issued x = Issued.fromLine(r().get("hist." + i, ""), false); if (x != null) l.add(x); }
        return l;
    }
    public Issued makeKey(String request, int edition, int expiry, long now) throws VaultException {
        Lic.Request q = new Lic.Request();
        int rr = Lic.requestParse(request, q);
        if (rr == 2) throw new VaultException(VaultException.BAD_INPUT, "typo in the request code");
        if (rr != 0) throw new VaultException(VaultException.BAD_INPUT, "not a SnapKit request code");
        String canon = Lic.requestText(q);
        for (Issued x : keys()) if (x.request.equals(canon) && x.edition == edition && x.expiry == expiry) return Issued.fromLine(x.line(), true);
        for (int i = 0; i < packCount(); i++) {
            Lic.Pack p = pack(i);
            if (p == null) throw new VaultException(VaultException.TAMPERED, "damaged pack");
            long used = used(i);
            if (used < 0 || used > p.credits()) throw new VaultException(VaultException.TAMPERED, "counter out of range");
            if (used == p.credits()) continue;
            long serial = p.first + used;
            byte[] k = Hex.dec(r().get("pack." + i + ".priv", ""));
            if (k == null || k.length != 96 || !Arrays.equals(Arrays.copyOf(k, 64), p.pub)) throw new VaultException(VaultException.TAMPERED, "damaged pack key");
            String text = Issued.sign(p, k, serial, q, edition, expiry);
            Arrays.fill(k, (byte) 0);
            Issued x = new Issued(text, canon, serial, p.dist, now, edition, expiry, false);
            long n = r().num("hist.count");
            r().put("pack." + i + ".used", used + 1); r().put("hist." + n, x.line()); r().put("hist.count", n + 1);
            v.save();   // counted and saved before the key is shown
            return x;
        }
        throw new VaultException(VaultException.NO_CREDITS, "no credits left - ask Anis Ansari for a new credit pack");
    }
}
