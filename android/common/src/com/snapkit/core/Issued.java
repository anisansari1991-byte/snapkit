// SnapKit Android tools - one activation key made by the phone. Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.core;

public final class Issued {
    public final String text, request; public final long serial, dist, time; public final int edition, expiry;
    /** true when this customer's request code already had a key: the same key is shown again, no credit used */
    public final boolean reused;
    public Issued(String text, String request, long serial, long dist, long time, int edition, int expiry, boolean reused) {
        this.text = text; this.request = request; this.serial = serial; this.dist = dist; this.time = time; this.edition = edition; this.expiry = expiry; this.reused = reused;
    }
    String line() { return serial + "|" + time + "|" + request + "|" + edition + "|" + expiry + "|" + dist + "|" + text; }
    static Issued fromLine(String l, boolean reused) {
        String[] f = l.split("\\|", 7);
        if (f.length < 7) return null;
        try { return new Issued(f[6], f[2], Long.parseLong(f[0]), Long.parseLong(f[5]), Long.parseLong(f[1]), Integer.parseInt(f[3]), Integer.parseInt(f[4]), reused); }
        catch (NumberFormatException e) { return null; }
    }
    /** signs one key with a pack's private key and checks the signature before it is shown */
    static String sign(Lic.Pack p, byte[] packPriv, long serial, Lic.Request r, int edition, int expiry) throws VaultException {
        if (edition < 1 || edition > 3) throw new VaultException(VaultException.BAD_INPUT, "edition");
        Lic.Key k = new Lic.Key();
        k.serial = serial; k.edition = edition; k.features = Lic.F_ALL; k.expiry = expiry;
        k.board = r.board.clone(); k.disk = r.disk.clone();
        byte[] h = Lic.keyHash(p, k);
        k.sig = P256.sign(packPriv, h);
        if (!P256.verify(p.pub, h, k.sig)) throw new VaultException(VaultException.IO, "signature self-check failed");
        return Lic.licText(p, k);
    }
}
