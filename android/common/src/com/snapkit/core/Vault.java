// SnapKit Android tools - the PIN-locked, tamper-evident app state.
//   * A random 32-byte data key seals the state (AES-256-GCM). The data key itself is sealed under PBKDF2-HMAC-SHA256(PIN,
//     200 000 rounds) in two PIN slots. A wrong PIN cannot open anything; nothing is kept in plain text.
//   * The state is written as 3 identical copies in 3 places, each = "SKS1" | generation | DeviceWrap(generation, sealed
//     state). The generation goes up by one at every save and is also inside the sealed part.
//   * Opening: a copy that was changed -> TAMPERED (no keys can be made). All copies older than the phone's current
//     Keystore key (files put back from a backup) -> ROLLBACK. One damaged / older / missing copy next to a good one is
//     repaired from the newest good copy.
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

import java.util.Arrays;

public final class Vault {
    public static final int PIN_ITER = 200000;
    public static final String[] COPIES = {"state.a", "state.b", "state.c"};
    private static final String[] PIN_SLOTS = {"pin.a", "pin.b"};
    private final Store st;
    private final DeviceWrap dw;
    private final String kind;
    private byte[] dk;
    private long gen;
    private Rec rec;
    /** set when unlock repaired a copy (shown once as a note) */
    public boolean repaired;

    public Vault(Store st, DeviceWrap dw, String kind) { this.st = st; this.dw = dw; this.kind = kind; }
    public boolean isSetUp() { for (String s : PIN_SLOTS) if (st.get(s) != null) return true; return false; }
    public boolean unlocked() { return dk != null && rec != null; }
    public boolean strong() { return dw.strong(); }
    public Rec rec() { return rec; }
    public long generation() { return gen; }

    public static boolean pinOk(String pin) { return pin != null && pin.matches("\\d{6,12}"); }

    public void create(String pin) throws VaultException {
        if (isSetUp()) throw new VaultException(VaultException.BAD_INPUT, "already set up");
        if (!pinOk(pin)) throw new VaultException(VaultException.BAD_INPUT, "PIN must be 6 to 12 digits");
        dk = Seal.random(32); gen = 0; rec = new Rec();
        writePin(pin);
        save();
    }
    private byte[] pinAad() { return Sha.ascii("SNAPKIT-PIN-1|" + kind); }
    private void writePin(String pin) throws VaultException {
        byte[] salt = Seal.random(16);
        byte[] k = Sha.pbkdf2(Sha.utf8(pin), salt, PIN_ITER);
        byte[] sealed = Seal.seal(k, pinAad(), dk);
        Arrays.fill(k, (byte) 0);
        byte[] b = new byte[4 + 16 + 4 + sealed.length];
        System.arraycopy(Sha.ascii("SKV1"), 0, b, 0, 4); System.arraycopy(salt, 0, b, 4, 16);
        putInt(b, 20, PIN_ITER); System.arraycopy(sealed, 0, b, 24, sealed.length);
        for (String s : PIN_SLOTS) st.put(s, b);
    }
    private byte[] openPin(String pin) {
        byte[] last = null;
        for (String s : PIN_SLOTS) {
            byte[] b = st.get(s);
            if (b == null || b.length < 24 + 28 || !"SKV1".equals(new String(b, 0, 4)) || Arrays.equals(b, last)) continue;
            last = b;
            int iter = getInt(b, 20);
            if (iter < 1000 || iter > 10000000) continue;
            byte[] k = Sha.pbkdf2(Sha.utf8(pin), Arrays.copyOfRange(b, 4, 20), iter);
            byte[] d = Seal.open(k, pinAad(), Arrays.copyOfRange(b, 24, b.length));
            Arrays.fill(k, (byte) 0);
            if (d != null && d.length == 32) return d;
        }
        return null;
    }
    public void unlock(String pin) throws VaultException {
        if (!isSetUp()) throw new VaultException(VaultException.NOT_SET_UP, "not set up");
        byte[] d = openPin(pin == null ? "" : pin);
        if (d == null) throw new VaultException(VaultException.WRONG_PIN, "wrong PIN");
        dk = d;
        try { load(); } catch (VaultException e) { lock(); throw e; }
    }
    public void changePin(String oldPin, String newPin) throws VaultException {
        if (!pinOk(newPin)) throw new VaultException(VaultException.BAD_INPUT, "PIN must be 6 to 12 digits");
        byte[] d = openPin(oldPin);
        if (d == null) throw new VaultException(VaultException.WRONG_PIN, "wrong PIN");
        writePin(newPin);
    }
    public void lock() { if (dk != null) Arrays.fill(dk, (byte) 0); dk = null; rec = null; }

    private byte[] stateAad() { return Sha.ascii("SNAPKIT-STATE-1|" + kind); }
    private void load() throws VaultException {
        long best = -1; Rec bestRec = null; boolean tamper = false, rollback = false, older = false; int present = 0;
        long[] gens = new long[COPIES.length];
        for (int i = 0; i < COPIES.length; i++) {
            gens[i] = -1;
            byte[] b = st.get(COPIES[i]);
            if (b == null) continue;
            present++;
            if (b.length < 12 + 28 || !"SKS1".equals(new String(b, 0, 4))) { tamper = true; continue; }
            long g = getLong(b, 4);
            byte[] inner;
            try { inner = dw.unwrap(g, Arrays.copyOfRange(b, 12, b.length)); }
            catch (VaultException e) { if (e.code == VaultException.ROLLBACK) rollback = true; else tamper = true; continue; }
            byte[] p = Seal.open(dk, stateAad(), inner);
            if (p == null || p.length < 8 || getLong(p, 0) != g) { tamper = true; continue; }
            gens[i] = g;
            if (g > best) { best = g; bestRec = Rec.from(Arrays.copyOfRange(p, 8, p.length)); }
        }
        if (tamper) throw new VaultException(VaultException.TAMPERED, "the app's saved data was changed");
        if (best < 0) {
            if (rollback) throw new VaultException(VaultException.ROLLBACK, "an older copy of the app's data was put back");
            throw new VaultException(VaultException.TAMPERED, present == 0 ? "the app's saved data is missing" : "the app's saved data was changed");
        }
        for (long g : gens) if (g != best) older = true;
        gen = best; rec = bestRec;
        repaired = older || rollback;
        if (repaired) save();
    }
    public void save() throws VaultException {
        if (dk == null) throw new VaultException(VaultException.NOT_SET_UP, "locked");
        long ng = gen + 1;
        byte[] body = rec.bytes(), p = new byte[8 + body.length];
        putLong(p, 0, ng); System.arraycopy(body, 0, p, 8, body.length);
        byte[] w = dw.wrap(ng, Seal.seal(dk, stateAad(), p));
        byte[] out = new byte[12 + w.length];
        System.arraycopy(Sha.ascii("SKS1"), 0, out, 0, 4); putLong(out, 4, ng); System.arraycopy(w, 0, out, 12, w.length);
        for (String s : COPIES) st.put(s, out);
        gen = ng;
        dw.forgetBelow(ng);
    }

    static void putInt(byte[] b, int o, int v) { for (int i = 0; i < 4; i++) b[o + i] = (byte) (v >>> (24 - 8 * i)); }
    static int getInt(byte[] b, int o) { int v = 0; for (int i = 0; i < 4; i++) v = (v << 8) | (b[o + i] & 0xFF); return v; }
    static void putLong(byte[] b, int o, long v) { for (int i = 0; i < 8; i++) b[o + i] = (byte) (v >>> (56 - 8 * i)); }
    static long getLong(byte[] b, int o) { long v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | (b[o + i] & 0xFF); return v; }
}
