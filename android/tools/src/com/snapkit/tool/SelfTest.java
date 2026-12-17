// skcore-cli selftest - checks the phone licence code on a desktop Java (runs in the CI android job on Linux).
// Prints "PASS/FAIL  name" lines and "Failures: X of N". Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.tool;

import com.snapkit.core.*;
import java.io.File;
import java.math.BigInteger;
import java.util.Arrays;

final class SelfTest {
    static int n, fail;
    static void check(String name, boolean ok) { n++; if (!ok) fail++; System.out.println((ok ? "PASS  " : "FAIL  ") + name); }
    interface Act { void run() throws Exception; }
    static int code(Act a) { try { a.run(); return 0; } catch (VaultException e) { return e.code; } catch (Exception e) { return -1; } }
    static final String TEST_MASTER = "SKLIC-P256-PRIVATE-V1\n1e495c36b5880ef14b6b8808c0de0bcbf2321f91c6e907c56609fba31be651b1\n"
        + "364b7246d9406260d170b24da2497b2ce1942c36807ac24c08ffbbfb7937f464\n40e8ac9c0d1e711b22c5b574a5db5f9ff43a2b07dfda92b7412a6f05a0f48197\n";
    static final String TEST_PUB = "1e495c36b5880ef14b6b8808c0de0bcbf2321f91c6e907c56609fba31be651b1364b7246d9406260d170b24da2497b2ce1942c36807ac24c08ffbbfb7937f464";

    static File tmp;
    static File phone(String name) { File f = new File(tmp, name); f.mkdirs(); return f; }
    static void del(File f) { File[] l = f.listFiles(); if (l != null) for (File x : l) del(x); f.delete(); }
    static void copy(File s, File d) throws Exception {
        if (s.isDirectory()) { d.mkdirs(); File[] l = s.listFiles(); if (l != null) for (File x : l) copy(x, new File(d, x.getName())); }
        else new FileStore(d.getParentFile()).put(d.getName(), FileStore.read(s));
    }
    static String req(int seed) { Lic.Request r = new Lic.Request(); for (int i = 0; i < 8; i++) r.board[i] = (byte) (seed * 7 + i); for (int i = 0; i < 4; i++) r.disk[i] = (byte) (seed + i); return Lic.requestText(r); }
    /** the same checks as SnapKit: master -> pack -> key, range, serial in range */
    static boolean engineCheck(String key, byte[] masterPub, String request) {
        Object[] pk = Lic.licParse(key);
        if (pk == null) return false;
        Lic.Pack p = (Lic.Pack) pk[0]; Lic.Key k = (Lic.Key) pk[1];
        Lic.Request r = new Lic.Request(); Lic.requestParse(request, r);
        return P256.verify(masterPub, Lic.packHash(p), p.sig) && P256.verify(p.pub, Lic.keyHash(p, k), k.sig)
            && p.last >= p.first && p.last - p.first + 1 <= p.quota && k.serial >= p.first && k.serial <= p.last
            && Arrays.equals(k.board, r.board) && Arrays.equals(k.disk, r.disk);
    }

    static int run() throws Exception {
        tmp = new File(System.getProperty("java.io.tmpdir"), "skcore-selftest-" + System.nanoTime());
        tmp.mkdirs();
        try { all(); } finally { del(tmp); }
        System.out.println("Failures: " + fail + " of " + n);
        return fail == 0 ? 0 : 1;
    }
    static void all() throws Exception {
        // ---- crypto known answers
        BigInteger x = new BigInteger("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16);
        byte[] priv = P256.privateFrom(x);
        check("P-256 public key of the RFC 6979 A.2.5 key", Hex.enc(priv, 0, 64).equals(("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
            + "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299").toLowerCase()));
        byte[] s1 = P256.sign(priv, Sha.sha256(Sha.ascii("sample")));
        check("RFC 6979 deterministic signature, SHA-256 'sample' (r | s known answer)", Hex.enc(s1).equals(("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
            + "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8").toLowerCase()));
        byte[] s2 = P256.sign(priv, Sha.sha256(Sha.ascii("test")));
        check("RFC 6979 deterministic signature, SHA-256 'test' (r | s known answer)", Hex.enc(s2).equals(("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367"
            + "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083").toLowerCase()));
        boolean all = true;
        for (int i = 0; i < 12; i++) {
            byte[] k = P256.generate(Seal.RND), h = Sha.sha256(new byte[] {(byte) i});
            byte[] sg = P256.sign(k, h); byte[] bad = sg.clone(); bad[5] ^= 1; byte[] h2 = h.clone(); h2[0] ^= 1;
            all &= P256.validPrivate(k) && P256.verify(Arrays.copyOf(k, 64), h, sg) && !P256.verify(Arrays.copyOf(k, 64), h, bad) && !P256.verify(Arrays.copyOf(k, 64), h2, sg);
        }
        check("random keys: sign + verify, a changed signature or hash is refused", all);
        check("TEST master key file -> the TEST public key built into CI engines (src/sk_build.h)", Hex.enc(Hex.dec(TEST_MASTER.substring(21)), 0, 64).equals(TEST_PUB)
            && P256.validPrivate(Hex.dec(TEST_MASTER.substring(21))));
        check("base32 like sk_crypto (RFC 4648 'foobar', 0/1/8 read as O/I/B)", Base32.enc(Sha.ascii("foobar")).equals("MZXW6YTBOI")
            && new String(Base32.dec("mzxw6ytb0i")).equals("foobar"));
        check("SHA-256 + PBKDF2-HMAC-SHA256 known answers (RFC 7914 test vector, 1 round)", Hex.enc(Sha.sha256(Sha.ascii("abc"))).equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            && Hex.enc(Sha.pbkdf2(Sha.ascii("passwd"), Sha.ascii("salt"), 1)).startsWith("55ac046e56e3089fec1691c22544b605"));
        Lic.Request rq = new Lic.Request(); String r1 = req(1);
        String typo = r1.substring(0, 3) + (r1.charAt(3) == 'A' ? 'B' : 'A') + r1.substring(4);
        check("request code: read back, lower case accepted, a typo is caught by the checksum", Lic.requestParse(r1.toLowerCase(), rq) == 0 && Lic.requestParse(typo, rq) == 2 && Lic.requestParse("HELLO", rq) == 1 && r1.length() == 28);
        check("expiry days count from 2026-01-01 like sklicense", Lic.parseDay("2026-01-01") == 1 && Lic.parseDay("2026-12-31") == 364 && Lic.parseDay("2028-02-29") == 789
            && Lic.parseDay("2027-02-29") == 0 && Lic.parseDay("2025-05-05") == 0 && Lic.dayText(789).equals("2028-02-29"));

        // ---- master app + distributor app, full flow
        File mp = phone("master"); Cli.write(new File(mp, "androidid"), "anis-phone");
        Vault mv = Cli.vault(mp, "master"); mv.create("246810");
        MasterCore m = new MasterCore(mv, DistCore.deviceId("master-anis-phone"));
        check("master app: imports the key file text, shows the public key", m.importKeyText(TEST_MASTER).equals(TEST_PUB));
        check("master app: second master key refused", code(() -> m.createNew()) == VaultException.BAD_INPUT);
        File dp = phone("dist"); Cli.write(new File(dp, "androidid"), "dist-phone-1");
        Vault dv = Cli.vault(dp, "dist"); dv.create("135790");
        byte[] mpub = Hex.dec(TEST_PUB);
        DistCore d = new DistCore(dv, DistCore.deviceId("dist-phone-1"), mpub);
        String preq = d.creditRequest();
        check("distributor: credit request SKPREQ1 (stays the same until a pack arrives)", preq.startsWith("SKPREQ1-") && preq.equals(d.creditRequest()));
        String pack = m.makePack(preq, 9, 3, m.suggestFirst(), 1);
        Lic.Pack pk = Lic.packParse(pack);
        check("master: credit pack for distributor 9, 3 keys, serials 100000-100002, bound to that phone", pk != null && pk.dist == 9 && pk.first == 100000 && pk.last == 100002
            && Arrays.equals(pk.device, DistCore.deviceId("dist-phone-1")) && pack.equals(m.makePack(preq, 9, 3, 100000, 1)));
        check("master: overlapping serials refused", code(() -> { Vault v2 = Cli.vault(phone("d2"), "dist"); v2.create("111222"); m.makePack(new DistCore(v2, new byte[8], mpub).creditRequest(), 10, 5, 100001, 1); }) == VaultException.BAD_INPUT);
        d.importPack(pack);
        check("distributor: pack accepted, 3 credits", d.creditsLeft() == 3 && d.creditsTotal() == 3 && d.distributor() == 9);
        check("distributor: the same pack again refused", code(() -> d.importPack(pack)) == VaultException.PACK_REFUSED);
        Issued k1 = d.makeKey(req(1), Lic.ED_PRO, 0, 5), k2 = d.makeKey(req(2), Lic.ED_HOME, Lic.parseDay("2027-06-30"), 5);
        Issued k1b = d.makeKey(req(1), Lic.ED_PRO, 0, 6);
        Issued k3 = d.makeKey(req(3), Lic.ED_BUSINESS, 0, 7);
        check("distributor: keys get serials 100000, 100001, 100002; the same customer code shows the same key again (no credit used)",
            k1.serial == 100000 && k2.serial == 100001 && k3.serial == 100002 && k1b.reused && k1b.text.equals(k1.text) && k1b.serial == 100000);
        check("distributor: keys pass the engine's chain checks (master -> pack -> key, range, PC binding)", engineCheck(k1.text, mpub, req(1)) && engineCheck(k2.text, mpub, req(2))
            && engineCheck(k3.text, mpub, req(3)) && !engineCheck(k1.text, mpub, req(2)));
        check("distributor: quota enforced - 4th key refused (no credits left)", code(() -> d.makeKey(req(4), Lic.ED_PRO, 0, 8)) == VaultException.NO_CREDITS && d.creditsLeft() == 0);
        check("deterministic: the same key bytes for the same input (RFC 6979)", Lic.licText((Lic.Pack) Lic.licParse(k1.text)[0], (Lic.Key) Lic.licParse(k1.text)[1]).equals(k1.text));
        Issued mk = m.makeKey(req(5), Lic.ED_BUSINESS, 0, 9);
        check("master: own keys (distributor 1, serial 1) pass the engine's chain checks", mk.serial == 1 && mk.dist == 1 && engineCheck(mk.text, mpub, req(5)));
        check("history kept after lock + unlock with the PIN", code(() -> { dv.lock(); dv.unlock("135790"); }) == 0 && new DistCore(dv, DistCore.deviceId("dist-phone-1"), mpub).keys().size() == 3);
        check("wrong PIN refused", code(() -> Cli.vault(dp, "dist").unlock("000000")) == VaultException.WRONG_PIN);
        check("PIN must be 6-12 digits", code(() -> Cli.vault(phone("p3"), "dist").create("1234")) == VaultException.BAD_INPUT);

        // ---- packs that must be refused
        File rp = phone("rogue"); Vault rv = Cli.vault(rp, "master"); rv.create("999888");
        MasterCore rogue = new MasterCore(rv, new byte[8]); rogue.createNew();
        File ep = phone("dist2"); Vault ev = Cli.vault(ep, "dist"); ev.create("123123");
        final DistCore e = new DistCore(ev, DistCore.deviceId("dist-phone-2"), mpub);
        String epreq = e.creditRequest();
        check("pack signed by another master key refused", code(() -> e.importPack(rogue.makePack(epreq, 20, 5, 500000, 1))) == VaultException.PACK_REFUSED);
        String other = m.makePack(new DistCore(dv, DistCore.deviceId("dist-phone-1"), mpub).creditRequest(), 9, 2, 200000, 1);
        check("pack for another phone refused", code(() -> e.importPack(other)) == VaultException.PACK_REFUSED);
        Lic.Pack tp = Lic.packParse(m.makePack(epreq, 11, 4, 300000, 1)); tp.quota = 400;
        check("pack with a changed quota refused (signature)", code(() -> e.importPack(Lic.packText(tp))) == VaultException.PACK_REFUSED);

        // ---- tamper / rollback of the counter
        File tpd = phone("tamper");
        copy(dp, tpd);
        byte[] b = FileStore.read(new File(tpd, "data/state.b")); b[b.length - 20] ^= 1; new FileStore(new File(tpd, "data")).put("state.b", b);
        check("tamper: one changed byte in one copy of the saved data -> refused", code(() -> Cli.vault(tpd, "dist").unlock("135790")) == VaultException.TAMPERED);
        File rb = phone("rollback");
        Cli.write(new File(rb, "androidid"), "rb-phone");
        Vault rbv = Cli.vault(rb, "dist"); rbv.create("555666");
        DistCore rbd = new DistCore(rbv, DistCore.deviceId("rb-phone"), mpub);
        rbd.importPack(m.makePack(rbd.creditRequest(), 12, 2, 600000, 1));
        rbd.makeKey(req(10), Lic.ED_PRO, 0, 1);
        copy(new File(rb, "data"), new File(tmp, "rb-backup"));               // backup with 1 credit left
        rbd.makeKey(req(11), Lic.ED_PRO, 0, 2);                                // now 0 left
        del(new File(rb, "data")); copy(new File(tmp, "rb-backup"), new File(rb, "data"));
        check("rollback: the app's files put back from a backup (all 3 copies) -> refused", code(() -> Cli.vault(rb, "dist").unlock("555666")) == VaultException.ROLLBACK);
        File rb2 = phone("rollback2"); copy(dp, rb2);
        Vault v2 = Cli.vault(rb2, "dist"); v2.unlock("135790"); new DistCore(v2, DistCore.deviceId("dist-phone-1"), mpub).creditRequest(); // nothing new: request exists
        byte[] old = FileStore.read(new File(rb2, "data/state.c"));
        Vault v3 = Cli.vault(rb2, "dist"); v3.unlock("135790"); v3.save(); v3.lock();
        new FileStore(new File(rb2, "data")).put("state.c", old);
        Vault v4 = Cli.vault(rb2, "dist");
        check("one older copy next to good ones is repaired from the newest", code(() -> v4.unlock("135790")) == 0 && v4.repaired);
        File mv2 = phone("moved"); copy(dp, mv2); Cli.write(new File(mv2, "androidid"), "another-phone");
        check("the app's files + keys copied to another phone -> refused", code(() -> { Vault q = Cli.vault(mv2, "dist"); q.unlock("135790"); new DistCore(q, DistCore.deviceId("another-phone"), mpub); }) == VaultException.TAMPERED);
        File gone = phone("gone"); copy(dp, gone); for (String c : Vault.COPIES) new File(gone, "data/" + c).delete();
        check("all saved copies deleted -> refused (no fresh counter)", code(() -> Cli.vault(gone, "dist").unlock("135790")) == VaultException.TAMPERED);

        // ---- master backup
        String bak = m.backup("correct horse battery");
        check("master backup: restores the same key, wrong password refused, short password refused", Arrays.equals(Arrays.copyOf(MasterCore.openBackup(bak, "correct horse battery"), 64), mpub)
            && code(() -> MasterCore.openBackup(bak, "wrong password!")) == VaultException.WRONG_PIN && code(() -> m.backup("short")) == VaultException.BAD_INPUT);
        check("change PIN: old PIN stops working, new PIN opens", code(() -> { dv.changePin("135790", "864200"); Cli.vault(dp, "dist").unlock("864200"); }) == 0
            && code(() -> Cli.vault(dp, "dist").unlock("135790")) == VaultException.WRONG_PIN);
    }
}
