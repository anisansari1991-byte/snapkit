// SnapKit Android tools - ECDSA on NIST P-256 with deterministic nonces (RFC 6979, HMAC-SHA256), plain BigInteger math.
// Same key and signature layout as Windows CNG in src/sk_crypto.cpp: private file = X | Y | d (3 x 32 bytes, big endian),
// public key = X | Y (64 bytes), signature = r | s (64 bytes). The signed value is always a 32-byte SHA-256 hash.
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
package com.snapkit.core;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

public final class P256 {
    private P256() {}
    static final BigInteger P = new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    static final BigInteger B = new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    public static final BigInteger N = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    static final BigInteger GX = new BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16);
    static final BigInteger GY = new BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16);
    private static final BigInteger TWO = BigInteger.valueOf(2), THREE = BigInteger.valueOf(3), FOUR = BigInteger.valueOf(4), EIGHT = BigInteger.valueOf(8);
    private static final BigInteger[] INF = {BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};

    private static BigInteger m(BigInteger x) { return x.mod(P); }
    private static boolean inf(BigInteger[] q) { return q[2].signum() == 0; }

    // Jacobian doubling, a = -3
    static BigInteger[] dbl(BigInteger[] q) {
        if (inf(q) || q[1].signum() == 0) return INF;
        BigInteger delta = m(q[2].multiply(q[2])), gamma = m(q[1].multiply(q[1])), beta = m(q[0].multiply(gamma));
        BigInteger alpha = m(THREE.multiply(q[0].subtract(delta)).multiply(q[0].add(delta)));
        BigInteger x3 = m(alpha.multiply(alpha).subtract(EIGHT.multiply(beta)));
        BigInteger z3 = m(q[1].add(q[2]).pow(2).subtract(gamma).subtract(delta));
        BigInteger y3 = m(alpha.multiply(FOUR.multiply(beta).subtract(x3)).subtract(EIGHT.multiply(gamma.multiply(gamma))));
        return new BigInteger[] {x3, y3, z3};
    }
    static BigInteger[] add(BigInteger[] a, BigInteger[] b) {
        if (inf(a)) return b;
        if (inf(b)) return a;
        BigInteger z1z1 = m(a[2].multiply(a[2])), z2z2 = m(b[2].multiply(b[2]));
        BigInteger u1 = m(a[0].multiply(z2z2)), u2 = m(b[0].multiply(z1z1));
        BigInteger s1 = m(a[1].multiply(b[2]).multiply(z2z2)), s2 = m(b[1].multiply(a[2]).multiply(z1z1));
        if (u1.equals(u2)) return s1.equals(s2) ? dbl(a) : INF;
        BigInteger h = m(u2.subtract(u1)), i = m(TWO.multiply(h).pow(2)), j = m(h.multiply(i));
        BigInteger r = m(TWO.multiply(s2.subtract(s1))), v = m(u1.multiply(i));
        BigInteger x3 = m(r.multiply(r).subtract(j).subtract(TWO.multiply(v)));
        BigInteger y3 = m(r.multiply(v.subtract(x3)).subtract(TWO.multiply(s1).multiply(j)));
        BigInteger z3 = m(a[2].add(b[2]).pow(2).subtract(z1z1).subtract(z2z2).multiply(h));
        return new BigInteger[] {x3, y3, z3};
    }
    static BigInteger[] mul(BigInteger k, BigInteger[] q) {
        BigInteger[] r = INF;
        for (int i = k.bitLength() - 1; i >= 0; i--) { r = dbl(r); if (k.testBit(i)) r = add(r, q); }
        return r;
    }
    /** affine {x, y} or null for the point at infinity */
    static BigInteger[] affine(BigInteger[] q) {
        if (inf(q)) return null;
        BigInteger zi = q[2].modInverse(P), zi2 = m(zi.multiply(zi));
        return new BigInteger[] {m(q[0].multiply(zi2)), m(q[1].multiply(zi2).multiply(zi))};
    }
    static BigInteger[] g() { return new BigInteger[] {GX, GY, BigInteger.ONE}; }

    public static byte[] be32(BigInteger x) {
        byte[] b = x.toByteArray(), out = new byte[32];
        if (b.length > 32) System.arraycopy(b, b.length - 32, out, 0, 32); else System.arraycopy(b, 0, out, 32 - b.length, b.length);
        return out;
    }
    static BigInteger num(byte[] b, int off) { return new BigInteger(1, Arrays.copyOfRange(b, off, off + 32)); }

    public static boolean onCurve(byte[] pub) {
        if (pub == null || pub.length != 64) return false;
        BigInteger x = num(pub, 0), y = num(pub, 32);
        if (x.compareTo(P) >= 0 || y.compareTo(P) >= 0) return false;
        return m(y.multiply(y)).equals(m(x.pow(3).subtract(THREE.multiply(x)).add(B)));
    }
    /** public key X | Y for the private scalar d */
    public static byte[] publicOf(BigInteger d) {
        BigInteger[] a = affine(mul(d, g()));
        byte[] out = new byte[64];
        System.arraycopy(be32(a[0]), 0, out, 0, 32); System.arraycopy(be32(a[1]), 0, out, 32, 32);
        return out;
    }
    /** new key in the CNG private layout X | Y | d (96 bytes) */
    public static byte[] generate(SecureRandom rnd) {
        BigInteger d;
        do { byte[] b = new byte[32]; rnd.nextBytes(b); d = new BigInteger(1, b); } while (d.signum() == 0 || d.compareTo(N) >= 0);
        return privateFrom(d);
    }
    public static byte[] privateFrom(BigInteger d) {
        byte[] out = new byte[96];
        System.arraycopy(publicOf(d), 0, out, 0, 64); System.arraycopy(be32(d), 0, out, 64, 32);
        return out;
    }
    /** checks a 96-byte private blob: d in range and X | Y really belong to d */
    public static boolean validPrivate(byte[] priv) {
        if (priv == null || priv.length != 96) return false;
        BigInteger d = num(priv, 64);
        if (d.signum() == 0 || d.compareTo(N) >= 0) return false;
        return Arrays.equals(publicOf(d), Arrays.copyOfRange(priv, 0, 64));
    }

    /** RFC 6979 deterministic k for private d and 32-byte hash h (SHA-256 / qlen 256) */
    static BigInteger rfc6979(BigInteger d, byte[] h) {
        byte[] x = be32(d), h1 = be32(new BigInteger(1, h).mod(N));
        byte[] v = new byte[32], k = new byte[32];
        Arrays.fill(v, (byte) 1);
        k = Sha.hmac(k, v, new byte[] {0}, x, h1); v = Sha.hmac(k, v);
        k = Sha.hmac(k, v, new byte[] {1}, x, h1); v = Sha.hmac(k, v);
        while (true) {
            v = Sha.hmac(k, v);
            BigInteger t = new BigInteger(1, v);
            if (t.signum() > 0 && t.compareTo(N) < 0) return t;
            k = Sha.hmac(k, v, new byte[] {0}); v = Sha.hmac(k, v);
        }
    }
    /** deterministic ECDSA signature r | s of a 32-byte hash; priv = X | Y | d */
    public static byte[] sign(byte[] priv, byte[] h) {
        if (h.length != 32) throw new IllegalArgumentException("hash must be 32 bytes");
        BigInteger d = num(priv, 64), e = new BigInteger(1, h);
        byte[] hh = h.clone();
        while (true) {
            BigInteger k = rfc6979(d, hh);
            BigInteger r = affine(mul(k, g()))[0].mod(N);
            if (r.signum() != 0) {
                BigInteger s = k.modInverse(N).multiply(e.add(r.multiply(d))).mod(N);
                if (s.signum() != 0) {
                    byte[] out = new byte[64];
                    System.arraycopy(be32(r), 0, out, 0, 32); System.arraycopy(be32(s), 0, out, 32, 32);
                    return out;
                }
            }
            hh = Sha.sha256(hh);   // practically never reached (probability ~2^-256)
        }
    }
    public static boolean verify(byte[] pub, byte[] h, byte[] sig) {
        if (!onCurve(pub) || h == null || h.length != 32 || sig == null || sig.length != 64) return false;
        BigInteger r = num(sig, 0), s = num(sig, 32);
        if (r.signum() == 0 || s.signum() == 0 || r.compareTo(N) >= 0 || s.compareTo(N) >= 0) return false;
        BigInteger e = new BigInteger(1, h), w = s.modInverse(N);
        BigInteger[] q = {num(pub, 0), num(pub, 32), BigInteger.ONE};
        BigInteger[] a = affine(add(mul(e.multiply(w).mod(N), g()), mul(r.multiply(w).mod(N), q)));
        return a != null && a[0].mod(N).equals(r);
    }
}
