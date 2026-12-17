// SnapKit Android tools - errors with a code the screens turn into plain English / Arabic text.
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.core;

public final class VaultException extends Exception {
    public static final int WRONG_PIN = 13, TAMPERED = 11, ROLLBACK = 12, NO_CREDITS = 10, BAD_INPUT = 14, PACK_REFUSED = 15, NOT_SET_UP = 16, IO = 17;
    public final int code;
    public final String detail;
    public VaultException(int code, String detail) { super(code + ": " + detail); this.code = code; this.detail = detail; }
}
