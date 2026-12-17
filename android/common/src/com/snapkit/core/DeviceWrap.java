// SnapKit Android tools - an extra lock that lives outside the app's files. On Android 6+ it is an AES key inside the
// phone's hardware-backed Android Keystore: a new key for every saved state ("generation"), the old one deleted. Copying the
// app's files to another phone, or putting back an older copy of them, leaves files that no existing key opens.
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.core;

public interface DeviceWrap {
    /** true when older copies of the files are refused (Android Keystore present) */
    boolean strong();
    /** seals data under the key of generation gen (made when missing) */
    byte[] wrap(long gen, byte[] data) throws VaultException;
    /** VaultException ROLLBACK when the key of gen no longer exists, TAMPERED when the data was changed */
    byte[] unwrap(long gen, byte[] data) throws VaultException;
    /** deletes the keys of all generations below gen */
    void forgetBelow(long gen);
}
