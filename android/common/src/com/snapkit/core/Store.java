// SnapKit Android tools - where the app keeps its sealed blobs. The Android version puts the three copies of the state in
// three different places (files, no-backup files, preferences); the test version uses a folder.
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.core;

public interface Store {
    /** null when missing */
    byte[] get(String name);
    void put(String name, byte[] value) throws VaultException;
    void delete(String name);
}
