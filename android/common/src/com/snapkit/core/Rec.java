// SnapKit Android tools - the app state as ordered "name=value" lines (values never hold a new line).
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.core;

import java.util.LinkedHashMap;
import java.util.Map;

public final class Rec {
    public final LinkedHashMap<String, String> m = new LinkedHashMap<String, String>();
    public String get(String k) { return m.get(k); }
    public String get(String k, String def) { String v = m.get(k); return v == null ? def : v; }
    public long num(String k) { String v = m.get(k); try { return v == null ? 0 : Long.parseLong(v); } catch (NumberFormatException e) { return 0; } }
    public void put(String k, String v) {
        if (v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0 || k.indexOf('=') >= 0) throw new IllegalArgumentException("bad record value");
        m.put(k, v);
    }
    public void put(String k, long v) { m.put(k, Long.toString(v)); }
    public void remove(String k) { m.remove(k); }
    public byte[] bytes() {
        StringBuilder s = new StringBuilder();
        for (Map.Entry<String, String> e : m.entrySet()) s.append(e.getKey()).append('=').append(e.getValue()).append('\n');
        return Sha.utf8(s.toString());
    }
    public static Rec from(byte[] b) {
        Rec r = new Rec();
        String t;
        try { t = new String(b, "UTF-8"); } catch (Exception e) { throw new IllegalStateException(e); }
        for (String line : t.split("\n")) { int i = line.indexOf('='); if (i > 0) r.m.put(line.substring(0, i), line.substring(i + 1)); }
        return r;
    }
}
