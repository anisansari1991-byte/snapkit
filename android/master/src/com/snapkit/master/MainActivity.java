// SnapKit Master - Anis Ansari's own app: PIN-locked master key, credit packs for distributors, licence keys, backup.
// Screenshots are blocked (FLAG_SECURE). Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.master;

import android.graphics.Typeface;
import android.view.View;
import com.snapkit.core.DistCore;
import com.snapkit.core.Issued;
import com.snapkit.core.Lic;
import com.snapkit.core.MasterCore;
import com.snapkit.core.VaultException;
import com.snapkit.ui.BaseActivity;
import com.snapkit.ui.T;
import java.util.List;

public class MainActivity extends BaseActivity {
    private MasterCore m;
    protected String kind() { return "master"; }
    protected String titleKey() { return "app_master"; }
    protected boolean secure() { return true; }
    protected void opened() throws VaultException { m = new MasterCore(vault, DistCore.deviceId("master-" + androidId())); }
    /** the Master app does not use a built-in key: it warns only while it holds the CI TEST master key */
    @Override protected boolean testMode() {
        try { return m != null && m.hasMaster() && m.publicHex().equals(com.snapkit.core.BuildInfo.TEST_PUB_HEX); } catch (VaultException e) { return false; }
    }
    protected void home() { show(m != null && m.hasMaster() ? homeScreen : setupScreen); }

    private final Runnable setupScreen = new Runnable() { public void run() {
        heading(T.t("master_key"));
        text(T.t("master_setup_text"));
        button(T.t("create_master"), new View.OnClickListener() { public void onClick(View v) {
            work(new Task() { public Object run() throws Exception { return m.createNew(); } },
                 new Done() { public void ok(Object r) { clearWork(); show(backupScreen); } }, null);
        } });
        nav(T.t("restore_master"), restoreScreen);
        nav(T.t("import_master"), importScreen);
    } };
    private final Runnable restoreScreen = new Runnable() { public void run() {
        heading(T.t("restore_master"));
        field("bak", T.t("backup_text_label"), F_CODE); pasteButton("bak");
        field("bpw", T.t("backup_pw"), F_PASSWORD);
        button(T.t("ok"), new View.OnClickListener() { public void onClick(View v) {
            final String b = val("bak"), pw = vals.containsKey("bpw") ? vals.get("bpw") : "";
            work(new Task() { public Object run() throws Exception { return m.restoreBackup(b, pw); } },
                 new Done() { public void ok(Object r) { clearWork(); show(homeScreen); } },
                 new Fail() { public boolean failed(VaultException e) {
                     note(T.t(e.code == VaultException.WRONG_PIN ? "wrong_backup_pw" : "bad_backup"), true); render(); return true; } });
        } });
        button(T.t("back"), new View.OnClickListener() { public void onClick(View v) { clearWork(); show(setupScreen); } });
    } };
    private final Runnable importScreen = new Runnable() { public void run() {
        heading(T.t("import_master"));
        field("kf", T.t("key_file_label"), F_CODE); pasteButton("kf");
        button(T.t("ok"), new View.OnClickListener() { public void onClick(View v) {
            final String k = vals.containsKey("kf") ? vals.get("kf") : "";
            work(new Task() { public Object run() throws Exception { return m.importKeyText(k); } },
                 new Done() { public void ok(Object r) { clearWork(); show(backupScreen); } },
                 new Fail() { public boolean failed(VaultException e) { note(T.t("bad_backup"), true); render(); return true; } });
        } });
        button(T.t("back"), new View.OnClickListener() { public void onClick(View v) { clearWork(); show(setupScreen); } });
    } };

    private final Runnable homeScreen = new Runnable() { public void run() {
        String pub;
        try { pub = m.publicHex().substring(0, 16); } catch (VaultException e) { pub = "?"; }
        text(T.f("master_status", pub, m.packs().size(), m.keys().size())).setTypeface(Typeface.MONOSPACE);
        nav(T.t("make_key"), keyScreenR);
        nav(T.t("make_pack"), packScreen);
        nav(T.t("packs_list"), packsListScreen);
        nav(T.t("keys_list"), keysListScreen);
        nav(T.t("show_pub"), pubScreen);
        nav(T.t("backup"), backupScreen);
        nav(T.t("change_pin"), changePinScreen);
        lockButton();
    } };
    private final Runnable keyScreenR = new Runnable() { public void run() {
        keyScreen(new KeyMaker() {
            public Issued make(String request, int edition, int expiry) throws VaultException { return m.makeKey(request, edition, expiry, now()); }
            public String after() { return ""; }
        });
    } };
    private final Runnable packScreen = new Runnable() { public void run() {
        heading(T.t("make_pack"));
        field("preq", T.t("preq_label"), F_CODE); pasteButton("preq");
        field("dist", T.t("dist_no"), F_NUMBER);
        field("quota", T.t("quota"), F_NUMBER);
        if (!vals.containsKey("first")) vals.put("first", Long.toString(m.suggestFirst()));
        field("first", T.t("first_serial"), F_NUMBER);
        button(T.t("sign_pack"), new View.OnClickListener() { public void onClick(View v) {
            final String preq = val("preq");
            Lic.PackRequest q = new Lic.PackRequest();
            if (Lic.packRequestParse(preq, q) != 0) { vals.remove("pack"); note(T.t("bad_preq"), true); render(); return; }
            final long dist, quota, first;
            try { dist = Long.parseLong(val("dist")); quota = Long.parseLong(val("quota")); first = Long.parseLong(val("first")); }
            catch (NumberFormatException e) { note(T.t("bad_number"), true); render(); return; }
            work(new Task() { public Object run() throws Exception { return m.makePack(preq, dist, quota, first, now()); } },
                 new Done() { public void ok(Object r) {
                     Lic.Pack p = Lic.packParse((String) r);
                     vals.put("pack", (String) r);
                     vals.put("packmsg", T.f("pack_ready", p.dist, p.credits(), p.first, p.last));
                     render();
                 } },
                 new Fail() { public boolean failed(VaultException e) {
                     if (e.code != VaultException.BAD_INPUT) return false;
                     note(e.detail.contains("already belong") ? T.t("overlap") : T.t("bad_number") + " (" + e.detail + ")", true); render(); return true; } });
        } });
        String pack = vals.get("pack");
        if (pack != null) { text(vals.get("packmsg")).setTypeface(Typeface.DEFAULT_BOLD); codeBox(pack); }
        backHome();
    } };
    private final Runnable packsListScreen = new Runnable() { public void run() {
        heading(T.t("packs_list"));
        List<MasterCore.PackEntry> l = m.packs();
        if (l.isEmpty()) text(T.t("none_yet"));
        for (int i = l.size() - 1; i >= 0; i--) {
            MasterCore.PackEntry e = l.get(i);
            String date = android.text.format.DateFormat.format("yyyy-MM-dd", e.time * 1000).toString();
            text(T.f("dist_number", e.dist) + "  |  " + e.quota + "  |  #" + e.first + " - #" + e.last + "  |  " + date);
        }
        backHome();
    } };
    private final Runnable keysListScreen = new Runnable() { public void run() {
        heading(T.t("keys_list"));
        List<Issued> l = m.keys();
        if (l.isEmpty()) text(T.t("none_yet"));
        for (int i = l.size() - 1; i >= 0; i--) text(historyLine(l.get(i))).setTypeface(Typeface.MONOSPACE);
        backHome();
    } };
    private final Runnable pubScreen = new Runnable() { public void run() {
        heading(T.t("show_pub"));
        text(T.t("pub_text"));
        try { codeBox(m.publicHex()); } catch (VaultException e) { text(errorText(e)); }
        backHome();
    } };
    private final Runnable backupScreen = new Runnable() { public void run() {
        heading(T.t("backup"));
        text(T.t("backup_why"));
        field("pw1", T.t("backup_pw"), F_PASSWORD); field("pw2", T.t("backup_pw_again"), F_PASSWORD);
        button(T.t("make_backup"), new View.OnClickListener() { public void onClick(View v) {
            final String a = vals.containsKey("pw1") ? vals.get("pw1") : "", b = vals.containsKey("pw2") ? vals.get("pw2") : "";
            if (!MasterCore.backupPasswordOk(a)) { note(T.t("pw_short"), true); render(); return; }
            if (!a.equals(b)) { note(T.t("pw_mismatch"), true); render(); return; }
            work(new Task() { public Object run() throws Exception { return m.backup(a); } },
                 new Done() { public void ok(Object r) { vals.remove("pw1"); vals.remove("pw2"); vals.put("bak", (String) r); render(); } }, null);
        } });
        String bak = vals.get("bak");
        if (bak != null) { text(T.t("backup_ready")).setTypeface(Typeface.DEFAULT_BOLD); codeBox(bak); }
        backHome();
    } };
}
