// SnapKit Key Maker - the distributor's app: asks Anis for credits, adds the signed credit pack, makes at most N
// licence keys (distributor number + serial in each), history. Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.keygen;

import android.graphics.Typeface;
import android.view.View;
import com.snapkit.core.BuildInfo;
import com.snapkit.core.DistCore;
import com.snapkit.core.Hex;
import com.snapkit.core.Issued;
import com.snapkit.core.Lic;
import com.snapkit.core.VaultException;
import com.snapkit.ui.BaseActivity;
import com.snapkit.ui.T;
import java.util.List;

public class MainActivity extends BaseActivity {
    private DistCore d;
    protected String kind() { return "dist"; }
    protected String titleKey() { return "app_keygen"; }
    protected boolean secure() { return false; }
    protected void opened() throws VaultException { d = new DistCore(vault, DistCore.deviceId(androidId()), Hex.dec(BuildInfo.MASTER_PUB_HEX)); }
    protected void home() { show(homeScreen); }

    private final Runnable homeScreen = new Runnable() { public void run() {
        if (d.packCount() == 0) text(T.t("no_pack")).setTypeface(Typeface.DEFAULT_BOLD);
        else {
            text(T.f("dist_status", d.creditsLeft(), d.creditsTotal())).setTextSize(20);
            text(T.f("dist_number", d.distributor()));
            if (d.creditsLeft() == 0) text(T.t("no_credits")).setTypeface(Typeface.DEFAULT_BOLD);
        }
        if (d.creditsLeft() > 0) nav(T.t("make_key"), keyScreenR);
        nav(T.t("get_credits"), creditsScreen);
        nav(T.t("import_pack"), importScreen);
        nav(T.t("keys_list"), historyScreen);
        nav(T.t("change_pin"), changePinScreen);
        lockButton();
    } };
    private final Runnable keyScreenR = new Runnable() { public void run() {
        keyScreen(new KeyMaker() {
            public Issued make(String request, int edition, int expiry) throws VaultException { return d.makeKey(request, edition, expiry, now()); }
            public String after() { return T.f("credits_after", d.creditsLeft()); }
        });
    } };
    private final Runnable creditsScreen = new Runnable() { public void run() {
        heading(T.t("get_credits"));
        text(T.t("get_credits_text"));
        String c = vals.get("preq");
        if (c == null && !vals.containsKey("preqerr")) {
            work(new Task() { public Object run() throws Exception { return d.creditRequest(); } },
                 new Done() { public void ok(Object r) { vals.put("preq", (String) r); render(); } },
                 new Fail() { public boolean failed(VaultException e) { vals.put("preqerr", "1"); return false; } });
        } else codeBox(c);
        backHome();
    } };
    private final Runnable importScreen = new Runnable() { public void run() {
        heading(T.t("import_pack"));
        field("pack", T.t("pack_label"), F_CODE); pasteButton("pack");
        button(T.t("add"), new View.OnClickListener() { public void onClick(View v) {
            final String t = val("pack");
            if (Lic.packParse(t) == null) { note(T.t("bad_pack"), true); render(); return; }
            work(new Task() { public Object run() throws Exception { return d.importPack(t); } },
                 new Done() { public void ok(Object r) {
                     Lic.Pack p = (Lic.Pack) r; clearWork();
                     note(T.f("pack_added", p.credits(), p.first, p.last), false); home();
                 } },
                 new Fail() { public boolean failed(VaultException e) {
                     if (e.code != VaultException.PACK_REFUSED) return false;
                     String why = e.detail.contains("not signed") ? "pr_sig" : e.detail.contains("another phone") ? "pr_device" : e.detail.contains("already") ? "pr_already"
                                : e.detail.contains("not requested") ? "pr_notreq" : "pr_range";
                     note(T.t("pack_refused") + T.t(why), true); render(); return true;
                 } });
        } });
        backHome();
    } };
    private final Runnable historyScreen = new Runnable() { public void run() {
        heading(T.t("keys_list"));
        List<Issued> l = d.keys();
        if (l.isEmpty()) text(T.t("none_yet"));
        for (int i = l.size() - 1; i >= 0; i--) text(historyLine(l.get(i))).setTypeface(Typeface.MONOSPACE);
        backHome();
    } };
}
