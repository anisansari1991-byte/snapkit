// Shared simple screen code of both apps: PIN set-up / unlock / change, English <-> Arabic switch (right-to-left), big
// buttons, copy / paste / share of codes, slow work (PBKDF2, signatures) off the main thread, auto-lock after 2 minutes in
// the background. Screens are built in code (no layout files). Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.ui;

import android.app.Activity;
import android.app.ProgressDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import com.snapkit.core.BuildInfo;
import com.snapkit.core.Issued;
import com.snapkit.core.Lic;
import com.snapkit.core.Vault;
import com.snapkit.core.VaultException;
import java.util.HashMap;

public abstract class BaseActivity extends Activity {
    protected Vault vault;
    protected SharedPreferences prefs;
    protected final HashMap<String, String> vals = new HashMap<String, String>();
    private Runnable screen;
    protected LinearLayout body;
    private long stoppedAt;
    private boolean started;
    protected static final int F_TEXT = 0, F_CODE = 1, F_NUMBER = 2, F_PIN = 3, F_PASSWORD = 4;

    protected abstract String kind();
    protected abstract String titleKey();
    protected abstract boolean secure();
    /** called on the work thread right after the vault opened (create or unlock) */
    protected abstract void opened() throws VaultException;
    protected abstract void home();
    /** red "TEST" line under the title */
    protected boolean testMode() { return BuildInfo.TEST; }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("skui", Context.MODE_PRIVATE);
        T.ar = prefs.getBoolean("ar", false);
        if (secure()) getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        vault = new Vault(new AndroidStore(this, kind()), new AndroidDeviceWrap(kind()), kind());
        start();
    }
    @Override protected void onStop() { super.onStop(); stoppedAt = System.currentTimeMillis(); }
    @Override protected void onStart() {
        super.onStart();
        if (started && vault.unlocked() && System.currentTimeMillis() - stoppedAt > 120000) lockNow();
        started = true;
    }
    protected void lockNow() { vault.lock(); vals.clear(); start(); }
    protected void start() { if (vault.isSetUp()) show(unlockScreen); else show(createPinScreen); }
    protected String androidId() { String s = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID); return s == null ? "" : s; }
    protected static long now() { return System.currentTimeMillis() / 1000; }

    // ---- screen frame
    protected void show(Runnable s) { screen = s; render(); }
    protected void render() {
        ScrollView sv = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = dp(16); root.setPadding(p, p, p, p);
        sv.addView(root);
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL); head.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText(T.t(titleKey())); title.setTextSize(22); title.setTypeface(Typeface.DEFAULT_BOLD); title.setTextColor(Color.rgb(13, 59, 102));
        head.addView(title, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        Button lang = new Button(this);
        lang.setText(T.t("lang")); lang.setAllCaps(false);
        lang.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { T.ar = !T.ar; prefs.edit().putBoolean("ar", T.ar).apply(); render(); } });
        head.addView(lang);
        root.addView(head);
        if (testMode()) { TextView t = new TextView(this); t.setText(T.t("test_build")); t.setTextColor(Color.WHITE); t.setBackgroundColor(Color.rgb(192, 57, 43)); t.setPadding(dp(8), dp(4), dp(8), dp(4)); root.addView(t); }
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        root.addView(body);
        String note = vals.remove("note");
        if (note != null) { TextView n = text(note); boolean err = note.startsWith("!"); if (err) n.setText(note.substring(1)); n.setTextColor(err ? Color.rgb(192, 57, 43) : Color.rgb(30, 132, 73)); n.setTypeface(Typeface.DEFAULT_BOLD); }
        if (screen != null) screen.run();
        TextView credit = new TextView(this);
        credit.setText(T.t("credit")); credit.setTextSize(13); credit.setTextColor(Color.GRAY); credit.setGravity(Gravity.CENTER);
        credit.setPadding(0, dp(28), 0, dp(8));
        root.addView(credit);
        root.setLayoutDirection(T.ar ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        setContentView(sv);
    }
    protected int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    // ---- building blocks
    protected TextView text(String s) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(16); t.setPadding(0, dp(8), 0, dp(4));
        t.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        body.addView(t); return t;
    }
    protected TextView heading(String s) { TextView t = text(s); t.setTextSize(19); t.setTypeface(Typeface.DEFAULT_BOLD); t.setPadding(0, dp(14), 0, dp(6)); return t; }
    protected EditText field(final String key, String label, int type) {
        text(label).setTextSize(14);
        EditText e = new EditText(this);
        String v = vals.get(key); if (v != null) e.setText(v);
        if (type == F_CODE) {
            e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
            e.setTypeface(Typeface.MONOSPACE); e.setMinLines(2); e.setTextDirection(View.TEXT_DIRECTION_LTR);
        } else if (type == F_NUMBER) { e.setInputType(InputType.TYPE_CLASS_NUMBER); e.setTextDirection(View.TEXT_DIRECTION_LTR); }
        else if (type == F_PIN) { e.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD); e.setTextDirection(View.TEXT_DIRECTION_LTR); }
        else if (type == F_PASSWORD) e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        else e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            public void onTextChanged(CharSequence s, int a, int b, int c) {}
            public void afterTextChanged(Editable s) { vals.put(key, s.toString()); }
        });
        body.addView(e);
        return e;
    }
    protected String val(String key) { String v = vals.get(key); return v == null ? "" : v.trim(); }
    protected Button button(String label, View.OnClickListener l) {
        Button b = new Button(this); b.setText(label); b.setAllCaps(false); b.setTextSize(17); b.setMinHeight(dp(56));
        b.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6); body.addView(b, lp); return b;
    }
    protected Button nav(String label, final Runnable target) { return button(label, new View.OnClickListener() { public void onClick(View v) { show(target); } }); }
    protected void backHome() { button(T.t("back"), new View.OnClickListener() { public void onClick(View v) { clearWork(); home(); } }); }
    protected void clearWork() { String keep = vals.get("edition"); vals.clear(); if (keep != null) vals.put("edition", keep); }
    protected void pasteButton(final String key) {
        button(T.t("paste"), new View.OnClickListener() { public void onClick(View v) {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip().getItemCount() > 0) {
                CharSequence s = cm.getPrimaryClip().getItemAt(0).coerceToText(BaseActivity.this);
                if (s != null) { vals.put(key, s.toString().trim()); render(); }
            }
        } });
    }
    /** a code the user sends on: selectable, left-to-right, Copy + Share */
    protected void codeBox(final String code) {
        TextView t = new TextView(this);
        t.setText(code); t.setTypeface(Typeface.MONOSPACE); t.setTextSize(15); t.setTextIsSelectable(true); t.setTextDirection(View.TEXT_DIRECTION_LTR);
        t.setPadding(dp(10), dp(10), dp(10), dp(10));
        GradientDrawable g = new GradientDrawable(); g.setColor(Color.rgb(244, 246, 248)); g.setStroke(dp(1), Color.rgb(13, 59, 102)); g.setCornerRadius(dp(6));
        t.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8); body.addView(t, lp);
        button(T.t("copy"), new View.OnClickListener() { public void onClick(View v) {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) { cm.setPrimaryClip(ClipData.newPlainText("SnapKit", code)); Toast.makeText(BaseActivity.this, T.t("copied"), Toast.LENGTH_SHORT).show(); }
        } });
        button(T.t("share"), new View.OnClickListener() { public void onClick(View v) {
            Intent i = new Intent(Intent.ACTION_SEND); i.setType("text/plain"); i.putExtra(Intent.EXTRA_TEXT, code);
            startActivity(Intent.createChooser(i, T.t("share")));
        } });
    }
    protected void editionPicker() {
        text(T.t("edition")).setTextSize(14);
        RadioGroup g = new RadioGroup(this);
        g.setOrientation(RadioGroup.HORIZONTAL);
        String cur = vals.containsKey("edition") ? vals.get("edition") : "2";
        String[] keys = {"ed_home", "ed_pro", "ed_business"};
        for (int i = 0; i < 3; i++) {
            final int ed = i + 1;
            RadioButton r = new RadioButton(this); r.setText(T.t(keys[i])); r.setId(1000 + ed); r.setTextSize(16);
            g.addView(r);
            if (cur.equals(Integer.toString(ed))) r.setChecked(true);
            r.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { vals.put("edition", Integer.toString(ed)); } });
        }
        body.addView(g);
    }
    protected void note(String s, boolean error) { vals.put("note", (error ? "!" : "") + s); }

    // ---- slow work off the main thread
    protected interface Task { Object run() throws Exception; }
    protected interface Done { void ok(Object r); }
    protected interface Fail { boolean failed(VaultException e); }
    @SuppressWarnings("deprecation")
    protected void work(final Task t, final Done d, final Fail f) {
        final ProgressDialog pd = ProgressDialog.show(this, null, T.t("working"), true, false);
        new Thread(new Runnable() { public void run() {
            Object r = null; Exception err = null;
            try { r = t.run(); } catch (Exception e) { err = e; }
            final Object fr = r; final Exception fe = err;
            runOnUiThread(new Runnable() { public void run() {
                try { pd.dismiss(); } catch (Exception ignored) {}
                if (fe == null) { d.ok(fr); return; }
                VaultException ve = fe instanceof VaultException ? (VaultException) fe : new VaultException(VaultException.IO, String.valueOf(fe));
                if (f == null || !f.failed(ve)) { note(errorText(ve), true); render(); }
            } });
        } }).start();
    }
    protected String errorText(VaultException e) {
        switch (e.code) {
            case VaultException.WRONG_PIN: return T.t("wrong_pin");
            case VaultException.TAMPERED: return T.t("tampered");
            case VaultException.ROLLBACK: return T.t("rollback");
            case VaultException.NO_CREDITS: return T.t("no_credits");
            default: return T.t("error") + e.detail;
        }
    }

    // ---- PIN screens
    private final Runnable createPinScreen = new Runnable() { public void run() {
        heading(T.t("create_pin_title"));
        field("pin1", T.t("pin"), F_PIN); field("pin2", T.t("pin_again"), F_PIN);
        if (!vault.strong()) text(T.t("weak_note"));
        button(T.t("save"), new View.OnClickListener() { public void onClick(View v) {
            final String a = val("pin1"), b = val("pin2");
            if (!Vault.pinOk(a)) { note(T.t("pin_rule"), true); render(); return; }
            if (!a.equals(b)) { note(T.t("pin_mismatch"), true); render(); return; }
            work(new Task() { public Object run() throws Exception { vault.create(a); opened(); return null; } },
                 new Done() { public void ok(Object r) { vals.clear(); home(); } }, null);
        } });
    } };
    private final Runnable unlockScreen = new Runnable() { public void run() {
        heading(T.t("unlock_title"));
        field("pin", T.t("pin"), F_PIN);
        button(T.t("unlock"), new View.OnClickListener() { public void onClick(View v) {
            long wait = (prefs.getLong("lockUntil", 0) - System.currentTimeMillis()) / 1000;
            if (wait > 0) { note(T.f("wait_s", wait + 1), true); render(); return; }
            final String pin = val("pin");
            work(new Task() { public Object run() throws Exception { vault.unlock(pin); opened(); return null; } },
                 new Done() { public void ok(Object r) {
                     prefs.edit().putInt("fails", 0).putLong("lockUntil", 0).apply();
                     boolean rep = vault.repaired; vals.clear();
                     if (rep) note(T.t("repaired"), false);
                     home();
                 } },
                 new Fail() { public boolean failed(VaultException e) {
                     if (e.code != VaultException.WRONG_PIN) return false;
                     int n = prefs.getInt("fails", 0) + 1;
                     long until = n >= 5 ? System.currentTimeMillis() + Math.min(3600000L, 30000L << Math.min(7, n - 5)) : 0;
                     prefs.edit().putInt("fails", n).putLong("lockUntil", until).apply();
                     vals.put("pin", ""); note(T.t("wrong_pin"), true); render(); return true;
                 } });
        } });
    } };
    protected final Runnable changePinScreen = new Runnable() { public void run() {
        heading(T.t("change_pin"));
        field("op", T.t("old_pin"), F_PIN); field("np1", T.t("new_pin"), F_PIN); field("np2", T.t("pin_again"), F_PIN);
        button(T.t("save"), new View.OnClickListener() { public void onClick(View v) {
            final String o = val("op"), a = val("np1"), b = val("np2");
            if (!Vault.pinOk(a)) { note(T.t("pin_rule"), true); render(); return; }
            if (!a.equals(b)) { note(T.t("pin_mismatch"), true); render(); return; }
            work(new Task() { public Object run() throws Exception { vault.changePin(o, a); return null; } },
                 new Done() { public void ok(Object r) { clearWork(); note(T.t("pin_changed"), false); home(); } }, null);
        } });
        backHome();
    } };
    protected void lockButton() { button(T.t("lock"), new View.OnClickListener() { public void onClick(View v) { lockNow(); } }); }

    // ---- "make a licence key" screen used by both apps
    protected interface KeyMaker { Issued make(String request, int edition, int expiry) throws VaultException; String after(); }
    protected void keyScreen(final KeyMaker km) {
        heading(T.t("make_key"));
        field("req", T.t("req_label"), F_CODE);
        pasteButton("req");
        editionPicker();
        field("exp", T.t("expiry_label"), F_TEXT);
        button(T.t("make"), new View.OnClickListener() { public void onClick(View v) {
            final String req = val("req"), exp = val("exp");
            Lic.Request q = new Lic.Request();
            int rr = Lic.requestParse(req, q);
            if (rr != 0) { vals.remove("key"); note(T.t(rr == 2 ? "typo_request" : "bad_request"), true); render(); return; }
            final int day = exp.isEmpty() ? 0 : Lic.parseDay(exp);
            if (!exp.isEmpty() && day == 0) { note(T.t("bad_date"), true); render(); return; }
            final int ed = Integer.parseInt(vals.containsKey("edition") ? vals.get("edition") : "2");
            work(new Task() { public Object run() throws Exception { return km.make(req, ed, day); } },
                 new Done() { public void ok(Object r) {
                     Issued x = (Issued) r;
                     vals.put("key", x.text);
                     vals.put("keymsg", (x.reused ? T.t("key_reused") + "\n" : "") + T.f("key_ready", x.serial) + "\n" + km.after());
                     render();
                 } }, null);
        } });
        String key = vals.get("key");
        if (key != null) { text(vals.get("keymsg")).setTypeface(Typeface.DEFAULT_BOLD); codeBox(key); }
        backHome();
    }
    protected String historyLine(Issued x) {
        String ed = x.edition == 1 ? T.t("ed_home") : x.edition == 3 ? T.t("ed_business") : T.t("ed_pro");
        String date = android.text.format.DateFormat.format("yyyy-MM-dd", x.time * 1000).toString();
        return "#" + x.serial + "  " + date + "  " + ed + (x.expiry != 0 ? "  -> " + Lic.dayText(x.expiry) : "") + "\n" + x.request;
    }
}
