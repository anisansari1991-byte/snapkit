// SnapKit GUI (SnapKit.exe) - Win32 API only, no third-party libraries. Windows 7..11, 32 and 64 bit.
// Copyright (c) 2026 Anis Ansari (anis.ansari1991@gmail.com). Developed by Anis Ansari. Written from scratch.
//
// The GUI drives the CLI engine (snapkit64.exe / snapkit32.exe next to it) with machine readable output
// (--tsv), so every action the GUI takes is the same tested code path as the command line.
// Languages: English and Arabic, switched live in the same window. Arabic uses a mirrored right-to-left layout
// (WS_EX_LAYOUTRTL on the main window and every control, rebuilt in place on each switch).
//
//   SnapKit.exe                 normal start
//   SnapKit.exe --lang ar|en    start in a language (otherwise the last one used)
//   SnapKit.exe --selftest [f]  headless test: English -> Arabic -> English, checks RTL flags + credits, exit 0 = pass
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <cstdio>
#include <cstdarg>
#include <cwchar>
#include <string>
#include <vector>
#include <functional>

static const wchar_t* APP_CLASS = L"SnapKitMain";
static const wchar_t* DLG_CLASS = L"SnapKitDialog";
static const wchar_t* CREDIT    = L"Developed by Anis Ansari";
static const wchar_t* EMAIL     = L"anis.ansari1991@gmail.com";

// ---------------------------------------------------------------- strings (English, Arabic)
enum Str {
    S_TITLE, S_REFRESH, S_CREATE, S_VERIFY, S_RESTORE, S_BROWSE, S_DELETE, S_LABEL, S_LOCK, S_PASSWORD, S_STORES, S_ABOUT, S_LANG,
    S_COL_NUM, S_COL_DATE, S_COL_DRIVE, S_COL_SIZE, S_COL_LABEL, S_COL_STATUS, S_LOCKED, S_ENCRYPTED, S_INCOMPLETE,
    S_READY, S_WORKING, S_DONE, S_FAILED, S_SELECT_FIRST, S_ENTER_PW, S_WRONG_PW, S_CONFIRM_RESTORE, S_CONFIRM_WINRESTORE,
    S_CONFIRM_DELETE, S_CHOOSE_DRIVES, S_ENCRYPT, S_LABEL_PROMPT, S_OKBTN, S_CANCEL, S_CLOSE, S_EXTRACT, S_UP, S_OPEN, S_NAME,
    S_TYPE, S_FOLDER, S_FILE, S_CHOOSE_DEST, S_NEW_PW, S_CONFIRM_PW, S_CUR_PW, S_PW_MISMATCH, S_PW_SET_BTN, S_PW_CLEAR_BTN,
    S_PW_RESET_BTN, S_PW_IS_SET, S_PW_NOT_SET, S_RESET_INFO, S_RESET_CODE, S_REQUEST_CODE, S_FOOTER, S_ABOUT_TEXT, S_NO_DRIVES,
    S_STORES_TITLE, S_EXTRACTED, S_LOCKED_NO_DELETE, S_ENGINE_MISSING, S_SNAPSHOT, S_SIZE_COL,
    S_COUNT
};
struct StrRow { Str id; const wchar_t* en; const wchar_t* ar; };
static const StrRow STRINGS[] = {
    {S_TITLE, L"SnapKit 0.5a - Developed by Anis Ansari", L"SnapKit 0.5a - تطوير أنيس أنصاري - Developed by Anis Ansari"},
    {S_REFRESH, L"Refresh", L"تحديث"},
    {S_CREATE, L"Create snapshot...", L"إنشاء لقطة..."},
    {S_VERIFY, L"Verify", L"تحقق"},
    {S_RESTORE, L"Restore...", L"استعادة..."},
    {S_BROWSE, L"Browse files...", L"استعراض الملفات..."},
    {S_DELETE, L"Delete", L"حذف"},
    {S_LABEL, L"Label...", L"تسمية..."},
    {S_LOCK, L"Lock / Unlock", L"قفل / فتح القفل"},
    {S_PASSWORD, L"Password...", L"كلمة المرور..."},
    {S_STORES, L"Stores && disks", L"المخازن والأقراص"},
    {S_ABOUT, L"About", L"حول"},
    {S_LANG, L"العربية", L"English"},
    {S_COL_NUM, L"#", L"#"},
    {S_COL_DATE, L"Date", L"التاريخ"},
    {S_COL_DRIVE, L"Drive", L"القرص"},
    {S_COL_SIZE, L"Size", L"الحجم"},
    {S_COL_LABEL, L"Label", L"التسمية"},
    {S_COL_STATUS, L"Status", L"الحالة"},
    {S_LOCKED, L"Locked", L"مقفلة"},
    {S_ENCRYPTED, L"Encrypted", L"مشفرة"},
    {S_INCOMPLETE, L"Incomplete", L"غير مكتملة"},
    {S_READY, L"Ready", L"جاهز"},
    {S_WORKING, L"Working...", L"جارٍ التنفيذ..."},
    {S_DONE, L"Done.", L"تم بنجاح."},
    {S_FAILED, L"Failed (code %d).", L"فشلت العملية (الرمز %d)."},
    {S_SELECT_FIRST, L"Select a snapshot first.", L"اختر لقطة أولاً."},
    {S_ENTER_PW, L"Enter the restore password:", L"أدخل كلمة مرور الاستعادة:"},
    {S_WRONG_PW, L"Wrong password.", L"كلمة المرور غير صحيحة."},
    {S_CONFIRM_RESTORE, L"Restore snapshot %ls onto drive %ls?\nALL data on that drive will be replaced.",
                        L"هل تريد استعادة اللقطة %ls على القرص %ls؟\nسيتم استبدال جميع البيانات الموجودة على هذا القرص."},
    {S_CONFIRM_WINRESTORE, L"Drive %ls is the running Windows drive. It is restored from SnapKit Restore at the next start.\nRestart into SnapKit Restore now?",
                           L"القرص %ls هو قرص ويندوز قيد التشغيل، وتتم استعادته من SnapKit Restore عند بدء التشغيل التالي.\nهل تريد إعادة التشغيل إلى SnapKit Restore الآن؟"},
    {S_CONFIRM_DELETE, L"Delete snapshot %ls?", L"هل تريد حذف اللقطة %ls؟"},
    {S_CHOOSE_DRIVES, L"Drives to snapshot:", L"الأقراص المراد أخذ لقطة لها:"},
    {S_ENCRYPT, L"Encrypt (AES-256, needs a restore password)", L"تشفير (AES-256، يتطلب كلمة مرور الاستعادة)"},
    {S_LABEL_PROMPT, L"Label:", L"التسمية:"},
    {S_OKBTN, L"OK", L"موافق"},
    {S_CANCEL, L"Cancel", L"إلغاء"},
    {S_CLOSE, L"Close", L"إغلاق"},
    {S_EXTRACT, L"Extract...", L"استخراج..."},
    {S_UP, L"Up", L"للأعلى"},
    {S_OPEN, L"Open", L"فتح"},
    {S_NAME, L"Name", L"الاسم"},
    {S_TYPE, L"Type", L"النوع"},
    {S_FOLDER, L"Folder", L"مجلد"},
    {S_FILE, L"File", L"ملف"},
    {S_CHOOSE_DEST, L"Choose where to put the restored files", L"اختر مكان حفظ الملفات المستعادة"},
    {S_NEW_PW, L"New password:", L"كلمة المرور الجديدة:"},
    {S_CONFIRM_PW, L"Repeat new password:", L"أعد إدخال كلمة المرور الجديدة:"},
    {S_CUR_PW, L"Current password:", L"كلمة المرور الحالية:"},
    {S_PW_MISMATCH, L"The two passwords are different.", L"كلمتا المرور غير متطابقتين."},
    {S_PW_SET_BTN, L"Set / change", L"تعيين / تغيير"},
    {S_PW_CLEAR_BTN, L"Remove", L"إزالة"},
    {S_PW_RESET_BTN, L"Forgot password", L"نسيت كلمة المرور"},
    {S_PW_IS_SET, L"A restore password is set. It is needed for restore and delete.", L"تم تعيين كلمة مرور للاستعادة، وهي مطلوبة للاستعادة والحذف."},
    {S_PW_NOT_SET, L"No restore password is set.", L"لم يتم تعيين كلمة مرور للاستعادة."},
    {S_RESET_INFO, L"Send the request code to Anis Ansari (anis.ansari1991@gmail.com) and type the reset code you get back. Leave the new password empty to remove the password.",
                   L"أرسل رمز الطلب إلى أنيس أنصاري (anis.ansari1991@gmail.com) ثم اكتب رمز إعادة التعيين الذي تتلقاه. اترك كلمة المرور الجديدة فارغة لإزالة كلمة المرور."},
    {S_RESET_CODE, L"Reset code:", L"رمز إعادة التعيين:"},
    {S_REQUEST_CODE, L"Request code:", L"رمز الطلب:"},
    {S_FOOTER, L"Developed by Anis Ansari  -  anis.ansari1991@gmail.com", L"تطوير أنيس أنصاري  -  Developed by Anis Ansari  -  anis.ansari1991@gmail.com"},
    {S_ABOUT_TEXT, L"SnapKit 0.5a - driver-free snapshot & restore for Windows 7 to 11\n\nDeveloped by Anis Ansari\nanis.ansari1991@gmail.com",
                   L"SnapKit 0.5a - لقطات واستعادة بدون تعريفات لنظام ويندوز 7 إلى 11\n\nتطوير أنيس أنصاري\nDeveloped by Anis Ansari\nanis.ansari1991@gmail.com"},
    {S_NO_DRIVES, L"Select at least one drive.", L"اختر قرصاً واحداً على الأقل."},
    {S_STORES_TITLE, L"Stores and disks", L"المخازن والأقراص"},
    {S_EXTRACTED, L"Extraction finished.", L"اكتمل الاستخراج."},
    {S_LOCKED_NO_DELETE, L"This snapshot is locked. Unlock it first.", L"هذه اللقطة مقفلة. افتح القفل أولاً."},
    {S_ENGINE_MISSING, L"SnapKit engine not found: %ls", L"لم يتم العثور على محرك SnapKit: %ls"},
    {S_SNAPSHOT, L"Snapshot", L"اللقطة"},
    {S_SIZE_COL, L"Size", L"الحجم"},
};
static int g_lang = 0;                       // 0 English, 1 Arabic
static const wchar_t* T(Str id) {
    for (auto& r : STRINGS) if (r.id == id) return g_lang ? r.ar : r.en;
    return L"?";
}
static std::wstring F(Str id, ...) {
    wchar_t buf[2048]; va_list ap; va_start(ap, id); vswprintf(buf, 2048, T(id), ap); va_end(ap);
    return buf;
}

// ---------------------------------------------------------------- engine (CLI) runner
static std::wstring exeDir() {
    wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p; return s.substr(0, s.find_last_of(L'\\'));
}
static bool os64() {
#ifdef _WIN64
    return true;
#else
    typedef BOOL (WINAPI *F_)(HANDLE, PBOOL);
    F_ f = (F_)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    BOOL w = FALSE; if (f) f(GetCurrentProcess(), &w); return w != FALSE;
#endif
}
static std::wstring enginePath() {
    wchar_t e[MAX_PATH] = {0};
    if (GetEnvironmentVariableW(L"SK_ENGINE", e, MAX_PATH)) return e;
    return exeDir() + (os64() ? L"\\snapkit64.exe" : L"\\snapkit32.exe");
}
static std::wstring fromUtf8(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n); return w;
}
static std::string toUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0); WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr); return s;
}
// optional start-up trace for CI diagnostics: set SK_GUI_TRACE=<file>
static void trace(const std::wstring& t) {
    wchar_t p[MAX_PATH] = {0};
    if (!GetEnvironmentVariableW(L"SK_GUI_TRACE", p, MAX_PATH)) return;
    HANDLE f = CreateFileW(p, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    std::string u = toUtf8(t + L"\r\n"); DWORD w; WriteFile(f, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(f);
}
static std::wstring hexPw(const std::wstring& pw) {   // passed as SK_PASSWORD=hex:..., never on the command line
    std::string u = toUtf8(pw); static const wchar_t* H = L"0123456789abcdef"; std::wstring r = L"hex:";
    for (unsigned char c : u) { r += H[c >> 4]; r += H[c & 15]; }
    return r;
}
static std::wstring quoteArg(const std::wstring& a) {
    std::wstring r = L"\"";
    for (wchar_t c : a) { if (c == L'"') r += L"\\\""; else r += c; }
    if (!r.empty() && r.back() == L'\\') r += L'\\';
    return r + L"\"";
}
typedef std::vector<std::pair<std::wstring, std::wstring>> EnvList;
static int runEngine(const std::wstring& args, std::wstring& out, const EnvList& env = {}, std::function<void(const std::wstring&)> onLine = nullptr) {
    out.clear();
    std::wstring exe = enginePath();
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) { out = F(S_ENGINE_MISSING, exe.c_str()); return -1; }
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = quoteArg(exe) + L" " + args;
    for (auto& e : env) SetEnvironmentVariableW(e.first.c_str(), e.second.c_str());
    SetEnvironmentVariableW(L"SK_GUI", L"1");
    BOOL ok = CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    for (auto& e : env) SetEnvironmentVariableW(e.first.c_str(), nullptr);   // child has its own copy; do not keep secrets around
    CloseHandle(wr); if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) { CloseHandle(rd); out = L"cannot start " + exe; return -1; }
    std::string all, acc; char b[4096]; DWORD n;
    while (ReadFile(rd, b, sizeof(b), &n, nullptr) && n) {
        all.append(b, n);
        if (onLine) {
            acc.append(b, n);
            size_t p;
            while ((p = acc.find_first_of("\r\n")) != std::string::npos) {
                std::string l = acc.substr(0, p); acc.erase(0, p + 1);
                if (!l.empty()) onLine(fromUtf8(l));
            }
        }
    }
    if (onLine && !acc.empty()) onLine(fromUtf8(acc));
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    out = fromUtf8(all);
    return (int)code;
}
static std::vector<std::wstring> splitLines(const std::wstring& s) {
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : s) { if (c == L'\n') { if (!cur.empty() && cur.back() == L'\r') cur.pop_back(); v.push_back(cur); cur.clear(); } else cur += c; }
    if (!cur.empty()) v.push_back(cur);
    return v;
}
static std::vector<std::wstring> splitTab(const std::wstring& s) {
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : s) { if (c == L'\t') { v.push_back(cur); cur.clear(); } else cur += c; }
    v.push_back(cur); return v;
}

// ---------------------------------------------------------------- main window state
enum { ID_LIST = 100, ID_LOG, ID_STATUS, ID_BTN0 = 200 };
static const Str BUTTONS[] = { S_REFRESH, S_CREATE, S_VERIFY, S_RESTORE, S_BROWSE, S_DELETE, S_LABEL, S_LOCK, S_PASSWORD, S_STORES, S_ABOUT, S_LANG };
static const int NBUTTONS = sizeof(BUTTONS) / sizeof(BUTTONS[0]);
static HWND g_main, g_list, g_log, g_status, g_btn[NBUTTONS];
static HFONT g_font, g_mono;
static bool g_busy = false, g_selftest = false;
struct Row { std::wstring num, date, drive, label, path; unsigned long long size = 0; bool locked = false, enc = false, complete = true; };
static std::vector<Row> g_rows;
static const UINT WM_APP_LOG = WM_APP + 1, WM_APP_DONE = WM_APP + 2, WM_APP_START = WM_APP + 3, WM_APP_STATUS = WM_APP + 4;

static DWORD rtlEx() { return g_lang ? WS_EX_LAYOUTRTL : 0; }
static UINT mbFlags() { return g_lang ? (MB_RTLREADING | MB_RIGHT) : 0; }
static int msg(HWND owner, const std::wstring& text, UINT flags) { return MessageBoxW(owner, text.c_str(), L"SnapKit", flags | mbFlags()); }
static void setStatus(const std::wstring& s) { if (g_status) SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)s.c_str()); }
static void appendLog(const std::wstring& s) {
    if (!g_log) return;
    int len = GetWindowTextLengthW(g_log);
    if (len > 200000) { SetWindowTextW(g_log, L""); len = 0; }
    SendMessageW(g_log, EM_SETSEL, len, len);
    std::wstring t = s + L"\r\n";
    SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)t.c_str());
}
static std::wstring sizeText(unsigned long long b) {
    wchar_t buf[32];
    if (b >= 1073741824ull) swprintf(buf, 32, L"%.2f GB", b / 1073741824.0); else swprintf(buf, 32, L"%.1f MB", b / 1048576.0);
    return buf;
}

static void fillList() {
    if (!g_list) return;
    ListView_DeleteAllItems(g_list);
    for (size_t i = 0; i < g_rows.size(); ++i) {
        const Row& r = g_rows[i];
        LVITEMW it{}; it.mask = LVIF_TEXT | LVIF_PARAM; it.iItem = (int)i; it.pszText = (LPWSTR)r.num.c_str(); it.lParam = (LPARAM)i;
        int idx = (int)SendMessageW(g_list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        std::wstring st;
        if (r.locked) st += T(S_LOCKED);
        if (r.enc) { if (!st.empty()) st += L", "; st += T(S_ENCRYPTED); }
        if (!r.complete) { if (!st.empty()) st += L", "; st += T(S_INCOMPLETE); }
        std::wstring sz = sizeText(r.size);
        const std::wstring* cols[] = { &r.date, &r.drive, &sz, &r.label, &st };
        for (int c = 0; c < 5; ++c) {
            LVITEMW s{}; s.iSubItem = c + 1; s.pszText = (LPWSTR)cols[c]->c_str();
            SendMessageW(g_list, LVM_SETITEMTEXTW, idx, (LPARAM)&s);
        }
    }
}
static void refresh() {
    if (g_selftest) return;
    std::wstring out;
    int rc = runEngine(L"list --tsv", out);
    g_rows.clear();
    if (rc != 0) { appendLog(out); fillList(); setStatus(T(S_READY)); return; }
    for (auto& l : splitLines(out)) {
        auto f = splitTab(l);
        if (f.size() < 9) continue;
        Row r; r.num = f[0]; r.date = f[1]; r.drive = f[2]; r.size = _wcstoui64(f[3].c_str(), nullptr, 10); r.label = f[4];
        r.locked = f[5] == L"1"; r.enc = f[6] == L"1"; r.complete = f[7] == L"1"; r.path = f[8];
        g_rows.push_back(r);
    }
    fillList();
    setStatus(T(S_READY));
}
static int selectedRow() {
    if (!g_list) return -1;
    int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (i < 0) return -1;
    LVITEMW it{}; it.mask = LVIF_PARAM; it.iItem = i;
    SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it);
    return (int)it.lParam;
}

// ---------------------------------------------------------------- layout + live language switch
static void layout() {
    if (!g_main || !g_status || !g_list || !g_log) return;
    RECT rc; GetClientRect(g_main, &rc);
    int W = rc.right, H = rc.bottom, m = 8, bh = 30, perRow = 6;
    int bw = (W - m * (perRow + 1)) / perRow; if (bw < 60) bw = 60;
    for (int i = 0; i < NBUTTONS; ++i)
        MoveWindow(g_btn[i], m + (i % perRow) * (bw + m), m + (i / perRow) * (bh + 6), bw, bh, TRUE);
    int top = m + 2 * (bh + 6) + 4;
    SendMessageW(g_status, WM_SIZE, 0, 0);
    RECT sr{0, 0, 0, 0}; GetWindowRect(g_status, &sr); int sh = sr.bottom - sr.top;
    int logH = 150;
    int listH = H - top - logH - sh - 3 * m; if (listH < 80) listH = 80;
    MoveWindow(g_list, m, top, W - 2 * m, listH, TRUE);
    MoveWindow(g_log, m, top + listH + m, W - 2 * m, logH, TRUE);
    int parts[2] = { W / 3, -1 };
    SendMessageW(g_status, SB_SETPARTS, 2, (LPARAM)parts);
}
static void buildControls() {
    HINSTANCE hi = GetModuleHandleW(nullptr);
    for (int i = 0; i < NBUTTONS; ++i) {
        g_btn[i] = CreateWindowExW(rtlEx(), L"BUTTON", T(BUTTONS[i]), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                   0, 0, 10, 10, g_main, (HMENU)(INT_PTR)(ID_BTN0 + i), hi, nullptr);
        SendMessageW(g_btn[i], WM_SETFONT, (WPARAM)g_font, TRUE);
    }
    g_list = CreateWindowExW(WS_EX_CLIENTEDGE | rtlEx(), WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                             0, 0, 10, 10, g_main, (HMENU)ID_LIST, hi, nullptr);
    SendMessageW(g_list, WM_SETFONT, (WPARAM)g_font, TRUE);
    ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    const Str cols[] = { S_COL_NUM, S_COL_DATE, S_COL_DRIVE, S_COL_SIZE, S_COL_LABEL, S_COL_STATUS };
    const int widths[] = { 40, 140, 60, 90, 260, 160 };
    for (int c = 0; c < 6; ++c) {
        LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM; col.pszText = (LPWSTR)T(cols[c]); col.cx = widths[c]; col.iSubItem = c;
        SendMessageW(g_list, LVM_INSERTCOLUMNW, c, (LPARAM)&col);
    }
    g_log = CreateWindowExW(WS_EX_CLIENTEDGE | rtlEx(), L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                            0, 0, 10, 10, g_main, (HMENU)ID_LOG, hi, nullptr);
    SendMessageW(g_log, WM_SETFONT, (WPARAM)g_mono, TRUE);
    g_status = CreateWindowExW(rtlEx(), STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, g_main, (HMENU)ID_STATUS, hi, nullptr);
    SendMessageW(g_status, WM_SETFONT, (WPARAM)g_font, TRUE);
    layout();
    setStatus(g_busy ? T(S_WORKING) : T(S_READY));
    SendMessageW(g_status, SB_SETTEXTW, 1, (LPARAM)T(S_FOOTER));
    SetWindowTextW(g_main, T(S_TITLE));
    for (int i = 0; i < NBUTTONS; ++i) EnableWindow(g_btn[i], !g_busy || BUTTONS[i] == S_LANG || BUTTONS[i] == S_ABOUT);
}
static void setLanguage(int lang) {
    std::wstring logText;
    if (g_log) { int n = GetWindowTextLengthW(g_log); logText.resize(n + 1); GetWindowTextW(g_log, &logText[0], n + 1); logText.resize(n); }
    int sel = selectedRow();
    g_lang = lang;
    for (int i = 0; i < NBUTTONS; ++i) { if (g_btn[i]) DestroyWindow(g_btn[i]); g_btn[i] = nullptr; }
    if (g_list) DestroyWindow(g_list);
    if (g_log) DestroyWindow(g_log);
    if (g_status) DestroyWindow(g_status);
    g_list = g_log = g_status = nullptr;
    LONG_PTR ex = GetWindowLongPtrW(g_main, GWL_EXSTYLE);
    ex = lang ? (ex | WS_EX_LAYOUTRTL) : (ex & ~(LONG_PTR)WS_EX_LAYOUTRTL);
    SetWindowLongPtrW(g_main, GWL_EXSTYLE, ex);
    buildControls();
    SetWindowTextW(g_log, logText.c_str());
    fillList();
    if (sel >= 0) ListView_SetItemState(g_list, sel, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    InvalidateRect(g_main, nullptr, TRUE);
    HKEY k;
    if (!g_selftest && RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\SnapKit", 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) == ERROR_SUCCESS) {
        DWORD v = (DWORD)lang; RegSetValueExW(k, L"Language", 0, REG_DWORD, (const BYTE*)&v, sizeof(v)); RegCloseKey(k);
    }
}

// ---------------------------------------------------------------- modal dialogs (built in code, so they mirror for Arabic)
struct DlgState {
    std::vector<HWND> edits; std::vector<std::wstring> values;
    HWND list = nullptr, check = nullptr; bool checked = false; std::vector<bool> listChecks;
    int result = 0; bool done = false;
    std::function<bool(HWND, int)> onCommand;    // return true to close with that id
};
static LRESULT CALLBACK DlgProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    DlgState* st = (DlgState*)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (m) {
    case WM_COMMAND:
        if (st && HIWORD(w) == BN_CLICKED) {
            int id = LOWORD(w);
            if (id == IDOK || id == IDCANCEL || id >= 300) {
                st->values.clear();
                for (HWND e : st->edits) { int n = GetWindowTextLengthW(e); std::wstring s(n + 1, 0); GetWindowTextW(e, &s[0], n + 1); s.resize(n); st->values.push_back(s); }
                if (st->check) st->checked = SendMessageW(st->check, BM_GETCHECK, 0, 0) == BST_CHECKED;
                if (st->list) { st->listChecks.clear(); int n = ListView_GetItemCount(st->list); for (int i = 0; i < n; ++i) st->listChecks.push_back(ListView_GetCheckState(st->list, i) != 0); }
                if (st->onCommand && !st->onCommand(h, id)) return 0;
                st->result = id; st->done = true;
            }
        }
        return 0;
    case WM_NOTIFY:
        if (st && st->onCommand && ((NMHDR*)l)->code == NM_DBLCLK) { st->onCommand(h, 299); }
        return 0;
    case WM_CLOSE:
        if (st) { st->result = IDCANCEL; st->done = true; }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND newDialog(HWND owner, const std::wstring& title, int w, int h, DlgState* st) {
    RECT r{0, 0, w, h}; AdjustWindowRectEx(&r, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME);
    RECT o; GetWindowRect(owner, &o);
    int W = r.right - r.left, H = r.bottom - r.top;
    HWND d = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT | rtlEx(), DLG_CLASS, title.c_str(), WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             o.left + ((o.right - o.left) - W) / 2, o.top + ((o.bottom - o.top) - H) / 2, W, H, owner, nullptr, GetModuleHandleW(nullptr), nullptr);
    SetWindowLongPtrW(d, GWLP_USERDATA, (LONG_PTR)st);
    return d;
}
static HWND addCtl(HWND d, const wchar_t* cls, const std::wstring& text, DWORD style, int x, int y, int w, int h, int id, DWORD ex = 0) {
    HWND c = CreateWindowExW(ex | rtlEx(), cls, text.c_str(), WS_CHILD | WS_VISIBLE | style, x, y, w, h, d, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}
static int runModal(HWND owner, HWND d, DlgState& st) {
    EnableWindow(owner, FALSE);
    ShowWindow(d, SW_SHOW);
    if (!st.edits.empty()) SetFocus(st.edits[0]);
    MSG mm;
    while (!st.done) {
        BOOL r = GetMessageW(&mm, nullptr, 0, 0);
        if (r <= 0) { PostQuitMessage((int)mm.wParam); st.result = IDCANCEL; break; }
        if (mm.message == WM_KEYDOWN && mm.wParam == VK_ESCAPE) { st.result = IDCANCEL; st.done = true; break; }
        if (!IsDialogMessageW(d, &mm)) { TranslateMessage(&mm); DispatchMessageW(&mm); }
    }
    EnableWindow(owner, TRUE);
    DestroyWindow(d);
    SetForegroundWindow(owner);
    return st.result;
}
struct FieldSpec { std::wstring label; bool password; std::wstring initial; };
// text + edit fields + buttons; returns pressed id (IDOK, IDCANCEL or an extra id >= 300); values in st.values
static int formDialog(HWND owner, const std::wstring& title, const std::wstring& text, const std::vector<FieldSpec>& fields,
                      std::vector<std::wstring>& values, const std::vector<std::pair<int, std::wstring>>& extra = {}, const std::wstring& readonlyText = L"",
                      bool showOkCancel = true) {
    DlgState st;
    int W = 460, y = 12, textH = text.empty() ? 0 : (text.size() > 90 ? 60 : 36);
    int H = 12 + textH + (readonlyText.empty() ? 0 : 34) + (int)fields.size() * 52 + 56;
    HWND d = newDialog(owner, title, W, H, &st);
    if (textH) { addCtl(d, L"STATIC", text, 0, 12, y, W - 24, textH, -1); y += textH; }
    if (!readonlyText.empty()) { HWND e = addCtl(d, L"EDIT", readonlyText, ES_READONLY | ES_AUTOHSCROLL | WS_TABSTOP, 12, y + 4, W - 24, 24, -1, WS_EX_CLIENTEDGE); SendMessageW(e, WM_SETFONT, (WPARAM)g_mono, TRUE); y += 34; }
    for (auto& f : fields) {
        addCtl(d, L"STATIC", f.label, 0, 12, y + 4, W - 24, 20, -1);
        HWND e = addCtl(d, L"EDIT", f.initial, WS_TABSTOP | ES_AUTOHSCROLL | (f.password ? ES_PASSWORD : 0), 12, y + 24, W - 24, 24, -1, WS_EX_CLIENTEDGE);
        st.edits.push_back(e); y += 52;
    }
    std::vector<std::pair<int, std::wstring>> btns;
    if (showOkCancel) { btns.push_back({IDOK, T(S_OKBTN)}); }
    for (auto& b : extra) btns.push_back(b);
    btns.push_back({IDCANCEL, showOkCancel ? T(S_CANCEL) : T(S_CLOSE)});
    int bw = 120, x = W - 12 - (int)btns.size() * (bw + 8) + 8;
    for (auto& b : btns) { addCtl(d, L"BUTTON", b.second, WS_TABSTOP | (b.first == IDOK ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON), x, H - 44, bw, 30, b.first); x += bw + 8; }
    int r = runModal(owner, d, st);
    values = st.values;
    return r;
}
static void textDialog(HWND owner, const std::wstring& title, const std::wstring& text) {
    DlgState st; int W = 760, H = 460;
    HWND d = newDialog(owner, title, W, H, &st);
    std::wstring t; for (wchar_t c : text) { if (c == L'\n') t += L"\r\n"; else if (c != L'\r') t += c; }
    HWND e = addCtl(d, L"EDIT", t, ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP, 12, 12, W - 24, H - 70, -1, WS_EX_CLIENTEDGE);
    SendMessageW(e, WM_SETFONT, (WPARAM)g_mono, TRUE);
    addCtl(d, L"BUTTON", T(S_CLOSE), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 132, H - 44, 120, 30, IDCANCEL);
    runModal(owner, d, st);
}
static bool askPassword(HWND owner, std::wstring& pw) {
    std::vector<std::wstring> v;
    if (formDialog(owner, T(S_PASSWORD), L"", {{T(S_ENTER_PW), true, L""}}, v) != IDOK || v.empty()) return false;
    pw = v[0]; return true;
}
static bool passwordIsSet() { std::wstring o; return runEngine(L"password status", o) == 0; }
// password gate for restore / delete: empty env when none is set
static bool passwordEnv(HWND owner, EnvList& env) {
    if (!passwordIsSet()) return true;
    for (int i = 0; i < 3; ++i) {
        std::wstring pw;
        if (!askPassword(owner, pw)) return false;
        std::wstring o;
        if (runEngine(L"password check", o, {{L"SK_PASSWORD", hexPw(pw)}}) == 0) { env.push_back({L"SK_PASSWORD", hexPw(pw)}); return true; }
        msg(owner, T(S_WRONG_PW), MB_ICONWARNING);
    }
    return false;
}

// ---------------------------------------------------------------- background jobs
struct Job { std::wstring args; EnvList env; };
static DWORD WINAPI jobThread(LPVOID p) {
    Job* j = (Job*)p; std::wstring out;
    int rc = runEngine(j->args, out, j->env, [](const std::wstring& l) {
        bool progress = l.size() > 3 && l[0] == L' ' && l[1] == L' ' && l.find(L'%') != std::wstring::npos;
        PostMessageW(g_main, progress ? WM_APP_STATUS : WM_APP_LOG, 0, (LPARAM)new std::wstring(l));
    });
    for (auto& e : j->env) SecureZeroMemory(&e.second[0], e.second.size() * sizeof(wchar_t));
    delete j;
    PostMessageW(g_main, WM_APP_DONE, (WPARAM)rc, 0);
    return 0;
}
static void startJob(const std::wstring& args, const EnvList& env = {}) {
    g_busy = true;
    for (int i = 0; i < NBUTTONS; ++i) EnableWindow(g_btn[i], BUTTONS[i] == S_LANG || BUTTONS[i] == S_ABOUT);
    setStatus(T(S_WORKING));
    appendLog(L"> snapkit " + args);
    Job* j = new Job{args, env};
    HANDLE t = CreateThread(nullptr, 0, jobThread, j, 0, nullptr);
    if (t) CloseHandle(t); else { delete j; g_busy = false; }
}

// ---------------------------------------------------------------- actions
static bool needSel(int& r) {
    r = selectedRow();
    if (r < 0 || r >= (int)g_rows.size()) { msg(g_main, T(S_SELECT_FIRST), MB_ICONINFORMATION); return false; }
    return true;
}
static void actCreate() {
    std::wstring out;
    runEngine(L"volumes --tsv", out);
    std::vector<std::wstring> letters;
    for (auto& l : splitLines(out)) { auto f = splitTab(l); if (f.size() >= 4 && !f[0].empty() && _wcsicmp(f[2].c_str(), L"NTFS") == 0 && _wcsicmp(f[1].c_str(), L"SNAPSTORE") != 0) letters.push_back(f[0] + L"  " + f[1]); }
    DlgState st; int W = 460, H = 380;
    HWND d = newDialog(g_main, T(S_CREATE), W, H, &st);
    addCtl(d, L"STATIC", T(S_CHOOSE_DRIVES), 0, 12, 12, W - 24, 20, -1);
    st.list = addCtl(d, WC_LISTVIEWW, L"", LVS_REPORT | LVS_NOCOLUMNHEADER | LVS_SINGLESEL | WS_TABSTOP, 12, 34, W - 24, 160, -1, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(st.list, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT);
    LVCOLUMNW col{}; col.mask = LVCF_WIDTH; col.cx = W - 50; SendMessageW(st.list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    for (size_t i = 0; i < letters.size(); ++i) { LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = (int)i; it.pszText = (LPWSTR)letters[i].c_str(); SendMessageW(st.list, LVM_INSERTITEMW, 0, (LPARAM)&it); }
    addCtl(d, L"STATIC", T(S_LABEL_PROMPT), 0, 12, 204, W - 24, 20, -1);
    st.edits.push_back(addCtl(d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 12, 226, W - 24, 24, -1, WS_EX_CLIENTEDGE));
    st.check = addCtl(d, L"BUTTON", T(S_ENCRYPT), WS_TABSTOP | BS_AUTOCHECKBOX, 12, 262, W - 24, 24, -1);
    addCtl(d, L"BUTTON", T(S_OKBTN), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 264, H - 44, 120, 30, IDOK);
    addCtl(d, L"BUTTON", T(S_CANCEL), WS_TABSTOP, W - 136, H - 44, 120, 30, IDCANCEL);
    st.onCommand = [&](HWND h, int id) {
        if (id != IDOK) return true;
        for (bool b : st.listChecks) if (b) return true;
        msg(h, T(S_NO_DRIVES), MB_ICONINFORMATION); st.done = false; return false;
    };
    if (runModal(g_main, d, st) != IDOK) return;
    std::wstring args = L"create";
    for (size_t i = 0; i < letters.size() && i < st.listChecks.size(); ++i) if (st.listChecks[i]) args += L" " + letters[i].substr(0, 2);
    args += L" --keep 0";
    if (!st.values.empty() && !st.values[0].empty()) args += L" --desc " + quoteArg(st.values[0]);
    if (st.checked) args += L" --encrypt";
    startJob(args);
}
static void actVerify() { int r; if (!needSel(r)) return; startJob(L"verify " + g_rows[r].num); }
static void actRestore() {
    int r; if (!needSel(r)) return;
    const Row& row = g_rows[r];
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    bool windowsDrive = !row.drive.empty() && towupper(row.drive[0]) == towupper(win[0]);
    EnvList env;
    if (windowsDrive) {
        if (msg(g_main, F(S_CONFIRM_WINRESTORE, row.drive.c_str()), MB_YESNO | MB_ICONWARNING) != IDYES) return;
        if (!passwordEnv(g_main, env)) return;          // the restore menu asks again before it writes anything
        std::wstring o;
        int rc = runEngine(L"restore-at-boot", o, env);
        appendLog(o);
        if (rc == 0) { STARTUPINFOW si{sizeof(si)}; PROCESS_INFORMATION pi{}; wchar_t cmd[] = L"shutdown.exe /r /t 5 /c \"SnapKit Restore\"";
                       if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } }
        else msg(g_main, F(S_FAILED, rc), MB_ICONERROR);
        return;
    }
    if (msg(g_main, F(S_CONFIRM_RESTORE, row.num.c_str(), row.drive.c_str()), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    if (!passwordEnv(g_main, env)) return;
    startJob(L"restore " + row.num + L" --target auto --yes", env);
}
static void actDelete() {
    int r; if (!needSel(r)) return;
    if (g_rows[r].locked) { msg(g_main, T(S_LOCKED_NO_DELETE), MB_ICONINFORMATION); return; }
    if (msg(g_main, F(S_CONFIRM_DELETE, g_rows[r].num.c_str()), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    EnvList env; if (!passwordEnv(g_main, env)) return;
    startJob(L"delete " + g_rows[r].num, env);
}
static void actLabel() {
    int r; if (!needSel(r)) return;
    std::vector<std::wstring> v;
    if (formDialog(g_main, T(S_LABEL), L"", {{T(S_LABEL_PROMPT), false, g_rows[r].label}}, v) != IDOK || v.empty()) return;
    std::wstring o; int rc = runEngine(L"label " + g_rows[r].num + L" " + quoteArg(v[0]), o);
    appendLog(o); if (rc) msg(g_main, F(S_FAILED, rc), MB_ICONERROR);
    refresh();
}
static void actLock() {
    int r; if (!needSel(r)) return;
    std::wstring o; int rc = runEngine((g_rows[r].locked ? L"unlock " : L"lock ") + g_rows[r].num, o);
    appendLog(o); if (rc) msg(g_main, F(S_FAILED, rc), MB_ICONERROR);
    refresh();
}
static void actPassword() {
    bool set = passwordIsSet();
    std::vector<std::wstring> v;
    int b = formDialog(g_main, T(S_PASSWORD), set ? T(S_PW_IS_SET) : T(S_PW_NOT_SET), {},
                       v, set ? std::vector<std::pair<int, std::wstring>>{{300, T(S_PW_SET_BTN)}, {301, T(S_PW_CLEAR_BTN)}, {302, T(S_PW_RESET_BTN)}}
                              : std::vector<std::pair<int, std::wstring>>{{300, T(S_PW_SET_BTN)}}, L"", false);
    std::wstring o; int rc = 0;
    if (b == 300) {
        std::vector<FieldSpec> f; if (set) f.push_back({T(S_CUR_PW), true, L""});
        f.push_back({T(S_NEW_PW), true, L""}); f.push_back({T(S_CONFIRM_PW), true, L""});
        if (formDialog(g_main, T(S_PW_SET_BTN), L"", f, v) != IDOK) return;
        size_t k = set ? 1 : 0;
        if (v.size() < k + 2 || v[k] != v[k + 1]) { msg(g_main, T(S_PW_MISMATCH), MB_ICONWARNING); return; }
        EnvList env{{L"SK_NEW_PASSWORD", hexPw(v[k])}}; if (set) env.push_back({L"SK_PASSWORD", hexPw(v[0])});
        rc = runEngine(L"password set", o, env);
    } else if (b == 301) {
        std::wstring pw; if (!askPassword(g_main, pw)) return;
        rc = runEngine(L"password clear", o, {{L"SK_PASSWORD", hexPw(pw)}});
    } else if (b == 302) {
        rc = runEngine(L"reset-request", o);
        appendLog(o);
        std::wstring code;
        for (auto& l : splitLines(o)) if (l.rfind(L"Request code:", 0) == 0) code = l.substr(13);
        while (!code.empty() && code[0] == L' ') code.erase(0, 1);
        if (rc || code.empty()) { msg(g_main, F(S_FAILED, rc), MB_ICONERROR); return; }
        if (formDialog(g_main, T(S_PW_RESET_BTN), T(S_RESET_INFO), {{T(S_RESET_CODE), false, L""}, {T(S_NEW_PW), true, L""}, {T(S_CONFIRM_PW), true, L""}}, v, {}, code) != IDOK) return;
        if (v.size() < 3 || v[1] != v[2]) { msg(g_main, T(S_PW_MISMATCH), MB_ICONWARNING); return; }
        EnvList env; if (!v[1].empty()) env.push_back({L"SK_NEW_PASSWORD", hexPw(v[1])});
        rc = runEngine(L"reset-apply " + quoteArg(v[0]), o, env);
    } else return;
    appendLog(o);
    msg(g_main, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)), rc ? MB_ICONERROR : MB_ICONINFORMATION);
}
static void actStores() {
    std::wstring a, b; runEngine(L"stores", a); runEngine(L"disks", b);
    textDialog(g_main, T(S_STORES_TITLE), a + L"\n" + b + L"\n" + T(S_FOOTER));
}
static void actAbout() { msg(g_main, T(S_ABOUT_TEXT), MB_ICONINFORMATION); }

// browse files inside a snapshot + extract
static void actBrowse() {
    int r; if (!needSel(r)) return;
    std::wstring num = g_rows[r].num, path;
    EnvList env;
    if (g_rows[r].enc && !passwordEnv(g_main, env)) return;
    struct Item { bool dir; std::wstring name; unsigned long long size; };
    std::vector<Item> items;
    DlgState st; int W = 640, H = 480;
    HWND d = newDialog(g_main, std::wstring(T(S_BROWSE)) + L" - " + T(S_SNAPSHOT) + L" " + num, W, H, &st);
    HWND lblPath = addCtl(d, L"STATIC", L"\\", 0, 12, 12, W - 24, 20, -1);
    st.list = addCtl(d, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, 12, 36, W - 24, H - 100, -1, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(st.list, LVS_EX_FULLROWSELECT);
    const Str cols[] = { S_NAME, S_TYPE, S_SIZE_COL }; const int widths[] = { 360, 100, 120 };
    for (int c = 0; c < 3; ++c) { LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH; col.pszText = (LPWSTR)T(cols[c]); col.cx = widths[c]; SendMessageW(st.list, LVM_INSERTCOLUMNW, c, (LPARAM)&col); }
    addCtl(d, L"BUTTON", T(S_UP), WS_TABSTOP, 12, H - 44, 100, 30, 300);
    addCtl(d, L"BUTTON", T(S_OPEN), WS_TABSTOP, 120, H - 44, 100, 30, 301);
    addCtl(d, L"BUTTON", T(S_EXTRACT), WS_TABSTOP, W - 240, H - 44, 110, 30, 302);
    addCtl(d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 122, H - 44, 110, 30, IDCANCEL);
    auto load = [&]() {
        std::wstring o;
        HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
        int rc = runEngine(L"files " + num + L" " + quoteArg(path.empty() ? L"\\" : path) + L" --tsv", o, env);
        SetCursor(old);
        items.clear(); ListView_DeleteAllItems(st.list);
        if (rc) { msg(d, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return; }
        for (auto& l : splitLines(o)) { auto f = splitTab(l); if (f.size() >= 3) items.push_back({f[0] == L"D", f[2], _wcstoui64(f[1].c_str(), nullptr, 10)}); }
        for (size_t i = 0; i < items.size(); ++i) {
            LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = (int)i; it.pszText = (LPWSTR)items[i].name.c_str();
            int idx = (int)SendMessageW(st.list, LVM_INSERTITEMW, 0, (LPARAM)&it);
            std::wstring t = items[i].dir ? T(S_FOLDER) : T(S_FILE), s = items[i].dir ? L"" : sizeText(items[i].size);
            LVITEMW s1{}; s1.iSubItem = 1; s1.pszText = (LPWSTR)t.c_str(); SendMessageW(st.list, LVM_SETITEMTEXTW, idx, (LPARAM)&s1);
            LVITEMW s2{}; s2.iSubItem = 2; s2.pszText = (LPWSTR)s.c_str(); SendMessageW(st.list, LVM_SETITEMTEXTW, idx, (LPARAM)&s2);
        }
        SetWindowTextW(lblPath, (g_rows[r].drive + L"\\" + path).c_str());
    };
    st.onCommand = [&](HWND h, int id) {
        int sel = ListView_GetNextItem(st.list, -1, LVNI_SELECTED);
        if (id == 300) { size_t p = path.find_last_of(L'\\'); path = p == std::wstring::npos ? L"" : path.substr(0, p); load(); return false; }
        if (id == 301 || id == 299) { if (sel >= 0 && items[sel].dir) { path = path.empty() ? items[sel].name : path + L"\\" + items[sel].name; load(); } return false; }
        if (id == 302) {
            std::wstring item = sel >= 0 ? (path.empty() ? items[sel].name : path + L"\\" + items[sel].name) : (path.empty() ? L"\\" : path);
            BROWSEINFOW bi{}; bi.hwndOwner = h; bi.lpszTitle = T(S_CHOOSE_DEST); bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
            if (!pidl) return false;
            wchar_t dest[MAX_PATH] = {0}; SHGetPathFromIDListW(pidl, dest); CoTaskMemFree(pidl);
            std::wstring o;
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            int rc = runEngine(L"extract " + num + L" " + quoteArg(item) + L" " + quoteArg(dest), o, env);
            SetCursor(old);
            appendLog(o);
            msg(h, (rc ? F(S_FAILED, rc) : std::wstring(T(S_EXTRACTED))) + L"\n\n" + o, rc ? MB_ICONWARNING : MB_ICONINFORMATION);
            return false;
        }
        return true;
    };
    load();
    runModal(g_main, d, st);
}

// ---------------------------------------------------------------- main window
static LRESULT CALLBACK MainProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_SIZE: layout(); return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize.x = 760; ((MINMAXINFO*)l)->ptMinTrackSize.y = 480; return 0;
    case WM_COMMAND:
        if (LOWORD(w) >= ID_BTN0 && LOWORD(w) < ID_BTN0 + NBUTTONS && HIWORD(w) == BN_CLICKED) {
            switch (BUTTONS[LOWORD(w) - ID_BTN0]) {
            case S_REFRESH: refresh(); break;
            case S_CREATE: actCreate(); break;
            case S_VERIFY: actVerify(); break;
            case S_RESTORE: actRestore(); break;
            case S_BROWSE: actBrowse(); break;
            case S_DELETE: actDelete(); break;
            case S_LABEL: actLabel(); break;
            case S_LOCK: actLock(); break;
            case S_PASSWORD: actPassword(); break;
            case S_STORES: actStores(); break;
            case S_ABOUT: actAbout(); break;
            case S_LANG: setLanguage(g_lang ? 0 : 1); break;
            default: break;
            }
        }
        return 0;
    case WM_NOTIFY:
        if (((NMHDR*)l)->idFrom == ID_LIST && ((NMHDR*)l)->code == NM_DBLCLK && !g_busy) actBrowse();
        return 0;
    case WM_APP_LOG: { std::wstring* s = (std::wstring*)l; appendLog(*s); delete s; return 0; }
    case WM_APP_STATUS: { std::wstring* s = (std::wstring*)l; setStatus(*s); delete s; return 0; }
    case WM_APP_DONE:
        g_busy = false;
        for (int i = 0; i < NBUTTONS; ++i) EnableWindow(g_btn[i], TRUE);
        appendLog((int)w == 0 ? T(S_DONE) : F(S_FAILED, (int)w));
        refresh();
        setStatus((int)w == 0 ? T(S_DONE) : F(S_FAILED, (int)w));
        return 0;
    case WM_APP_START: refresh(); return 0;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

// ---------------------------------------------------------------- self test
static int selftest(const std::wstring& logPath) {
    int fails = 0;
    HANDLE lf = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
    auto put = [&](const std::wstring& line) {
        trace(line);
        if (lf == INVALID_HANDLE_VALUE) return;
        std::string u = toUtf8(line + L"\r\n"); DWORD wr; WriteFile(lf, u.data(), (DWORD)u.size(), &wr, nullptr); FlushFileBuffers(lf);
    };
    if (lf != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(lf, "\xEF\xBB\xBF", 3, &wr, nullptr); }
#ifdef _WIN64
    put(L"SnapKit GUI selftest (64-bit build)");
#else
    put(L"SnapKit GUI selftest (32-bit build)");
#endif
    auto check = [&](const wchar_t* name, bool ok) { put(std::wstring(ok ? L"PASS  " : L"FAIL  ") + name); if (!ok) ++fails; };
    auto text = [](HWND hw) { int n = GetWindowTextLengthW(hw); std::wstring s(n + 1, 0); GetWindowTextW(hw, &s[0], n + 1); s.resize(n); return s; };
    auto sbText = [](int part) { wchar_t b[512] = {0}; SendMessageW(g_status, SB_GETTEXTW, part, (LPARAM)b); return std::wstring(b); };
    bool complete = sizeof(STRINGS) / sizeof(STRINGS[0]) == S_COUNT;
    for (int i = 0; complete && i < S_COUNT; ++i) if (STRINGS[i].id != i || !*STRINGS[i].en || !*STRINGS[i].ar) complete = false;
    check(L"string table complete (English + Arabic)", complete);
    check(L"window created", g_main != nullptr && IsWindow(g_main));
    check(L"title shows Developed by Anis Ansari", text(g_main).find(CREDIT) != std::wstring::npos);
    check(L"footer shows credit + email (EN)", sbText(1).find(CREDIT) != std::wstring::npos && sbText(1).find(EMAIL) != std::wstring::npos);
    check(L"English: no RTL layout", !(GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL));
    check(L"English: button text", text(g_btn[0]) == L"Refresh");
    g_rows.push_back(Row{L"1", L"2026-12-13 10:00", L"T:", L"test", L"x", 1048576, true, true, true});
    fillList();
    setLanguage(1);
    check(L"Arabic: main window WS_EX_LAYOUTRTL", (GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0);
    check(L"Arabic: list view WS_EX_LAYOUTRTL", (GetWindowLongPtrW(g_list, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0);
    check(L"Arabic: buttons WS_EX_LAYOUTRTL", (GetWindowLongPtrW(g_btn[0], GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0);
    check(L"Arabic: button text is Arabic", text(g_btn[0]) == STRINGS[S_REFRESH].ar);
    check(L"Arabic: language button offers English", text(g_btn[NBUTTONS - 1]) == L"English");
    check(L"Arabic: footer still shows credit + email", sbText(1).find(CREDIT) != std::wstring::npos && sbText(1).find(EMAIL) != std::wstring::npos);
    check(L"Arabic: title still shows credit", text(g_main).find(CREDIT) != std::wstring::npos);
    check(L"Arabic: snapshot rows kept", ListView_GetItemCount(g_list) == 1);
    setLanguage(0);
    check(L"back to English: RTL flag cleared", !(GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) && !(GetWindowLongPtrW(g_list, GWL_EXSTYLE) & WS_EX_LAYOUTRTL));
    check(L"back to English: button text", text(g_btn[0]) == L"Refresh" && text(g_btn[NBUTTONS - 1]) == STRINGS[S_LANG].en);
    check(L"About text has credit + email (EN, AR)", std::wstring(STRINGS[S_ABOUT_TEXT].en).find(EMAIL) != std::wstring::npos &&
          std::wstring(STRINGS[S_ABOUT_TEXT].ar).find(CREDIT) != std::wstring::npos && std::wstring(STRINGS[S_ABOUT_TEXT].ar).find(EMAIL) != std::wstring::npos);
    wchar_t buf[64]; swprintf(buf, 64, L"%d failure(s)", fails); put(buf);
    if (lf != INVALID_HANDLE_VALUE) CloseHandle(lf);
    return fails ? 1 : 0;
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, LPWSTR, int show) {
    trace(std::wstring(L"start: ") + GetCommandLineW());
    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring selfLog; int lang = -1;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--selftest") { g_selftest = true; if (i + 1 < argc && argv[i + 1][0] != L'-') selfLog = argv[++i]; }
        else if (a == L"--lang" && i + 1 < argc) { std::wstring v = argv[++i]; lang = (v == L"ar") ? 1 : 0; }
    }
    if (lang < 0) {
        DWORD v = 0, sz = sizeof(v); HKEY k;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\SnapKit", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExW(k, L"Language", nullptr, nullptr, (BYTE*)&v, &sz) == ERROR_SUCCESS) lang = v ? 1 : 0;
            RegCloseKey(k);
        }
        if (lang < 0) lang = 0;
        if (g_selftest) lang = 0;
    }
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    NONCLIENTMETRICSW ncm{}; ncm.cbSize = sizeof(ncm);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
    g_font = CreateFontIndirectW(&ncm.lfMessageFont);
    g_mono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, FIXED_PITCH, L"Consolas");
    WNDCLASSEXW wc{sizeof(wc)}; wc.lpfnWndProc = MainProc; wc.hInstance = hi; wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.lpszClassName = APP_CLASS; wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassExW(&wc);
    WNDCLASSEXW dc{sizeof(dc)}; dc.lpfnWndProc = DlgProc; dc.hInstance = hi; dc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    dc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); dc.lpszClassName = DLG_CLASS;
    RegisterClassExW(&dc);
    g_lang = lang;
    g_main = CreateWindowExW(rtlEx(), APP_CLASS, T(S_TITLE), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 900, 620, nullptr, nullptr, hi, nullptr);
    if (!g_main) { trace(L"CreateWindowEx failed " + std::to_wstring(GetLastError())); return 2; }
    trace(L"main window created");
    buildControls();
    trace(L"controls built");
    if (g_selftest) {
        if (selfLog.empty()) { wchar_t t[MAX_PATH]; GetTempPathW(MAX_PATH, t); selfLog = std::wstring(t) + L"snapkit-gui-selftest.txt"; }
        trace(L"selftest log: " + selfLog);
        int rc = selftest(selfLog);
        trace(L"selftest rc=" + std::to_wstring(rc));
        DestroyWindow(g_main);
        return rc;
    }
    ShowWindow(g_main, show);
    UpdateWindow(g_main);
    PostMessageW(g_main, WM_APP_START, 0, 0);
    MSG mm;
    while (GetMessageW(&mm, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_main, &mm)) { TranslateMessage(&mm); DispatchMessageW(&mm); }
    }
    return 0;
}
