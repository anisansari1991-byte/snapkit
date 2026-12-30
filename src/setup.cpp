// SnapKitSetup.exe - one-file installer  -  Developed by Anis Ansari (anis.ansari1991@gmail.com)
// SnapKitSetup.exe - one-file installer for SnapKit (Windows 7/8/8.1/10/11, 32 + 64 bit)
// Written from scratch. Free toolchain: mingw-w64.
//
// What it does:
//   1. Unpacks the SnapKit files that are embedded in this exe.
//   2. Builds the "SnapKit Restore" boot system:
//        a) boot.wim + boot.sdi next to SnapKitSetup.exe  -> used as is (ADK-built), or
//        b) the PC's own Windows Recovery image (winre.wim) is copied, the SnapKit restore
//           menu is added with Windows' built-in DISM, and the result is used. No ADK needed.
//   3. Runs install.cmd (hidden SNAPSTORE partition, boot entry, first snapshot).
//   4. Optionally schedules a daily snapshot.
// sec fix 7 (security audit 2026-12-15, H5): setup NEVER adds the SnapKit certificate to a Windows trust store any more
// (it used to put it into Root + TrustedPublisher). install.cmd and /update run "snapkit cert-clean", which removes
// exactly that certificate where an older SnapKit put it; uninstall.cmd does the same. trust-cert.cmd is no longer shipped.
//
// sec fix 2 (security audit 2026-12-15, H1): everything is unpacked into a NEW folder with a random name under
// %SystemRoot%\Temp that is created admin-only (protected DACL: SYSTEM + Administrators) in the same call that makes it,
// and never into a fixed folder such as the old C:\SnapKitSetup.tmp that a normal user could make first. Every unpacked
// file is checked against the SHA-256 of the copy inside this exe right after it is written and again just before
// anything from the folder runs or the restore image is saved. The folder is held open so it cannot be renamed or
// replaced, links are never followed, and it is deleted at the end (also after a failure). Child programs never start
// from the current folder, and DLLs load only from System32.
#include <windows.h>
#include <winioctl.h>
#include <sddl.h>
#include <lm.h>
#include <aclapi.h>   // fix restore-image: take over files that already exist in the mounted image
#include <ntsecapi.h> // fix restore-image 2: this PC's own account domain / joined domain / signed-in accounts (foreign owners)
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include "sk_progfiles.h"   // self-repair (2026-12-24): unlock / lock the program folder around an update
#include <map>
#include <cstdarg>
#include <cstdlib>
#include <cwctype>
#include <commdlg.h>   // gui pass 2: "Browse..." for a Windows ISO
#include <shlobj.h>    // gui pass 2: Start menu + desktop shortcut
#include "setup_res.h"
#include "sk_crypto.h"
#include "sk_udf.h"     // fix restore-image: read a Windows ISO without Mount-DiskImage (Windows 7)
#include "sk_build.h"   // sec fix 4 (H4): the banner says "TEST BUILD" in a TEST build; release builds show nothing extra
// sec fix 19 (audit M8): test hooks from the environment only in TEST builds (a release build ignores them)
#if SK_BUILD_IS_TEST
static DWORD skHookVar(const wchar_t* n, wchar_t* b, DWORD cap) {
    return GetEnvironmentVariableW(n, b, cap);
}
#else
static DWORD skHookNone(wchar_t* b, DWORD cap) { if (b && cap) b[0] = 0; return 0; }
#define skHookVar(n, b, cap) skHookNone((b), (cap))   // release: the hook name is not even in the program
#endif

using std::wstring;

static wstring g_sys;      // native System32 (Sysnative when running 32-bit on 64-bit Windows)
static wstring g_win;      // %WINDIR%
static bool    g_os64 = false;

static wstring dirOf(const wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == wstring::npos ? L"." : p.substr(0, i); }
static bool exists(const wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

// ---- 0.6: silent install / mass deploy (config file, log file, dry run) --------------
static bool    g_silent = false;   // /silent: no questions, answers from the deploy config (or defaults), no pauses
static bool    g_dry    = false;   // /dryrun: check the config and show the plan, change nothing
static FILE*   g_logf   = nullptr; // /log <file>: everything shown is also written here (UTF-8)
static std::map<wstring, wstring> g_cfg;   // deploy config, keys lower-case
static void logRaw(const char* b, size_t n) { if (g_logf) { fwrite(b, 1, n, g_logf); fflush(g_logf); } }
static void outw(const wchar_t* fmt, ...) {
    std::vector<wchar_t> buf(512);
    for (;;) {
        va_list a; va_start(a, fmt); int n = vswprintf(buf.data(), buf.size(), fmt, a); va_end(a);
        if (n >= 0 && (size_t)n < buf.size()) { buf.resize(n + 1); break; }
        if (buf.size() > (1u << 20)) { buf[buf.size() - 1] = 0; break; }
        buf.resize(buf.size() * 2);
    }
    fputws(buf.data(), stdout); fflush(stdout);
    if (g_logf) {
        int len = (int)wcslen(buf.data());
        int m = WideCharToMultiByte(CP_UTF8, 0, buf.data(), len, nullptr, 0, nullptr, nullptr);
        std::string u(m, 0); WideCharToMultiByte(CP_UTF8, 0, buf.data(), len, &u[0], m, nullptr, nullptr);
        logRaw(u.data(), u.size());
    }
}
#define wprintf outw
// ---- gui pass 2: setup wizard window (English + Arabic live switch, RTL, credit) ------------------------------
// A double-clicked SnapKitSetup.exe asks its questions in one simple window instead of the console. /silent, /dryrun,
// /update ... stay as they were; /text keeps the old console questions. The answers become the same values a deploy
// config gives (Protect, Store, DailyTime, LicenseKey, /winre), so the install steps below are unchanged.
static bool g_wizard = false;      // the answers came from the wizard window (messages at the end in a window too)
static int  g_wlang = 0;           // 0 English, 1 Arabic
enum WzId { W_TITLE, W_INTRO, W_DRIVES, W_WHERE, W_AUTO, W_OTHER, W_DAILY, W_DAILY_NONE, W_KEY, W_ISO, W_BROWSE, W_INSTALL, W_CANCEL,
            W_LANG, W_WARN, W_CONFIRM, W_NEED_DRIVE, W_BAD_TIME, W_NEED_LETTER, W_BAD_LETTER, W_DONE, W_FAILED, W_NO_WINRE, W_CREDIT, W_COUNT };
struct WzText { int id; const wchar_t* en; const wchar_t* ar; };
static const WzText WZ[] = {
    {W_TITLE, L"SnapKit Setup", L"إعداد SnapKit"},
    {W_INTRO, L"SnapKit takes snapshots of your drives so you can bring the PC back to an earlier day. Answer these questions and press Install.",
              L"يأخذ SnapKit لقطات لأقراصك حتى تتمكن من إعادة الجهاز إلى يوم سابق. أجب عن هذه الأسئلة ثم اضغط تثبيت."},
    {W_DRIVES, L"Drives to protect:", L"الأقراص المراد حمايتها:"},
    {W_WHERE, L"Where should snapshots be kept?", L"أين تُحفظ اللقطات؟"},
    {W_AUTO, L"Automatic (recommended): a hidden part of the hard disk, or the other disk on PCs with two disks",
             L"تلقائي (موصى به): جزء مخفي من القرص الصلب، أو القرص الآخر في الأجهزة ذات القرصين"},
    {W_OTHER, L"Another drive (second hard disk or USB hard disk):", L"قرص آخر (قرص صلب ثانٍ أو قرص USB خارجي):"},
    {W_DAILY, L"Daily automatic snapshot at (HH:MM, 24-hour):", L"لقطة تلقائية يومية في الساعة (HH:MM، بنظام 24 ساعة):"},
    {W_DAILY_NONE, L"No daily snapshot", L"بدون لقطة يومية"},
    {W_KEY, L"Activation key (empty = 15-day free trial):", L"مفتاح التفعيل (فارغ = تجربة مجانية لمدة 15 يوماً):"},
    {W_ISO, L"Windows ISO or USB (only if this PC has no Windows Recovery):", L"ملف ISO أو USB لويندوز (فقط إذا لم يكن في الجهاز استرداد ويندوز):"},
    {W_BROWSE, L"Browse...", L"استعراض..."},
    {W_INSTALL, L"Install", L"تثبيت"},
    {W_CANCEL, L"Cancel", L"إلغاء"},
    {W_LANG, L"العربية", L"English"},
    {W_WARN, L"Setup makes a small hidden part on the disk and adds \"SnapKit Restore\" to the start menu of the PC. Back up important files first and suspend BitLocker.",
             L"ينشئ الإعداد جزءاً مخفياً صغيراً على القرص ويضيف \"SnapKit Restore\" إلى قائمة بدء تشغيل الجهاز. انسخ ملفاتك المهمة احتياطياً أولاً وأوقف BitLocker مؤقتاً."},
    {W_CONFIRM, L"Install SnapKit now?\n\nProtect: %ls\nSnapshots: %ls\nDaily snapshot: %ls", L"هل تريد تثبيت SnapKit الآن؟\n\nالحماية: %ls\nاللقطات: %ls\nاللقطة اليومية: %ls"},
    {W_NEED_DRIVE, L"Choose at least one drive to protect.", L"اختر قرصاً واحداً على الأقل لحمايته."},
    {W_BAD_TIME, L"The time is not valid. Use HH:MM, for example 20:00 or 07:30.", L"الوقت غير صحيح. استخدم HH:MM، مثل 20:00 أو 07:30."},
    {W_NEED_LETTER, L"Choose the other drive for snapshots.", L"اختر القرص الآخر لحفظ اللقطات."},
    {W_BAD_LETTER, L"Snapshots must go to a drive that is not being protected. Choose another drive.", L"يجب حفظ اللقطات على قرص غير محمي. اختر قرصاً آخر."},
    {W_DONE, L"SnapKit is installed.\n\nOpen \"SnapKit\" from the Start menu or the desktop to take a snapshot or restore. If Windows does not start, choose \"SnapKit Restore\" when the PC starts.",
             L"تم تثبيت SnapKit.\n\nافتح \"SnapKit\" من قائمة ابدأ أو سطح المكتب لأخذ لقطة أو للاستعادة. إذا لم يبدأ ويندوز، اختر \"SnapKit Restore\" عند تشغيل الجهاز."},
    {W_FAILED, L"Setup could not finish (code %d). The black window behind this message shows what happened.",
               L"تعذر إكمال الإعداد (الرمز %d). تعرض النافذة السوداء خلف هذه الرسالة ما حدث."},
    {W_NO_WINRE, L"This PC has no Windows Recovery image, which the start-up restore needs.\n\nChoose a Windows ISO file now? (A Windows USB or DVD in the drive also works.)\n\nNo = stop setup.",
                 L"لا يحتوي هذا الجهاز على صورة استرداد ويندوز، وهي لازمة للاستعادة عند بدء التشغيل.\n\nهل تريد اختيار ملف ISO لويندوز الآن؟ (يعمل أيضاً USB أو DVD لويندوز في المحرك.)\n\nلا = إيقاف الإعداد."},
    {W_CREDIT, L"Developed by Anis Ansari  -  anis.ansari1991@gmail.com", L"تطوير: Anis Ansari  -  anis.ansari1991@gmail.com"},
};
static const wchar_t* WT(int id) { return g_wlang ? WZ[id].ar : WZ[id].en; }
static wstring WF(int id, ...) { wchar_t b[2048]; va_list a; va_start(a, id); vswprintf(b, 2048, WT(id), a); va_end(a); return b; }
static UINT wzMb() { return g_wlang ? (MB_RTLREADING | MB_RIGHT) : 0; }
static void wzFinishBox(int code) {
    if (!g_wizard) return;
    wstring t = code == 0 ? wstring(WT(W_DONE)) : WF(W_FAILED, code);
    t += L"\n\n"; t += WT(W_CREDIT);
    MessageBoxW(nullptr, t.c_str(), WT(W_TITLE), (code == 0 ? MB_ICONINFORMATION : MB_ICONERROR) | MB_SETFOREGROUND | wzMb());
}
static void pauseI() { if (!g_silent) system("pause"); }
static void cleanupWork();
static int finish(int code) {
    cleanupWork();
    if (g_silent || g_dry) wprintf(L"SnapKit Setup finished with exit code %d.\n", code);
    if (g_logf) { fclose(g_logf); g_logf = nullptr; }
    wzFinishBox(code);   // gui pass 2
    return code;
}
static int cfgFail() { wprintf(g_wizard ? L"  ! Setup stopped: an answer was not valid (see above).\n" : L"  ! Setup stopped: fix the deploy config and run it again (exit code 10).\n"); return finish(10); }
static wstring trimW(const wstring& s) {
    size_t a = 0, b = s.size();
    while (a < b && iswspace(s[a])) a++;
    while (b > a && iswspace(s[b - 1])) b--;
    return s.substr(a, b - a);
}
static wstring lowerW(wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }
// INI-style deploy config: key=value lines, ";" or "#" comments, [sections] ignored. UTF-8 (BOM ok) or UTF-16LE.
static bool loadConfig(const wstring& path, wstring& err) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = L"config file not found: " + path; return false; }
    std::string raw; char b[4096]; DWORD n = 0;
    while (ReadFile(h, b, sizeof(b), &n, nullptr) && n) raw.append(b, n);
    CloseHandle(h);
    wstring text;
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) text.assign((const wchar_t*)(raw.data() + 2), (raw.size() - 2) / 2);
    else {
        size_t off = (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) ? 3 : 0;
        int m = MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(raw.size() - off), nullptr, 0);
        text.assign(m, 0); MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(raw.size() - off), &text[0], m);
    }
    static const wchar_t* known[] = { L"protect", L"store", L"storegb", L"dailytime", L"licensekey", L"removeunusedstore" };
    size_t pos = 0; int lineNo = 0;
    while (pos <= text.size()) {
        size_t e = text.find(L'\n', pos); if (e == wstring::npos) e = text.size();
        wstring line = trimW(text.substr(pos, e - pos)); pos = e + 1; lineNo++;
        if (line.empty() || line[0] == L';' || line[0] == L'#' || line[0] == L'[') { if (e == text.size()) break; continue; }
        size_t eq = line.find(L'=');
        if (eq == wstring::npos) { err = L"line " + std::to_wstring(lineNo) + L" is not key=value: " + line; return false; }
        wstring k = lowerW(trimW(line.substr(0, eq))), v = trimW(line.substr(eq + 1));
        bool ok = false; for (auto kk : known) if (k == kk) ok = true;
        if (!ok) { err = L"unknown setting on line " + std::to_wstring(lineNo) + L": " + k + L" (known: Protect, Store, StoreGB, DailyTime, LicenseKey, RemoveUnusedStore)"; return false; }
        g_cfg[k] = v;
        if (e == text.size()) break;
    }
    return true;
}
static const char* kDeployTemplate =
    "; SnapKit silent install / mass deploy config\r\n"
    "; SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com\r\n"
    ";\r\n"
    "; Use (as administrator, for example from a GPO startup script, PsExec or PDQ Deploy Free):\r\n"
    ";   SnapKitSetup.exe /silent /config snapkit-deploy.ini /log C:\\Windows\\Temp\\SnapKitSetup.log\r\n"
    "; A file named snapkit-deploy.ini next to SnapKitSetup.exe is used automatically with /silent (only when an administrator owns it).\r\n"
    "; Put boot.wim + boot.sdi next to SnapKitSetup.exe to skip building the restore system on every PC.\r\n"
    "; Add /dryrun to check this file on a PC without changing anything.\r\n"
    "; Exit codes: 0 ok, 1 not administrator, 2-4 an install step failed, 5 first snapshot failed, 10 config error.\r\n"
    "[SnapKit]\r\n"
    "; drives to protect, for example C  or  C,D\r\n"
    "Protect=C\r\n"
    "; where snapshots are kept: auto (cross-store on PCs with 2 disks, else the hidden partition),\r\n"
    ";   hidden, cross, or a drive letter such as E (second HDD or USB hard disk, NTFS)\r\n"
    "Store=auto\r\n"
    "; GB for the hidden store partition: auto (the suggested size) or a number\r\n"
    "StoreGB=auto\r\n"
    "; daily automatic snapshot time HH:MM (24-hour), or none\r\n"
    "DailyTime=20:00\r\n"
    "; 0.7: activation key for THIS PC (keys are bound to one PC's motherboard); empty = 15-day trial\r\n"
    "LicenseKey=\r\n";

static wstring ask(const wchar_t* prompt, const wchar_t* def, const wchar_t* key = nullptr) {
    if (g_silent) {
        wstring v = def;
        if (key) { auto it = g_cfg.find(key); if (it != g_cfg.end() && !it->second.empty()) v = it->second; }
        wprintf(L"%ls: %ls\n", prompt, v.c_str());
        return v;
    }
    wprintf(L"%ls [%ls]: ", prompt, def); fflush(stdout);
    wchar_t buf[256] = {0};
    if (!fgetws(buf, 256, stdin)) return def;
    wstring s(buf); while (!s.empty() && (s.back() == L'\n' || s.back() == L'\r' || s.back() == L' ')) s.pop_back();
    return s.empty() ? wstring(def) : s;
}

// Run a command line, show its output live, return the exit code. Output optionally captured.
static DWORD run(const wstring& cmdline, wstring* out = nullptr, bool echo = true);
static DWORD run(const wstring& cmdline, wstring* out, bool echo) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { wprintf(L"  ! could not start: %ls (no pipe, error %lu)\n", cmdline.c_str(), GetLastError()); return 0xFFFFFFFF; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wr; si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cl(cmdline.begin(), cmdline.end()); cl.push_back(0);
    if (!CreateProcessW(nullptr, cl.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(rd); CloseHandle(wr);
        wprintf(L"  ! could not start: %ls (error %lu)\n", cmdline.c_str(), GetLastError());
        return 0xFFFFFFFF;
    }
    CloseHandle(wr);
    std::string acc; char b[4096]; DWORD n;
    while (ReadFile(rd, b, sizeof(b), &n, nullptr) && n) {
        acc.append(b, n);
        if (echo) { fwrite(b, 1, n, stdout); fflush(stdout); logRaw(b, n); }
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (out) {   // console output is OEM code page
        int len = MultiByteToWideChar(CP_OEMCP, 0, acc.data(), (int)acc.size(), nullptr, 0);
        out->assign(len, 0); MultiByteToWideChar(CP_OEMCP, 0, acc.data(), (int)acc.size(), &(*out)[0], len);
    }
    return code;
}

static bool writeText(const wstring& path, const std::string& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w; BOOL ok = WriteFile(h, text.data(), (DWORD)text.size(), &w, nullptr); CloseHandle(h); return ok;
}

// physical disk number of a drive letter (-1 = unknown): used to offer cross-store on PCs with 2+ disks
static int diskOf(wchar_t letter) {
    wchar_t dev[8] = { L'\\', L'\\', L'.', L'\\', letter, L':', 0 };
    HANDLE h = CreateFileW(dev, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    STORAGE_DEVICE_NUMBER n{}; DWORD br = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &n, sizeof(n), &br, nullptr);
    CloseHandle(h);
    return ok ? (int)n.DeviceNumber : -1;
}
static bool isAdmin() {
    BOOL member = FALSE; PSID admins = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &admins)) {
        CheckTokenMembership(nullptr, admins, &member); FreeSid(admins);
    }
    return member != FALSE;
}

// ---- sec fix 2 (H1): private work folder, checked payloads, trusted inputs ------------------
static wstring g_work;                              // the random admin-only work folder (empty = none yet)
static HANDLE  g_workH = INVALID_HANDLE_VALUE;      // held open without delete sharing: nobody can rename or replace it
static wstring g_mounted;                           // DISM mount folder while an image may be mounted (discarded on failure)
struct Payload { wstring path; uint8_t sha[32]; };
static std::vector<Payload> g_payloads;             // files unpacked into the work folder, re-checked before anything runs

static bool sidIs(PSID s, WELL_KNOWN_SID_TYPE t) {
    BYTE b[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof(b);
    return s && IsValidSid(s) && CreateWellKnownSid(t, nullptr, b, &n) && EqualSid(s, (PSID)b);
}
static wstring sidName(PSID s) {
    wchar_t n[256], d[256]; DWORD nn = 256, dn = 256; SID_NAME_USE u;
    if (s && LookupAccountSidW(nullptr, s, n, &nn, d, &dn, &u)) return wstring(d) + L"\\" + n;
    LPWSTR p = nullptr; wstring r = L"unknown account"; if (s && ConvertSidToStringSidW(s, &p)) { r = p; LocalFree(p); } return r;
}
// owner that may own files setup uses: SYSTEM, Administrators, TrustedInstaller, the account running setup,
// or an account in the local Administrators group (nested groups such as Domain Admins included)
static bool trustedOwner(PSID o) {
    if (!o || !IsValidSid(o)) return false;
    if (sidIs(o, WinLocalSystemSid) || sidIs(o, WinBuiltinAdministratorsSid)) return true;
    PSID ti = nullptr;
    if (ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &ti)) { bool e = EqualSid(o, ti) != 0; LocalFree(ti); if (e) return true; }
    HANDLE t; if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) {
        BYTE b[512]; DWORD n = 0; bool me = GetTokenInformation(t, TokenUser, b, sizeof(b), &n) && EqualSid(o, ((TOKEN_USER*)b)->User.Sid);
        CloseHandle(t); if (me) return true;
    }
    bool adm = false;
    wchar_t name[256], dom[256], ba[256], bd[256]; DWORD nn = 256, dn = 256, bn = 256, bdn = 256; SID_NAME_USE use, u2;
    BYTE bsid[SECURITY_MAX_SID_SIZE]; DWORD bs = sizeof(bsid);
    if (LookupAccountSidW(nullptr, o, name, &nn, dom, &dn, &use) && use == SidTypeUser &&
        CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, bsid, &bs) && LookupAccountSidW(nullptr, bsid, ba, &bn, bd, &bdn, &u2)) {
        wstring acct = wstring(dom) + L"\\" + name;
        LOCALGROUP_USERS_INFO_0* g = nullptr; DWORD rd = 0, tot = 0;
        if (NetUserGetLocalGroups(nullptr, acct.c_str(), 0, LG_INCLUDE_INDIRECT, (LPBYTE*)&g, MAX_PREFERRED_LENGTH, &rd, &tot) == NERR_Success && g) {
            for (DWORD i = 0; i < rd; ++i) if (g[i].lgrui0_name && _wcsicmp(g[i].lgrui0_name, ba) == 0) adm = true;
            NetApiBufferFree(g);
        }
    }
    return adm;
}
static bool handleSd(HANDLE h, std::vector<BYTE>& sd) {
    DWORD need = 0; sd.assign(1024, 0);
    if (GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need)) return true;
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !need) return false;
    sd.assign(need, 0);
    return GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need) != 0;
}
static PSID sdOwner(std::vector<BYTE>& sd) { PSID o = nullptr; BOOL d = FALSE; return GetSecurityDescriptorOwner(sd.data(), &o, &d) ? o : nullptr; }
// protected DACL whose allow entries are only SYSTEM and Administrators
static bool sdAdminOnly(std::vector<BYTE>& sd) {
    SECURITY_DESCRIPTOR_CONTROL c = 0; DWORD rev = 0;
    if (!GetSecurityDescriptorControl(sd.data(), &c, &rev) || !(c & SE_DACL_PROTECTED)) return false;
    BOOL present = FALSE, def = FALSE; PACL d = nullptr;
    if (!GetSecurityDescriptorDacl(sd.data(), &present, &d, &def) || !present || !d) return false;
    for (DWORD i = 0; i < d->AceCount; ++i) {
        ACE_HEADER* h = nullptr; if (!GetAce(d, i, (LPVOID*)&h)) return false;
        if (h->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (h->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        PSID s = (PSID)&((ACCESS_ALLOWED_ACE*)h)->SidStart;
        if (!(sidIs(s, WinLocalSystemSid) || sidIs(s, WinBuiltinAdministratorsSid))) return false;
    }
    return true;
}
static wstring randHex(int bytes) {
    std::vector<uint8_t> r(bytes);
    if (!skc::randomBytes(r.data(), r.size())) return L"";
    wstring s; wchar_t b[3]; for (auto c : r) { swprintf(b, 3, L"%02x", c); s += b; } return s;
}
// a NEW folder %SystemRoot%\Temp\SnapKitSetup-<32 hex>: created admin-only in one step (fails if the name exists),
// then checked (not a link, owner trusted, protected SYSTEM + Administrators only) and held open
static bool makeWorkDir(wstring& err) {
    wstring base = g_win + L"\\Temp";
    DWORD a = GetFileAttributesW(base.c_str());
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT)) { err = base + L" is missing or is a link"; return false; }
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr)) { err = L"cannot build the folder permissions"; return false; }
    wstring dir; bool made = false;
    for (int i = 0; i < 8 && !made; ++i) {
        wstring r = randHex(16); if (r.empty()) break;
        dir = base + L"\\SnapKitSetup-" + r;
        if (CreateDirectoryW(dir.c_str(), &sa)) made = true;
        else if (GetLastError() != ERROR_ALREADY_EXISTS) break;   // a name that exists is never used: try another random one
    }
    LocalFree(sa.lpSecurityDescriptor);
    if (!made) { err = L"cannot create a private work folder in " + base + L" (error " + std::to_wstring(GetLastError()) + L")"; return false; }
    HANDLE h = CreateFileW(dir.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | READ_CONTROL | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    BY_HANDLE_FILE_INFORMATION fi{}; std::vector<BYTE> sd;
    bool ok = h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &fi) && !(fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
           && handleSd(h, sd) && trustedOwner(sdOwner(sd)) && sdAdminOnly(sd);
    if (!ok) { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); RemoveDirectoryW(dir.c_str()); err = L"the new work folder " + dir + L" is not private"; return false; }
    g_work = dir; g_workH = h;
    return true;
}
// delete a folder tree without ever following a link (a link itself is removed, never what it points to)
static void wipeTree(const wstring& p, int depth) {
    if (depth > 64) return;
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((p + L"\\*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            wstring c = p + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(c.c_str(), fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(c.c_str()); else DeleteFileW(c.c_str()); }
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { wipeTree(c, depth + 1); RemoveDirectoryW(c.c_str()); }
            else DeleteFileW(c.c_str());
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
}
static void reEnableRecovery();
static void cleanupWork() {
    reEnableRecovery();   // fix restore-image: Windows Recovery is never left switched off by a failed setup
    if (g_work.empty()) return;
    bool keep = false;
    if (!g_mounted.empty()) {   // a failed build may have left the image mounted: throw the changes away first
        wstring o;
        if (run(L"\"" + g_sys + L"\\dism.exe\" /Unmount-Wim /MountDir:\"" + g_mounted + L"\" /Discard", &o, false) != 0 && exists(g_mounted + L"\\Windows")) {
            run(L"\"" + g_sys + L"\\dism.exe\" /Cleanup-Wim", &o, false);   // fix restore-image: let DISM drop a stuck mount
            if (exists(g_mounted + L"\\Windows")) keep = true;        // still mounted: never delete through a live mount
        }
        g_mounted.clear();
    }
    if (g_workH != INVALID_HANDLE_VALUE) { CloseHandle(g_workH); g_workH = INVALID_HANDLE_VALUE; }
    if (!keep) { wipeTree(g_work, 0); RemoveDirectoryW(g_work.c_str()); }
    if (exists(g_work)) wprintf(L"  note: the private setup folder %ls could not be removed completely (admin-only; safe to delete).\n", g_work.c_str());
    g_work.clear(); g_payloads.clear();
}
static bool fileSha(const wstring& path, uint8_t out[32]) {
    // fix restore-image: backup semantics (a file in the mounted image is readable with SeBackup even when its permissions
    // say otherwise) and a short retry while an antivirus scanner holds a new file open (real PCs, not CI)
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int t = 0; t < 20; ++t) {
        h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_SHARING_VIOLATION) break;
        Sleep(250);
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(h, &fi) || (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) { CloseHandle(h); return false; }
    skc::Sha256 s; std::vector<uint8_t> b(1 << 20); DWORD n = 0;
    while (ReadFile(h, b.data(), (DWORD)b.size(), &n, nullptr) && n) s.update(b.data(), n);
    CloseHandle(h); s.final(out); return true;
}
// unpack one embedded file, then read it back: its SHA-256 must equal the copy inside this exe
static bool extractChecked(int id, const wstring& path, std::vector<Payload>* list = &g_payloads) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(nullptr, r); DWORD sz = SizeofResource(nullptr, r);
    const void* p = LockResource(g); if (!p) return false;
    Payload pl; pl.path = path; skc::sha256(p, sz, pl.sha);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0; BOOL ok = WriteFile(h, p, sz, &w, nullptr); CloseHandle(h);
    uint8_t got[32];
    if (!ok || w != sz || !fileSha(path, got) || !skc::ctEqual(got, pl.sha, 32)) { wprintf(L"  ! %ls does not match the copy inside SnapKitSetup.exe\n", path.c_str()); return false; }
    if (list) list->push_back(pl);
    return true;
}
static bool recheck(const std::vector<Payload>& list, const wchar_t* when) {
    for (auto& pl : list) {
        uint8_t got[32];
        if (!fileSha(pl.path, got) || !skc::ctEqual(got, pl.sha, 32)) { wprintf(L"  ! %ls changed after it was unpacked (%ls) - stopped, nothing from it was run.\n", pl.path.c_str(), when); return false; }
    }
    return true;
}
// New 4 real PC fix (self-repair): a virus changed SnapKit.exe + snapkit64.exe right after they were copied into the program
// folder, so sealing from the installed files refused them ("2 refused"). The sealed copies are now made from THIS setup's
// own embedded files: written straight from the resources into <work>\seal as <name>.sealed (not .exe, so a file infector
// that looks for programs skips them), each read back and checked against the copy inside SnapKitSetup.exe. The engine then
// checks every one against its build's file table again before it seals it ("progfiles seal --from <work>\seal").
static bool stageSealed(const wstring& seal) {
    CreateDirectoryW(seal.c_str(), nullptr);   // inside the private work folder: SYSTEM + Administrators only
    struct { int id; const wchar_t* name; } f[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe"}, {IDR_SNAPKIT64, L"snapkit64.exe"}, {IDR_GUI, L"SnapKit.exe"}, {IDR_SNAPNOW, L"snapshot-now.cmd"},
        {IDR_DAILY, L"schedule-daily.cmd"}, {IDR_UNINSTALL, L"uninstall.cmd"}, {IDR_MAKEUSB, L"make-rescue-usb.cmd"} };
    int n = 0;
    for (auto& x : f) if (extractChecked(x.id, seal + L"\\" + x.name + L".sealed", nullptr)) ++n;
    return n == (int)(sizeof(f) / sizeof(f[0]));
}
// copy a file the admin put next to SnapKitSetup.exe (boot.wim / boot.sdi) into the work folder. The source is opened
// once (no link followed, nobody may write, delete or rename it meanwhile), its owner must be trusted, and the copy is
// read from that same open handle, so it cannot be swapped between the check and the copy.
static bool copyTrusted(const wstring& src, const wstring& dst, wstring& why) {
    HANDLE h = CreateFileW(src.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"cannot open it (error " + std::to_wstring(GetLastError()) + L")"; return false; }
    BY_HANDLE_FILE_INFORMATION fi{}; std::vector<BYTE> sd;
    if (!GetFileInformationByHandle(h, &fi) || (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) { CloseHandle(h); why = L"it is a link"; return false; }
    if (!handleSd(h, sd) || !trustedOwner(sdOwner(sd))) { why = L"it belongs to " + sidName(sdOwner(sd)) + L", not to an administrator"; CloseHandle(h); return false; }
    HANDLE o = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (o == INVALID_HANDLE_VALUE) { CloseHandle(h); why = L"cannot write the copy"; return false; }
    std::vector<uint8_t> b(1 << 20); DWORD n = 0, w = 0; bool ok = true;
    while (ok && ReadFile(h, b.data(), (DWORD)b.size(), &n, nullptr) && n) ok = WriteFile(o, b.data(), n, &w, nullptr) && w == n;
    CloseHandle(o); CloseHandle(h);
    if (!ok) { DeleteFileW(dst.c_str()); why = L"copy failed"; }
    return ok;
}

// Restore image check: while the image is mounted, a normal user who learned the random folder name could still create
// files inside folders of the image that Windows lets everyone write to (for example Windows\Temp of the image), because
// Windows lets every account pass through folders it cannot open. Such a file always belongs to that user's own account
// (nobody can make a file owned by someone else), so before the image is saved every item in it must belong to
// SYSTEM, TrustedInstaller / a service, a built-in group, or an administrator. Read with backup rights, links never followed.
// fix restore-image (real PCs): SeTakeOwnership too, and the result is reported - a privilege Windows did not give is
// named on the screen instead of failing later without a word. Returns false when one of them could not be switched on.
static bool backupPriv(bool on, bool report = false) {   // SeBackup + SeRestore + SeTakeOwnership: read and change any item of the mounted image
    HANDLE t; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) { if (report) wprintf(L"  ! cannot open this program's access token (error %lu).\n", GetLastError()); return false; }
    bool all = true;
    for (const wchar_t* n : { SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME }) {
        TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1;
        if (LookupPrivilegeValueW(nullptr, n, &tp.Privileges[0].Luid)) {
            tp.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0;
            SetLastError(0);
            if (!AdjustTokenPrivileges(t, FALSE, &tp, 0, nullptr, nullptr) || GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
                all = false; if (report && on) wprintf(L"  ! Windows did not give setup the right %ls (error %lu).\n", n, GetLastError());
            }
        } else all = false;
    }
    CloseHandle(t);
    return all;
}
// Close the image to normal accounts right after the mount: every folder / file of the image whose permissions let an
// account other than SYSTEM, Administrators or a service (TrustedInstaller) write, create, delete or change permissions
// keeps only its read / run rights (the restore system runs as SYSTEM, so this changes nothing there). From then on
// nobody else can add anything, so the owner check below cannot be raced. Returns how many items were closed.
static bool adminishSid(PSID s) {
    if (!s || !IsValidSid(s)) return false;
    if (sidIs(s, WinLocalSystemSid) || sidIs(s, WinBuiltinAdministratorsSid)) return true;
    PSID_IDENTIFIER_AUTHORITY a = GetSidIdentifierAuthority(s);
    static const BYTE nt[6] = {0, 0, 0, 0, 0, 5};
    return memcmp(a->Value, nt, 6) == 0 && *GetSidSubAuthorityCount(s) >= 1 && *GetSidSubAuthority(s, 0) == 80;   // NT SERVICE\* (TrustedInstaller)
}
// ---- fix restore-image 2 (real PC, Windows 10 32-bit, TEST build 80a1bd3: exit 3 "items in the image belong to a normal
// account"): Microsoft's own Winre.wim / boot.wim carry files whose owner is an account of Microsoft's image-build domain
// (seen: Users\Default\NTUSER.DAT{...}.TMContainer*.regtrans-ms and Windows\System32\config\SAM/SYSTEM/SOFTWARE/...
// {...}.TMContainer*.regtrans-ms, owner S-1-5-21-397955417-626881126-188441444-4882392). DISM keeps that owner when it
// mounts the image. Nobody on this PC can hold that account (it is not this PC's, not its domain's, nobody is signed in
// with it), so it cannot be "someone else writing into the image". Right after the mount - in the same step that closes the
// image to normal accounts - such items (and items without an owner) are given to Administrators. Every other owner is
// left as it is, so the final check stays strict: a file of a local account, of this PC's domain, of any account
// signed in now, or of any account this PC can name, still throws the image away.
struct ForeignCheck {
    std::vector<std::vector<BYTE>> domains;   // this PC's own account domain + the domain it is joined to
    std::vector<std::vector<BYTE>> signedIn;  // every account with a logon session on this PC right now
    std::map<wstring, bool> cache;
    size_t given = 0;
    ForeignCheck() {
        LSA_OBJECT_ATTRIBUTES oa{}; LSA_HANDLE ph = nullptr;
        if (LsaOpenPolicy(nullptr, &oa, POLICY_VIEW_LOCAL_INFORMATION, &ph) == 0) {
            POLICY_ACCOUNT_DOMAIN_INFO* ad = nullptr;
            if (LsaQueryInformationPolicy(ph, PolicyAccountDomainInformation, (PVOID*)&ad) == 0 && ad) { keep(domains, ad->DomainSid); LsaFreeMemory(ad); }
            POLICY_PRIMARY_DOMAIN_INFO* pd = nullptr;
            if (LsaQueryInformationPolicy(ph, PolicyPrimaryDomainInformation, (PVOID*)&pd) == 0 && pd) { keep(domains, pd->Sid); LsaFreeMemory(pd); }
            LsaClose(ph);
        }
        ULONG n = 0; PLUID ls = nullptr;
        if (LsaEnumerateLogonSessions(&n, &ls) == 0 && ls) {
            for (ULONG i = 0; i < n; ++i) { PSECURITY_LOGON_SESSION_DATA d = nullptr; if (LsaGetLogonSessionData(&ls[i], &d) == 0 && d) { keep(signedIn, d->Sid); LsaFreeReturnBuffer(d); } }
            LsaFreeReturnBuffer(ls);
        }
    }
    static void keep(std::vector<std::vector<BYTE>>& v, PSID s) { if (s && IsValidSid(s)) v.emplace_back((BYTE*)s, (BYTE*)s + GetLengthSid(s)); }
    // true only for S-1-5-21-a-b-c-rid accounts that cannot be a person or program on this PC
    bool foreign(PSID o) {
        if (!o || !IsValidSid(o)) return false;
        PSID_IDENTIFIER_AUTHORITY a = GetSidIdentifierAuthority(o);
        static const BYTE nt[6] = {0, 0, 0, 0, 0, 5};
        if (memcmp(a->Value, nt, 6) != 0 || *GetSidSubAuthorityCount(o) != 5 || *GetSidSubAuthority(o, 0) != 21) return false;   // only domain-style accounts (Azure AD S-1-12-1-... etc. stay strict)
        LPWSTR ss = nullptr; if (!ConvertSidToStringSidW(o, &ss)) return false;
        wstring k = ss; LocalFree(ss);
        auto it = cache.find(k); if (it != cache.end()) return it->second;
        bool f = true;
        for (auto& d : domains) {   // same domain part (first 4 sub-authorities) as this PC / its domain
            PSID ds = (PSID)d.data();
            if (*GetSidSubAuthorityCount(ds) == 4) { bool same = true; for (int i = 0; i < 4; ++i) if (*GetSidSubAuthority(ds, i) != *GetSidSubAuthority(o, i)) same = false; if (same) f = false; }
        }
        for (auto& s : signedIn) if (EqualSid((PSID)s.data(), o)) f = false;
        if (f) { wchar_t n[256], dm[256]; DWORD nn = 256, dn = 256; SID_NAME_USE u; if (LookupAccountSidW(nullptr, o, n, &nn, dm, &dn, &u)) f = false; }   // this PC can name it: treat as real
        return cache[k] = f;
    }
};
static bool giveToAdmins(HANDLE h) {
    BYTE b[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof(b);
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, b, &n)) return false;
    SECURITY_DESCRIPTOR sd; InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    return SetSecurityDescriptorOwner(&sd, (PSID)b, FALSE) && SetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, &sd);
}
static size_t closeItem(const wstring& p, ForeignCheck& fc) {
    HANDLE h = CreateFileW(p.c_str(), READ_CONTROL | WRITE_DAC | WRITE_OWNER, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(p.c_str(), READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    {   // fix restore-image 2: owner of Microsoft's build domain (or no owner at all) -> Administrators
        std::vector<BYTE> os(256); DWORD on = 0;
        bool og = GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, os.data(), (DWORD)os.size(), &on) != 0;
        if (!og && GetLastError() == ERROR_INSUFFICIENT_BUFFER && on) { os.assign(on, 0); og = GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, os.data(), (DWORD)os.size(), &on) != 0; }
        if (og) { PSID o = sdOwner(os); if ((!o || fc.foreign(o)) && giveToAdmins(h)) ++fc.given; }
    }
    std::vector<BYTE> sd(1024); DWORD need = 0; size_t changed = 0;
    bool got = GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need) != 0;
    if (!got && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need) { sd.assign(need, 0); got = GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need) != 0; }
    BOOL present = FALSE, def = FALSE; PACL d = nullptr;
    if (got && GetSecurityDescriptorDacl(sd.data(), &present, &d, &def) && present && d) {
        std::vector<BYTE> acl((BYTE*)d, (BYTE*)d + d->AclSize); PACL n = (PACL)acl.data();
        const DWORD W = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | MAXIMUM_ALLOWED;
        for (DWORD i = 0; i < n->AceCount; ++i) {
            ACE_HEADER* ah = nullptr; if (!GetAce(n, i, (LPVOID*)&ah)) continue;
            if (ah->AceType == ACCESS_DENIED_ACE_TYPE || ah->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE || ah->AceType == SYSTEM_AUDIT_ACE_TYPE) continue;
            ACCESS_MASK* m = &((ACCESS_ALLOWED_ACE*)ah)->Mask;   // the mask follows the header in every ACE type
            if (ah->AceType == ACCESS_ALLOWED_ACE_TYPE && adminishSid((PSID)&((ACCESS_ALLOWED_ACE*)ah)->SidStart)) continue;
            ACCESS_MASK o = *m;
            if (*m & GENERIC_ALL) *m = (*m & ~GENERIC_ALL) | GENERIC_READ | GENERIC_EXECUTE;
            *m &= ~W;
            if (*m != o) ++changed;
        }
        if (changed) {
            SECURITY_DESCRIPTOR nsd; InitializeSecurityDescriptor(&nsd, SECURITY_DESCRIPTOR_REVISION);
            SECURITY_DESCRIPTOR_CONTROL c = 0; DWORD rev = 0; GetSecurityDescriptorControl(sd.data(), &c, &rev);
            SetSecurityDescriptorDacl(&nsd, TRUE, n, FALSE);
            SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION | ((c & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
            if (!SetKernelObjectSecurity(h, si, &nsd) && !SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, &nsd)) changed = 0;
        }
    }
    CloseHandle(h);
    return changed ? 1 : 0;
}
static void closeImage(const wstring& dir, int depth, size_t& closed, size_t& items, ForeignCheck& fc) {
    if (depth > 80) return;
    if (depth == 0) closed += closeItem(dir, fc);
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        wstring c = dir + L"\\" + fd.cFileName; ++items;
        closed += closeItem(c, fc);   // a folder is closed before anything inside it is looked at
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) closeImage(c, depth + 1, closed, items, fc);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}
static bool imageOwnerOk(PSID o, std::map<wstring, bool>& cache) {
    if (!o || !IsValidSid(o)) return false;
    PSID_IDENTIFIER_AUTHORITY a = GetSidIdentifierAuthority(o);
    static const BYTE nt[6] = {0, 0, 0, 0, 0, 5};
    if (memcmp(a->Value, nt, 6) == 0 && *GetSidSubAuthorityCount(o) >= 1 && *GetSidSubAuthority(o, 0) != 21) return true;   // SYSTEM, services, built-in groups
    LPWSTR ss = nullptr; if (!ConvertSidToStringSidW(o, &ss)) return false;
    wstring k = ss; LocalFree(ss);
    auto it = cache.find(k); if (it != cache.end()) return it->second;
    return cache[k] = trustedOwner(o);   // an account: only an administrator
}
static void scanImage(const wstring& dir, int depth, std::map<wstring, bool>& cache, std::vector<wstring>& bad, size_t& items) {
    if (depth > 80 || bad.size() >= 20) return;
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        wstring c = dir + L"\\" + fd.cFileName; ++items;
        HANDLE h = CreateFileW(c.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        std::vector<BYTE> sd; bool ok = false; wstring who = L"owner unreadable";
        if (h != INVALID_HANDLE_VALUE) {
            DWORD need = 0; sd.assign(256, 0);
            bool got = GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need) != 0;
            if (!got && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need) { sd.assign(need, 0); got = GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need) != 0; }
            CloseHandle(h);
            if (got) { PSID o = sdOwner(sd); ok = imageOwnerOk(o, cache); if (!ok) who = sidName(o); }
        }
        if (!ok) bad.push_back((c.compare(0, 4, L"\\\\?\\") == 0 ? c.substr(4) : c) + L"  (" + who + L")");
        else if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) scanImage(c, depth + 1, cache, bad, items);
    } while (FindNextFileW(f, &fd) && bad.size() < 20);
    FindClose(f);
}
// fix restore-image 2: walk the image with the \\?\ form (WinSxS names inside C:\Windows\Temp\SnapKitSetup-<32>\mount pass
// 260 characters; the plain form made those items unreadable = "owner unreadable" in the check)
static wstring longPath(const wstring& p) { return p.compare(0, 4, L"\\\\?\\") == 0 || p.size() < 3 || p[1] != L':' ? p : L"\\\\?\\" + p; }
static void sayEnAr(const wchar_t* en, const wchar_t* ar);
static void closeMountedImage(const wstring& mnt) {
    size_t closed = 0, items = 0; ForeignCheck fc;
    backupPriv(true); closeImage(longPath(mnt), 0, closed, items, fc); backupPriv(false);
    wprintf(L"  Restore image closed to normal accounts (%zu of %zu items had write rights for them).\n", closed, items);
    if (fc.given) {
        wchar_t en[400], ar[400];
        swprintf(en, 400, L"  %zu items of the image belonged to an account from outside this PC (Microsoft's image-build account) - now owned by Administrators.", fc.given);
        swprintf(ar, 400, L"  %zu عنصرًا في الصورة كانت مملوكة لحساب من خارج هذا الجهاز (حساب بناء الصور لدى مايكروسوفت) - أصبحت الآن مملوكة للمسؤولين.", fc.given);
        sayEnAr(en, ar);
    }
}
// test hooks (only CI sets them): wait until this file exists, so a test can act inside the mounted image.
// SK_SETUP_TEST_HOLD = right after the mount (before the image is closed), SK_SETUP_TEST_HOLD2 = after every check,
// just before the image is saved. "<file>.waiting" tells the test that setup has reached the point.
static void testHold(const wchar_t* var) {
    wchar_t b[MAX_PATH] = {0};
    if (!skHookVar(var, b, MAX_PATH) || !b[0]) return;
    wprintf(L"  (test) holding until %ls exists\n", b);
    writeText(wstring(b) + L".waiting", "waiting");
    for (int i = 0; i < 1200 && !exists(b); ++i) Sleep(500);
}

// ---- sec fix 9: what goes into a restore image (new build AND the /update refresh use exactly this) -------------
// Every restore image SnapKit makes or refreshes carries Windows\System32\snapkit-image.txt (the "image marker"):
//   SKIMG1 / version / arch / SHA-256 of the engine, boot screen, text menu, rescue menu, start script / SHA-256 of
//   this PC's key (or none). The same text plus "wim=<SHA-256 of boot.wim>" sits next to boot.wim on the SnapKit
//   partition (sources\snapkit-image.txt), so /update can see without mounting whether the image is current.
// Images made before sec fix 9 have no marker: /update always refreshes them.
static const wchar_t* SETUP_VER_IMG = L"0.7";   // = SETUP_VER (kept separate: SETUP_VER is declared further down)
static std::string g_imgMarker;                  // marker of the image built / refreshed in this run (without the wim line)
static std::string hexA(const uint8_t* p, size_t n) { return skc::hexEnc(p, n); }
static bool resSha(int id, uint8_t out[32]) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA); if (!r) return false;
    HGLOBAL g = LoadResource(nullptr, r); DWORD sz = SizeofResource(nullptr, r); const void* p = LockResource(g); if (!p) return false;
    skc::sha256(p, sz, out); return true;
}
static std::string toUtf8W(const wstring& w) {
    int m = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string u(m, 0); if (m) WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &u[0], m, nullptr, nullptr); return u;
}
// the marker this setup would write for an image of the given bitness with the given PC key hash (nullptr = no key)
static std::string imageMarker(bool x64, const uint8_t* keySha) {
    struct { const char* name; int id; } f[] = { {"engine", x64 ? IDR_SNAPKIT64 : IDR_SNAPKIT32}, {"skboot", x64 ? IDR_SKBOOT64 : IDR_SKBOOT32},
        {"menu", IDR_RESTOREMENU}, {"rescue", IDR_RESCUE}, {"start", IDR_RESTSTART} };
    std::string m = "SKIMG1\r\nversion=" + toUtf8W(SETUP_VER_IMG) + "\r\narch=" + (x64 ? "64" : "32") + "\r\n";
    for (auto& e : f) { uint8_t h[32]; if (!resSha(e.id, h)) return ""; m += std::string(e.name) + "=" + hexA(h, 32) + "\r\n"; }
    m += "pckey=" + (keySha ? hexA(keySha, 32) : std::string("none")) + "\r\n";
    return m;
}
// EN line on the console + log; the Arabic line next to it (UTF-8 in the log and in redirected output, real
// characters on a console). Plain words for a non-technical customer.
static void sayEnAr(const wchar_t* en, const wchar_t* ar);
// vss writers fix: the real reason of a failed first snapshot, read from the engine ("snapshot-why --tsv": result, kind,
// code, drive, time, detail) and said in English + Arabic. "Store too small" only for kind store-full.
struct WhyMsg { const wchar_t* kind; const wchar_t* en; const wchar_t* ar; };
static const WhyMsg SETUP_WHY[] = {
    {L"vss-writers", L"Windows' shadow copy (VSS) did not work: its writers did not answer (tried 3 times), and a snapshot without them failed too. Restart the PC, then press \"Take snapshot now\" in SnapKit.",
                     L"لم تعمل النسخ الظلية في ويندوز (VSS): لم تستجب برامج النسخ (3 محاولات)، وفشلت اللقطة بدونها أيضاً. أعد تشغيل الجهاز ثم اضغط \"التقاط لقطة الآن\" في SnapKit."},
    {L"vss-busy",    L"Another program was making a Windows shadow copy at the same time. Press \"Take snapshot now\" in SnapKit in a few minutes.",
                     L"كان برنامج آخر يأخذ نسخة ظلية في ويندوز في الوقت نفسه. اضغط \"التقاط لقطة الآن\" في SnapKit بعد بضع دقائق."},
    {L"vss-space",   L"Windows needs more free space on the protected drive for the shadow copy. Free up space there, then press \"Take snapshot now\".",
                     L"يحتاج ويندوز إلى مساحة فارغة أكبر على القرص المحمي لأخذ النسخة الظلية. وفّر مساحة عليه ثم اضغط \"التقاط لقطة الآن\"."},
    {L"vss-missing", L"Windows' shadow copy (VSS) is not available on this PC.", L"النسخ الظلية في ويندوز (VSS) غير متاحة على هذا الجهاز."},
    {L"vss",         L"Windows' shadow copy (VSS) failed. Restart the PC, then press \"Take snapshot now\" in SnapKit.",
                     L"فشلت النسخ الظلية في ويندوز (VSS). أعد تشغيل الجهاز ثم اضغط \"التقاط لقطة الآن\" في SnapKit."},
    {L"store-full",  L"The snapshot store is too small for this drive: it ran out of space. Run uninstall.cmd and install again with a bigger store.",
                     L"مساحة تخزين اللقطات صغيرة جداً لهذا القرص: نفدت المساحة. شغّل uninstall.cmd ثم ثبّت من جديد بمساحة تخزين أكبر."},
    {L"licence",     L"SnapKit is not activated on this PC. Open SnapKit -> Activate SnapKit to see why.",
                     L"SnapKit غير مُفعّل على هذا الجهاز. افتح SnapKit ثم شاشة التفعيل لمعرفة السبب."},
    {L"password",    L"Encrypted snapshots need the restore password.", L"تحتاج اللقطات المشفّرة إلى كلمة مرور الاستعادة."},
    {L"drive",       L"The drive or the snapshot store could not be used.", L"تعذّر استخدام القرص أو مساحة تخزين اللقطات."},
    {L"error",       L"The snapshot stopped with an error.", L"توقفت اللقطة بسبب خطأ."},
};
static void firstSnapshotReason() {
    wchar_t pfd[MAX_PATH]; ExpandEnvironmentStringsW(g_os64 ? L"%ProgramW6432%" : L"%ProgramFiles%", pfd, MAX_PATH);
    wstring dir = pfd; if (dir.find(L'%') != wstring::npos) { ExpandEnvironmentStringsW(L"%ProgramFiles%", pfd, MAX_PATH); dir = pfd; }
    wstring eng = dir + L"\\SnapKit\\" + (g_os64 ? L"snapkit64.exe" : L"snapkit32.exe"), o;
    run(L"\"" + eng + L"\" snapshot-why --tsv", &o, false);
    wstring kind, code, detail;
    { size_t a = o.find(L'\t'); if (a != wstring::npos) { size_t b = o.find(L'\t', a + 1); kind = o.substr(a + 1, b == wstring::npos ? wstring::npos : b - a - 1);
        if (b != wstring::npos) { size_t c = o.find(L'\t', b + 1); code = o.substr(b + 1, c == wstring::npos ? wstring::npos : c - b - 1);
            size_t d = c, n = 0; while (d != wstring::npos && n < 2) { d = o.find(L'\t', d + 1); ++n; }
            if (d != wstring::npos) { detail = o.substr(d + 1); while (!detail.empty() && (detail.back() == L'\n' || detail.back() == L'\r')) detail.pop_back(); } } } }
    const WhyMsg* m = &SETUP_WHY[sizeof(SETUP_WHY) / sizeof(SETUP_WHY[0]) - 1];
    for (auto& w : SETUP_WHY) if (kind == w.kind) m = &w;
    wprintf(L"\n  ! Installed, but the first snapshot was not taken.\n");
    sayEnAr((wstring(L"    Reason: ") + m->en).c_str(), (wstring(L"    السبب: ") + m->ar).c_str());
    if (!detail.empty()) wprintf(L"    Details: %ls (code %ls)\n", detail.c_str(), code.c_str());
}
static void sayEnAr(const wchar_t* en, const wchar_t* ar) {
    wprintf(L"%ls\n", en);
    wstring a = wstring(ar) + L"\n";
    HANDLE ho = GetStdHandle(STD_OUTPUT_HANDLE); DWORD mode = 0, w = 0;
    if (ho != INVALID_HANDLE_VALUE && GetConsoleMode(ho, &mode)) { fflush(stdout); WriteConsoleW(ho, a.c_str(), (DWORD)a.size(), &w, nullptr); }
    else { std::string u = toUtf8W(a); fflush(stdout); fwrite(u.data(), 1, u.size(), stdout); fflush(stdout); }
    std::string u = toUtf8W(a); logRaw(u.data(), u.size());
}
// ---- fix restore-image (real PCs, Windows 7 SP1 x64 + Windows 10 32-bit, TEST build ddc9af7: exit 3) ----------------
// Root cause: Windows Recovery images already contain System32\winpeshl.ini (and on images refreshed by /update, older
// SnapKit files). Those files belong to TrustedInstaller, give Administrators read-only rights and often carry the
// read-only / hidden / system attributes, so the plain CreateFile(CREATE_ALWAYS) in writeText failed with "Access is denied"
// and fillImage returned false without a word. Now every file that goes into the image is written by imgWriteData:
//   SeBackup + SeRestore + SeTakeOwnership on; an existing file is opened with backup semantics, its attributes cleared and
//   it is deleted (if even that is refused: Administrators become its owner and get full control, then it is deleted);
//   the new file is created with backup semantics (if the folder refuses: Administrators take the folder over, once).
// Every step that fails prints which file and the Windows error text, so a failure on a customer PC can be read from the
// screen / log. The caller then throws the mounted image away (/Discard, /Cleanup-Wim when that fails).
static wstring errText(DWORD e) {
    wchar_t* m = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), (LPWSTR)&m, 0, nullptr);
    if (!n) n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, (LPWSTR)&m, 0, nullptr);
    wstring t = n && m ? wstring(m) : L""; if (m) LocalFree(m);
    while (!t.empty() && (t.back() == L'\n' || t.back() == L'\r' || t.back() == L' ' || t.back() == L'.')) t.pop_back();
    return L"error " + std::to_wstring(e) + (t.empty() ? L"" : L": " + t);
}
static wstring imgShort(const wstring& p) {   // "...\mount\Windows\System32\winpeshl.ini" -> "Windows\System32\winpeshl.ini"
    size_t i = lowerW(p).rfind(L"\\windows\\"); return i == wstring::npos ? p : p.substr(i + 1);   // the LAST one: the work folder is in C:\Windows\Temp
}
static bool imgTakeOver(const wstring& p, wstring& why) {   // owner = Administrators, + Administrators full control
    HANDLE h = CreateFileW(p.c_str(), READ_CONTROL | WRITE_DAC | WRITE_OWNER, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"cannot open " + imgShort(p) + L" to take it over (" + errText(GetLastError()) + L")"; return false; }
    BYTE adm[SECURITY_MAX_SID_SIZE]; DWORD an = sizeof(adm);
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm, &an)) { why = L"cannot build the Administrators SID"; CloseHandle(h); return false; }
    DWORD e = SetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, (PSID)adm, nullptr, nullptr, nullptr);
    if (e) { why = L"cannot make Administrators the owner of " + imgShort(p) + L" (" + errText(e) + L")"; CloseHandle(h); return false; }
    PACL old = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    e = GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &old, nullptr, &sd);
    if (!e) {
        EXPLICIT_ACCESSW ea{}; ea.grfAccessPermissions = FILE_ALL_ACCESS; ea.grfAccessMode = GRANT_ACCESS; ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP; ea.Trustee.ptstrName = (LPWSTR)(PSID)adm;
        PACL nw = nullptr; e = SetEntriesInAclW(1, &ea, old, &nw);
        if (!e) { e = SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nw, nullptr); LocalFree(nw); }
    }
    if (sd) LocalFree(sd);
    CloseHandle(h);
    if (e) { why = L"cannot give Administrators full control of " + imgShort(p) + L" (" + errText(e) + L")"; return false; }
    return true;
}
static bool imgDeleteOnce(const wstring& p, DWORD& err) {   // clear read-only / hidden / system, then delete (backup semantics)
    HANDLE h = CreateFileW(p.c_str(), DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = GetLastError(); return false; }
    FILE_BASIC_INFO bi{}; bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    FILE_DISPOSITION_INFO di{}; di.DeleteFile = TRUE;
    bool ok = SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof(bi)) && SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof(di));
    if (!ok) err = GetLastError();
    CloseHandle(h);
    return ok;
}
// an item already at this place in the image is removed first; says what was there (owner, attributes) for the log
static bool imgRemoveExisting(const wstring& p, wstring& why) {
    DWORD a = GetFileAttributesW(p.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return true;
        why = L"cannot read the attributes of " + imgShort(p) + L" (" + errText(e) + L")"; return false;
    }
    if ((a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT)) { why = L"a folder named " + imgShort(p) + L" is in the way"; return false; }
    wstring owner = L"owner unknown";
    {   HANDLE h = CreateFileW(p.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) { PSID o = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
            if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &o, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS) owner = L"owner " + sidName(o);
            if (sd) LocalFree(sd);
            CloseHandle(h); } }
    wstring at; if (a & FILE_ATTRIBUTE_READONLY) at += L" read-only"; if (a & FILE_ATTRIBUTE_HIDDEN) at += L" hidden"; if (a & FILE_ATTRIBUTE_SYSTEM) at += L" system";
    wprintf(L"    replacing %ls that is already in the image (%ls%ls%ls)\n", imgShort(p).c_str(), owner.c_str(), at.empty() ? L"" : L",", at.c_str());
    DWORD e = 0;
    if (imgDeleteOnce(p, e)) return true;
    wstring w;
    if (!imgTakeOver(p, w)) { why = L"cannot remove the old " + imgShort(p) + L" (" + errText(e) + L"); " + w; return false; }
    if (imgDeleteOnce(p, e)) { wprintf(L"    (took %ls over for Administrators first)\n", imgShort(p).c_str()); return true; }
    why = L"cannot remove the old " + imgShort(p) + L" even after taking it over (" + errText(e) + L")";
    return false;
}
static bool imgWriteData(const wstring& p, const void* data, size_t n, wstring& why) {
    if (!imgRemoveExisting(p, why)) return false;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 2; ++attempt) {
        h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD e = GetLastError();
        if (e == ERROR_ACCESS_DENIED && attempt == 0) {
            wstring w;
            if (!imgTakeOver(dirOf(p), w)) { why = L"cannot create " + imgShort(p) + L" (" + errText(e) + L"); " + w; return false; }
            wprintf(L"    (the folder %ls refused new files; Administrators took it over)\n", imgShort(dirOf(p)).c_str());
            continue;
        }
        why = L"cannot create " + imgShort(p) + L" (" + errText(e) + L")"; return false;
    }
    const uint8_t* b = (const uint8_t*)data; size_t left = n; bool ok = true; DWORD e = 0;
    while (ok && left) { DWORD w = 0, c = (DWORD)(left > (1u << 20) ? (1u << 20) : left); ok = WriteFile(h, b, c, &w, nullptr) && w == c; if (!ok) e = GetLastError(); b += c; left -= c; }
    if (ok && !FlushFileBuffers(h)) { ok = false; e = GetLastError(); }
    CloseHandle(h);
    if (!ok) { why = L"cannot write " + imgShort(p) + L" (" + errText(e) + L" - is the disk full?)"; DeleteFileW(p.c_str()); return false; }
    return true;
}
static bool imgExtract(int id, const wstring& path, std::vector<Payload>& list) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA);
    HGLOBAL g = r ? LoadResource(nullptr, r) : nullptr; DWORD sz = r ? SizeofResource(nullptr, r) : 0;
    const void* p = g ? LockResource(g) : nullptr;
    if (!p) { wprintf(L"  ! restore image: the copy of %ls inside SnapKitSetup.exe is missing (resource %d).\n", imgShort(path).c_str(), id); return false; }
    Payload pl; pl.path = path; skc::sha256(p, sz, pl.sha);
    wstring why;
    if (!imgWriteData(path, p, sz, why)) { wprintf(L"  ! restore image: %ls\n", why.c_str()); return false; }
    uint8_t got[32];
    if (!fileSha(path, got)) { wprintf(L"  ! restore image: %ls was written but cannot be read back (%ls)\n", imgShort(path).c_str(), errText(GetLastError()).c_str()); return false; }
    if (!skc::ctEqual(got, pl.sha, 32)) { wprintf(L"  ! restore image: %ls does not match the copy inside SnapKitSetup.exe\n", imgShort(path).c_str()); return false; }
    list.push_back(pl);
    return true;
}
static bool imgText(const wstring& path, const std::string& text, std::vector<Payload>& list) {
    wstring why;
    if (!imgWriteData(path, text.data(), text.size(), why)) { wprintf(L"  ! restore image: %ls\n", why.c_str()); return false; }
    Payload pl; pl.path = path; skc::sha256(text.data(), text.size(), pl.sha); list.push_back(pl);
    return true;
}
static bool imgMkdir(const wstring& p, wstring& why) {
    DWORD a = GetFileAttributesW(p.c_str());
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT)) return true;
    if (a != INVALID_FILE_ATTRIBUTES && !imgRemoveExisting(p, why)) return false;
    if (CreateDirectoryW(p.c_str(), nullptr)) return true;
    DWORD e = GetLastError();
    if (e == ERROR_ACCESS_DENIED) {
        wstring w;
        if (imgTakeOver(dirOf(p), w) && CreateDirectoryW(p.c_str(), nullptr)) return true;
        e = GetLastError(); if (!w.empty()) { why = L"cannot create the folder " + imgShort(p) + L" (" + w + L")"; return false; }
    }
    why = L"cannot create the folder " + imgShort(p) + L" (" + errText(e) + L")"; return false;
}
static bool readWhole(const wstring& path, std::string& out, uint64_t cap) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{}; bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart >= 0 && (uint64_t)sz.QuadPart <= cap;
    if (ok) { out.assign((size_t)sz.QuadPart, 0); DWORD r = 0; size_t o = 0;
        while (ok && o < out.size()) { DWORD c = (DWORD)((out.size() - o) > (1u << 20) ? (1u << 20) : (out.size() - o)); ok = ReadFile(h, &out[o], c, &r, nullptr) && r == c; o += c; } }
    CloseHandle(h); return ok;
}
// put the SnapKit files into a mounted image (mnt = mount folder): engine, boot screen, menus, fonts for Arabic,
// this PC's key, winpeshl.ini and the image marker. Each file is hash-checked when written; img gets them all.
static bool fillImage(const wstring& mnt, bool x64, std::vector<Payload>& img, std::string& markerOut) {
    wstring s32 = mnt + L"\\Windows\\System32";
    if (GetFileAttributesW(s32.c_str()) == INVALID_FILE_ATTRIBUTES) { wprintf(L"  ! the image has no Windows\\System32 folder (%ls).\n", errText(GetLastError()).c_str()); return false; }
    wprintf(L"  Putting the SnapKit files into the restore image...\n");
    // fix restore-image: SeBackup / SeRestore / SeTakeOwnership for every write into the image (files there belong to
    // TrustedInstaller); switched off again at the end
    backupPriv(true, true);
    struct PrivOff { ~PrivOff() { backupPriv(false); } } privOff;
    bool good = imgExtract(x64 ? IDR_SNAPKIT64 : IDR_SNAPKIT32, s32 + L"\\snapkit.exe", img)
             && imgExtract(IDR_RESTOREMENU, s32 + L"\\restore-menu.cmd", img)
             && imgExtract(IDR_RESCUE, s32 + L"\\rescue.cmd", img)
             // 0.6: simple picture screen (skboot.exe) started by restore-start.cmd; the text menu stays as the fallback
             && imgExtract(x64 ? IDR_SKBOOT64 : IDR_SKBOOT32, s32 + L"\\skboot.exe", img)
             && imgExtract(IDR_RESTSTART, s32 + L"\\restore-start.cmd", img);
    // fonts with Arabic letters from this PC's own Windows, so Arabic never shows as boxes in the restore screen
    // (WinRE images often carry only Latin fonts); skboot loads them privately from System32\SnapKitFonts. Not needed
    // for a restore: a font that cannot be copied is named and skipped.
    int fonts = 0;
    if (good) {
        wstring fd = s32 + L"\\SnapKitFonts", why;
        if (!imgMkdir(fd, why)) wprintf(L"  note: no Arabic fonts in the restore image: %ls\n", why.c_str());
        else {
            const wchar_t* ff[] = { L"segoeui.ttf", L"segoeuib.ttf", L"tahoma.ttf", L"tahomabd.ttf", L"arial.ttf" };
            for (auto f : ff) {
                wstring src = g_win + L"\\Fonts\\" + f; std::string data;
                if (!exists(src)) continue;
                if (!readWhole(src, data, 64u << 20)) { wprintf(L"  note: font %ls not readable (%ls) - skipped\n", f, errText(GetLastError()).c_str()); continue; }
                if (imgWriteData(fd + L"\\" + f, data.data(), data.size(), why)) ++fonts; else wprintf(L"  note: font skipped: %ls\n", why.c_str());
            }
        }
        wprintf(L"  Restore screen: picture screen + text menu fallback, %d font file(s) for Arabic.\n", fonts);
    }
    // sec fix 3 (H3b): this PC's key, so the restore system uses only the stores registered to this PC (store.sig) and never
    // auth.dat / licence / settings from another drive. Made by the engine itself (from its admin-only machine.key).
    // fix restore-image: the engine writes the key into the private work folder; setup then puts it into the image
    // (the image's System32 may refuse new files to a program without backup rights).
    bool haveKey = false; uint8_t keySha[32] = {0};
    if (good) {
        wstring kf = s32 + L"\\snapkit-pc.key", why, ko;
        if (!imgRemoveExisting(kf, why)) { wprintf(L"  ! restore image: %ls\n", why.c_str()); good = false; }   // sec fix 9: an old key copy is never kept
        wstring tmpKey = (g_work.empty() ? mnt + L"\\.." : g_work) + L"\\pc-image-" + randHex(6) + L".key";
        DWORD krc = good ? run(L"\"" + s32 + L"\\snapkit.exe\" pc-key export \"" + tmpKey + L"\"", &ko, false) : 1;
        std::string key;
        if (good && krc == 0 && readWhole(tmpKey, key, 1 << 16) && !key.empty()) {
            std::vector<Payload> one;
            if (imgText(kf, key, one)) { img.push_back(one[0]); memcpy(keySha, one[0].sha, 32); haveKey = true; wprintf(L"  PC key put into the restore image (it only uses snapshot stores registered to this PC).\n"); }
            else good = false;
        } else if (good) {
            wstring k1 = trimW(ko); if (k1.size() > 200) k1 = k1.substr(0, 200);
            wprintf(L"  ! the PC key could not be made (code %lu%ls%ls) - the restore system will ignore stores on removable drives.\n", krc, k1.empty() ? L"" : L": ", k1.c_str());
        }
        if (!key.empty()) SecureZeroMemory(&key[0], key.size());
        DeleteFileW(tmpKey.c_str());
    }
    if (good) {
        std::string ini = "[LaunchApps]\r\n";
        if (exists(s32 + L"\\wpeinit.exe")) ini += "%SYSTEMROOT%\\System32\\wpeinit.exe\r\n";
        ini += "%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\restore-start.cmd\r\n";
        good = imgText(s32 + L"\\winpeshl.ini", ini, img);
    }
    // sec fix 9: the image marker (what is inside, for the next /update)
    std::string mk = good ? imageMarker(x64, haveKey ? keySha : nullptr) : "";
    if (good && mk.empty()) { wprintf(L"  ! restore image: the version note could not be made (a file inside SnapKitSetup.exe is missing).\n"); good = false; }
    if (good) { good = imgText(s32 + L"\\snapkit-image.txt", mk, img); if (good) markerOut = mk; }
    if (good) {   // winpeshl.ini decides what runs at boot: read everything back
        good = recheck(img, L"before saving the restore image");
        if (good) wprintf(L"  %zu SnapKit files in the restore image checked (SHA-256).\n", img.size());
    }
    return good;
}

// ---- Build boot.wim from the PC's own WinRE --------------------------------------------
// sec fix 11: fallback chain when the PC has no working Windows Recovery (common on non-genuine / OEM-stripped installs):
//   1. Winre.wim in System32\Recovery  2. where "reagentc /info" says it is  3. hidden copies on any fixed drive
//   4. reagentc /disable trick  5. a Windows ISO / install.wim / install.esd / winre.wim the user points to (/winre <path>,
//   or any mounted disc / USB with sources\install.wim) - Winre.wim is taken out of it.  6. nothing: plain message.
static wstring g_winreArg;   // /winre <file or drive>  (or env SK_WINRE_SRC)
static wstring g_pathUsed;   // plain words for the screen / log: which way the image was found
static wstring g_winreTmp;   // temp mount folder used while extracting from an install image
static wstring g_sdiHint;    // fix restore-image: a boot.sdi found next to the recovery image / on the Windows disc (copied to the work folder)
static bool    g_reOffByUs = false;   // fix restore-image: "reagentc /disable" was run by setup -> always re-enabled afterwards
static bool wimLooksOk(const wstring& p) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char m[8] = {0}; DWORD n = 0; ReadFile(h, m, 8, &n, nullptr);
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz); CloseHandle(h);
    return n == 8 && memcmp(m, "MSWIM\0\0\0", 8) == 0 && sz.QuadPart > 1000000;
}
static wstring lowerPath(wstring v) { for (auto& c : v) c = towlower(c); return v; }
static bool endsWithI(const wstring& s, const wchar_t* e) { wstring a = lowerPath(s), b = e; return a.size() >= b.size() && a.compare(a.size() - b.size(), b.size(), b) == 0; }
// fix restore-image: copy with backup semantics (recovery folders such as C:\Recovery or a System Reserved partition are
// often readable only by SYSTEM); every failure says which file and why
static bool copyBackup(const wstring& src, const wstring& dst, wstring& why) {
    HANDLE h = CreateFileW(src.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"cannot open " + src + L" (" + errText(GetLastError()) + L")"; return false; }
    HANDLE o = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (o == INVALID_HANDLE_VALUE) { why = L"cannot create " + dst + L" (" + errText(GetLastError()) + L")"; CloseHandle(h); return false; }
    std::vector<uint8_t> b(1 << 20); DWORD n = 0, w = 0; bool ok = true; DWORD e = 0;
    for (;;) {
        if (!ReadFile(h, b.data(), (DWORD)b.size(), &n, nullptr)) { ok = false; e = GetLastError(); why = L"read error in " + src; break; }
        if (!n) break;
        if (!WriteFile(o, b.data(), n, &w, nullptr) || w != n) { ok = false; e = GetLastError(); why = L"write error in " + dst + L" - is the disk full?"; break; }
    }
    CloseHandle(o); CloseHandle(h);
    if (!ok) { why += L" (" + errText(e) + L")"; DeleteFileW(dst.c_str()); }
    return ok;
}
static void noteSdiNear(const wstring& dir, const wstring& work) {   // boot.sdi next to a recovery image / on a Windows disc
    if (!g_sdiHint.empty()) return;
    for (const wchar_t* sub : { L"\\boot.sdi", L"\\boot\\boot.sdi" }) {
        wstring f = dir + sub, t = work + L"\\src-boot.sdi", why;
        if (exists(f) && copyBackup(f, t, why)) { g_sdiHint = t; return; }
    }
}
// take Winre.wim out of an install image (wim): mount read-only, copy, discard. Only the first two editions are tried
// (Winre.wim is the same in every edition, and each mount takes minutes).
static bool winreFromInstall(const wstring& wimIn, const wstring& work, wstring& outWim) {
    wstring dism = L"\"" + g_sys + L"\\dism.exe\"", info;
    wprintf(L"  Looking inside %ls for Winre.wim (takes a few minutes)...\n", wimIn.c_str());
    run(dism + L" /Get-WimInfo /WimFile:\"" + wimIn + L"\"", &info, false);
    std::vector<int> idx;
    for (size_t p = 0; (p = info.find(L"Index : ", p)) != wstring::npos && idx.size() < 2; p += 8) idx.push_back(_wtoi(info.c_str() + p + 8));
    if (idx.empty()) idx.push_back(1);
    for (int ix : idx) {
        wstring mnt = work + L"\\instmnt"; CreateDirectoryW(mnt.c_str(), nullptr); g_winreTmp = mnt;
        DWORD mrc = run(dism + L" /Mount-Wim /WimFile:\"" + wimIn + L"\" /Index:" + std::to_wstring(ix) + L" /MountDir:\"" + mnt + L"\" /ReadOnly", nullptr, false);
        if (mrc != 0) { wprintf(L"  ! DISM could not open edition %d of %ls (code %lu).\n", ix, wimIn.c_str(), mrc); run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" /Discard", nullptr, false); RemoveDirectoryW(mnt.c_str()); g_winreTmp.clear(); continue; }
        wstring f = mnt + L"\\Windows\\System32\\Recovery\\Winre.wim", why;
        bool ok = false;
        if (exists(f)) { outWim = work + L"\\winre-src.wim"; ok = copyBackup(f, outWim, why); if (!ok) wprintf(L"  ! %ls\n", why.c_str()); }
        else wprintf(L"  Edition %d has no Winre.wim.\n", ix);
        run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" /Discard", nullptr, false);
        RemoveDirectoryW(mnt.c_str()); g_winreTmp.clear();
        if (ok && wimLooksOk(outWim)) return true;
    }
    return false;
}
// a Windows disc / USB / unpacked ISO folder. Dual-architecture discs keep their files in x64\ and x86\: the folder that
// matches this Windows is tried first. Order: install.wim -> its Winre.wim; else sources\boot.wim (plain WinPE, index 1 -
// every Windows disc has it, also discs with only install.esd, which Windows 7's DISM cannot read).
static bool findInDiscRoot(const wstring& root, const wstring& work, wstring& out) {   // root like "E:\" or "E:\sources"
    wstring r = root; if (!r.empty() && r.back() != L'\\') r += L'\\';
    std::vector<wstring> bases = { r, r + (g_os64 ? L"x64\\" : L"x86\\") };
    if (endsWithI(r, L"sources\\")) bases.push_back(r.substr(0, r.size() - 8));
    for (auto& b : bases)
        for (const wchar_t* sub : {L"sources\\install.wim", L"install.wim"})
            if (exists(b + sub) && winreFromInstall(b + sub, work, out)) { noteSdiNear(b.substr(0, b.size() - 1), work); return true; }
    for (auto& b : bases)
        for (const wchar_t* sub : {L"sources\\boot.wim", L"boot.wim"}) {
            wstring f = b + sub, why; if (!wimLooksOk(f)) continue;
            wprintf(L"  Using the Windows start-up image %ls (Windows PE).\n", f.c_str());
            out = work + L"\\winre-src.wim";
            if (copyBackup(f, out, why)) { noteSdiNear(b.substr(0, b.size() - 1), work); return true; }
            wprintf(L"  ! %ls\n", why.c_str());
        }
    return false;
}
static bool osAtLeast(DWORD major, DWORD minor) {   // real version (RtlGetVersion ignores the compatibility manifest)
    typedef LONG (WINAPI *Fn)(OSVERSIONINFOW*);
    OSVERSIONINFOW v{}; v.dwOSVersionInfoSize = sizeof(v);
    if (auto f = (Fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion")) f(&v);
    return v.dwMajorVersion > major || (v.dwMajorVersion == major && v.dwMinorVersion >= minor);
}
// fix restore-image: Windows 7 cannot open an ISO file (no Mount-DiskImage), and on newer Windows opening one can fail
// (policy, broken shell extension). SnapKit then reads the ISO itself (UDF, src/sk_udf.h) and copies only
// sources\boot.wim + boot\boot.sdi out of it.
static bool bootWimFromIsoFile(const wstring& iso, const wstring& work, wstring& out) {
    HANDLE h = CreateFileW(iso.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h == INVALID_HANDLE_VALUE) { wprintf(L"  ! cannot open %ls (%ls)\n", iso.c_str(), errText(GetLastError()).c_str()); return false; }
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    auto rd = [h](uint64_t off, void* b, size_t n) -> bool {
        LARGE_INTEGER li; li.QuadPart = (LONGLONG)off; if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) return false;
        uint8_t* p = (uint8_t*)b; while (n) { DWORD c = (DWORD)(n > (1u << 20) ? (1u << 20) : n), r = 0; if (!ReadFile(h, p, c, &r, nullptr) || r != c) return false; p += c; n -= c; } return true; };
    skudf::Reader u; std::string err; bool ok = false;
    if (!u.open(rd, (uint64_t)sz.QuadPart, err)) wprintf(L"  ! %ls cannot be read as a Windows disc image: %hs\n", iso.c_str(), err.c_str());
    else {
        const char* pre[] = { "", g_os64 ? "x64/" : "x86/" };
        for (const char* pf : pre) {
            skudf::File f; if (!u.find(std::string(pf) + "sources/boot.wim", f, err)) continue;
            wprintf(L"  Copying %hssources\\boot.wim out of the disc image (%llu MB)...\n", pf, (unsigned long long)(f.size >> 20));
            out = work + L"\\winre-src.wim";
            HANDLE o = CreateFileW(out.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (o == INVALID_HANDLE_VALUE) { wprintf(L"  ! cannot create %ls (%ls)\n", out.c_str(), errText(GetLastError()).c_str()); break; }
            bool wok = u.copy(f, [o](const uint8_t* p, size_t n) { DWORD w = 0; return WriteFile(o, p, (DWORD)n, &w, nullptr) && w == n; }, err);
            CloseHandle(o);
            if (!wok || !wimLooksOk(out)) { wprintf(L"  ! copying boot.wim out of the disc image failed: %hs\n", wok ? "not a Windows image" : err.c_str()); DeleteFileW(out.c_str()); break; }
            skudf::File sd;
            if (g_sdiHint.empty() && u.find(std::string(pf) + "boot/boot.sdi", sd, err) && sd.size < (64u << 20)) {
                wstring t = work + L"\\src-boot.sdi";
                HANDLE so = CreateFileW(t.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (so != INVALID_HANDLE_VALUE) {
                    bool sok = u.copy(sd, [so](const uint8_t* p, size_t n) { DWORD w = 0; return WriteFile(so, p, (DWORD)n, &w, nullptr) && w == n; }, err);
                    CloseHandle(so); if (sok) g_sdiHint = t; else DeleteFileW(t.c_str());
                }
            }
            ok = true; break;
        }
        if (!ok && err.size()) wprintf(L"  ! no sources\\boot.wim in the disc image (%hs)\n", err.c_str());
    }
    CloseHandle(h);
    return ok;
}
static wstring psQuote(const wstring& v) { wstring r; for (wchar_t c : v) { if (c == L'\'') r += L"''"; else r += c; } return r; }   // PowerShell '...' literal
// a recovery image on one volume root ("C:\" or "\\?\Volume{...}\"): the usual places, plus Recovery\<any folder>\Winre.wim
// (Windows 7 keeps it in Recovery\{GUID}\ on C: or on the System Reserved partition)
static bool winreOnRoot(const wstring& root, wstring& f) {
    for (const wchar_t* sub : {L"Recovery\\WindowsRE\\Winre.wim", L"Winre.wim", L"Windows\\System32\\Recovery\\Winre.wim", L"$WinREAgent\\Scratch\\Winre.wim", L"Recovery\\Winre.wim"})
        if (wimLooksOk(root + sub)) { f = root + sub; return true; }
    WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW((root + L"Recovery\\*").c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) return false;
    bool got = false;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || fd.cFileName[0] == L'.') continue;
        wstring c = root + L"Recovery\\" + fd.cFileName + L"\\Winre.wim";
        if (wimLooksOk(c)) { f = c; got = true; }
    } while (!got && FindNextFileW(fh, &fd));
    FindClose(fh);
    return got;
}
static bool findWinREAnywhere(const wstring& work, wstring& wimOut) {
    g_pathUsed.clear(); g_sdiHint.clear();
    backupPriv(true);   // fix restore-image: recovery folders are often SYSTEM-only
    struct PrivOff { ~PrivOff() { backupPriv(false); } } privOff;
    wstring local = g_sys + L"\\Recovery\\Winre.wim";
    bool skipLocal = false; { wchar_t e[16]; if (skHookVar(L"SK_WINRE_NOLOCAL", e, 16)) skipLocal = true; }   // test switch: pretend this PC has no recovery
    if (!skipLocal && wimLooksOk(local)) { wimOut = local; g_pathUsed = L"This PC's own Windows Recovery image."; return true; }
    wstring arg = g_winreArg; { wchar_t e[1024]; if (arg.empty() && skHookVar(L"SK_WINRE_SRC", e, 1024)) arg = e; }
    if (!skipLocal) {
        // 2. where reagentc says it is
        wstring info; run(L"\"" + g_sys + L"\\reagentc.exe\" /info", &info, false);
        size_t p = info.find(L"\\\\?\\GLOBALROOT");
        if (p == wstring::npos) p = info.find(L"\\\\?\\");
        if (p != wstring::npos) {
            size_t q = info.find_first_of(L"\r\n", p); wstring loc = info.substr(p, q == wstring::npos ? wstring::npos : q - p);
            while (!loc.empty() && (loc.back() == L' ' || loc.back() == L'\t')) loc.pop_back();
            wstring f = loc + L"\\Winre.wim";
            if (wimLooksOk(f)) { wimOut = f; g_pathUsed = L"Windows Recovery image found where Windows registered it."; return true; }
        }
        // 3. hidden copies on every fixed drive, then on partitions without a drive letter (recovery / System Reserved)
        for (wchar_t d = L'C'; d <= L'Z'; d++) {
            wstring root = wstring(1, d) + L":\\", f;
            if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
            if (winreOnRoot(root, f)) { wimOut = f; g_pathUsed = L"Hidden Windows Recovery image found on drive " + wstring(1, d) + L":."; return true; }
        }
        {   wchar_t vn[MAX_PATH]; HANDLE fv = FindFirstVolumeW(vn, MAX_PATH); bool got = false;
            if (fv != INVALID_HANDLE_VALUE) {
                do {
                    wchar_t names[512] = {0}; DWORD rl = 0;
                    if (GetVolumePathNamesForVolumeNameW(vn, names, 512, &rl) && names[0]) continue;   // has a letter: done above
                    if (GetDriveTypeW(vn) != DRIVE_FIXED) continue;
                    wstring f; if (winreOnRoot(vn, f)) { wimOut = f; got = true; }
                } while (!got && FindNextVolumeW(fv, vn, MAX_PATH));
                FindVolumeClose(fv);
            }
            if (got) { g_pathUsed = L"Hidden Windows Recovery image found on a partition without a drive letter."; return true; }
        }
        // 4. Windows may keep it where only it can see: switch Windows Recovery off (Windows then puts Winre.wim back into
        //    System32\Recovery), copy, and switch it on again afterwards in every case
        if (exists(g_sys + L"\\reagentc.exe")) {
            wprintf(L"  Asking Windows Recovery for its image (it is switched off for a moment and on again afterwards)...\n");
            wstring out; DWORD rrc = run(L"\"" + g_sys + L"\\reagentc.exe\" /disable", &out, false);
            if (rrc == 0) g_reOffByUs = true;
            if (wimLooksOk(local)) { wimOut = local; g_pathUsed = L"This PC's own Windows Recovery image."; return true; }
        }
    }
    // 5. a Windows ISO / install image / winre.wim / disc / USB
    if (!arg.empty()) {
        wstring a = arg; while (!a.empty() && (a.front() == L'"' || a.front() == L' ')) a.erase(0, 1); while (!a.empty() && (a.back() == L'"' || a.back() == L' ')) a.pop_back();
        if (endsWithI(a, L".iso")) {
            bool ok = false;
            bool noMount = false; { wchar_t e[16]; if (skHookVar(L"SK_ISO_NOMOUNT", e, 16)) noMount = true; }   // test switch: behave like Windows 7
            if (osAtLeast(6, 2) && !noMount) {   // Windows 8 and newer can open an ISO themselves
                wprintf(L"  Opening the Windows disc image %ls...\n", a.c_str());
                wstring ps = L"\"" + g_sys + L"\\WindowsPowerShell\\v1.0\\powershell.exe\"", o;
                run(ps + L" -NoProfile -ExecutionPolicy Bypass -Command \"$i=Mount-DiskImage -ImagePath '" + psQuote(a) + L"' -PassThru; ($i|Get-Volume).DriveLetter\"", &o, false);
                wchar_t dl = 0; for (wchar_t c : o) if (iswalpha(c)) { dl = towupper(c); break; }
                ok = dl && findInDiscRoot(wstring(1, dl) + L":\\", work, wimOut);
                run(ps + L" -NoProfile -ExecutionPolicy Bypass -Command \"Dismount-DiskImage -ImagePath '" + psQuote(a) + L"' | Out-Null\"", nullptr, false);
                if (!dl) wprintf(L"  Windows could not open the disc image - SnapKit reads it itself.\n");
            }
            if (!ok) ok = bootWimFromIsoFile(a, work, wimOut);
            if (ok) { g_pathUsed = L"Winre.wim taken from the Windows disc image you chose."; return true; }
        } else if (endsWithI(a, L".wim") || endsWithI(a, L".esd")) {
            if (wimLooksOk(a)) {
                if (lowerPath(a).find(L"winre") != wstring::npos || lowerPath(a).find(L"boot.wim") != wstring::npos) { wimOut = a; noteSdiNear(dirOf(a), work); g_pathUsed = L"Recovery image file you chose."; return true; }
                if (winreFromInstall(a, work, wimOut)) { g_pathUsed = L"Winre.wim taken from the install image you chose."; return true; }
            } else if (endsWithI(a, L".esd")) wprintf(L"  ! %ls is an .esd file - choose the Windows ISO or its sources\\boot.wim instead.\n", a.c_str());
        } else if (a.size() <= 3 && iswalpha(a[0])) {
            if (findInDiscRoot(a, work, wimOut)) { g_pathUsed = L"Winre.wim taken from the Windows disc / USB you chose."; return true; }
        } else if (findInDiscRoot(a, work, wimOut)) { g_pathUsed = L"Winre.wim taken from the folder you chose."; return true; }
        wprintf(L"  ! No Winre.wim could be taken from %ls.\n", a.c_str());
    }
    // any inserted disc / USB with Windows setup files
    for (wchar_t d = L'C'; d <= L'Z'; d++) {
        wstring root = wstring(1, d) + L":\\"; UINT t = GetDriveTypeW(root.c_str());
        if (t != DRIVE_CDROM && t != DRIVE_REMOVABLE) continue;
        if (findInDiscRoot(root, work, wimOut)) { g_pathUsed = L"Winre.wim taken from the Windows disc / USB in drive " + wstring(1, d) + L":."; return true; }
    }
    return false;
}
static void reEnableRecovery() {   // give Windows its recovery back whenever setup switched it off
    if (!g_reOffByUs) return;
    wstring o; DWORD rc = run(L"\"" + g_sys + L"\\reagentc.exe\" /enable", &o, false);
    if (rc == 0) wprintf(L"  Windows Recovery re-enabled.\n");
    else wprintf(L"  ! Windows Recovery could not be switched on again (code %lu). Run as administrator:  reagentc /enable\n", rc);
    g_reOffByUs = false;
}

static bool wzBrowseIso(HWND owner, wstring& path) {   // gui pass 2
    wchar_t f[MAX_PATH * 2] = {0};
    OPENFILENAMEW of{}; of.lStructSize = sizeof(of); of.hwndOwner = owner; of.lpstrFile = f; of.nMaxFile = MAX_PATH * 2;
    of.lpstrFilter = L"Windows ISO / WIM / ESD\0*.iso;*.wim;*.esd\0All files\0*.*\0\0"; of.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (!GetOpenFileNameW(&of)) return false;
    path = f; return true;
}
static bool wzAskIso() {
    if (MessageBoxW(nullptr, WT(W_NO_WINRE), WT(W_TITLE), MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND | wzMb()) != IDYES) return false;
    wstring p; if (!wzBrowseIso(nullptr, p)) return false;
    g_winreArg = p; return true;
}
// fix restore-image: one plain EN + AR line for every way the restore image can fail, after the technical reason
static int imageBits(const wstring& mnt);   // further down (sec fix 9)
static void imageFailed(const wstring& why) {
    wprintf(L"  ! could not finish the restore image: %ls\n", why.c_str());
    sayEnAr(L"    The SnapKit Restore start-up system could not be made on this PC. Nothing was installed and the unfinished image was thrown away.\n"
            L"    Send the text above (or the log) to support. Developed by Anis Ansari - anis.ansari1991@gmail.com",
            L"    تعذّر إنشاء نظام بدء الاستعادة SnapKit Restore على هذا الجهاز. لم يتم تثبيت أي شيء وتم حذف الصورة غير المكتملة. أرسل النص أعلاه (أو السجل) إلى الدعم.");
}
static DWORD dismUnmount(const wstring& dism, const wstring& mnt, bool commit) {
    DWORD rc = run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" " + (commit ? L"/Commit" : L"/Discard"));
    if (rc != 0 && !commit) {   // a mount that cannot be thrown away is cleaned up by DISM itself, so no image stays mounted
        wprintf(L"  ! DISM could not close the image (code %lu) - cleaning up with DISM /Cleanup-Wim...\n", rc);
        run(dism + L" /Cleanup-Wim", nullptr, false);
        if (!exists(mnt + L"\\Windows")) rc = 0;
    }
    return rc;
}
static bool buildFromWinRE(const wstring& work, const wstring& exeName, wstring& wimOut, wstring& sdiOut) {
    wprintf(L"\n[2/4] Building the SnapKit Restore system from this PC's Windows Recovery image...\n");
    wstring dism = L"\"" + g_sys + L"\\dism.exe\"";
    if (!exists(g_sys + L"\\dism.exe")) { imageFailed(L"Windows' own DISM tool (" + g_sys + L"\\dism.exe) is missing on this PC (stripped Windows?)"); return false; }
    wstring src;
    bool found = findWinREAnywhere(work, src);
    if (!found && g_wizard && wzAskIso()) found = findWinREAnywhere(work, src);   // gui pass 2: choose a Windows ISO in a window
    if (!found) {
        reEnableRecovery();
        wprintf(L"  ! No Windows Recovery image (winre.wim) was found on this PC, and no Windows disc / USB / ISO was given.\n"
                L"    What you can do (any one):\n"
                L"      - run again with a Windows ISO:  SnapKitSetup.exe /winre D:\\Windows.iso   (a Windows USB or DVD in the drive works too)\n"
                L"        The ISO must be the same kind as this Windows: %ls-bit. Any edition and any activation state works.\n"
                L"      - put an ADK-built boot.wim + boot.sdi next to SnapKitSetup.exe\n"
                L"      - make a SnapKit Rescue USB from another PC and boot this PC from it.\n"
                L"    Restoring from inside Windows keeps working without this. Boot-time restore needs one of the above.\n"
                L"    [AR] \u0644\u0645 \u064a\u062a\u0645 \u0627\u0644\u0639\u062b\u0648\u0631 \u0639\u0644\u0649 \u0635\u0648\u0631\u0629 \u0627\u0644\u0627\u0633\u062a\u0639\u0627\u062f\u0629 \u0641\u064a \u0647\u0630\u0627 \u0627\u0644\u062c\u0647\u0627\u0632. \u0627\u0633\u062a\u062e\u062f\u0645 \u0645\u0644\u0641 ISO \u0644\u0648\u064a\u0646\u062f\u0648\u0632 \u0623\u0648 USB.\n"
                L"    Developed by Anis Ansari - anis.ansari1991@gmail.com\n", g_os64 ? L"64" : L"32");
        return false;
    }
    wprintf(L"  Restore image source: %ls\n", g_pathUsed.c_str());
    wprintf(L"    (%ls)\n", src.c_str());
    noteSdiNear(dirOf(src), work);
    wimOut = work + L"\\boot.wim";
    wstring why;
    bool ok;
    {   backupPriv(true); ok = copyBackup(src, wimOut, why); backupPriv(false); }
    reEnableRecovery();   // give Windows its recovery back immediately (also after a failed copy)
    if (!ok) { imageFailed(L"copy of the recovery image failed: " + why); return false; }
    SetFileAttributesW(wimOut.c_str(), FILE_ATTRIBUTE_NORMAL);
    // boot.sdi first (before the long mount): this Windows' own, else the one next to the recovery image / on the disc
    {   const wchar_t* sdiCands[] = { L"\\Boot\\DVD\\PCAT\\boot.sdi", L"\\Boot\\DVD\\EFI\\boot.sdi", L"\\Boot\\PCAT\\boot.sdi" };
        wstring t = work + L"\\boot.sdi";
        for (auto c : sdiCands) if (exists(g_win + c)) { if (copyBackup(g_win + c, t, why)) { sdiOut = t; break; } wprintf(L"  note: %ls\n", why.c_str()); }
        if (sdiOut.empty() && !g_sdiHint.empty() && CopyFileW(g_sdiHint.c_str(), t.c_str(), FALSE)) { sdiOut = t; wprintf(L"  boot.sdi taken from the recovery image's folder / the Windows disc.\n"); }
        if (sdiOut.empty()) { imageFailed(L"boot.sdi (needed to start the restore system) is missing in " + g_win + L"\\Boot and next to the recovery image - choose a Windows ISO / USB of the same Windows version"); return false; }
    }

    // sec fix 2: the mount folder is new, inside the private work folder (never an existing folder someone else made)
    wstring mnt = work + L"\\mount";
    if (!CreateDirectoryW(mnt.c_str(), nullptr)) { imageFailed(L"cannot create the mount folder " + mnt + L" (" + errText(GetLastError()) + L")"); return false; }
    wprintf(L"  Mounting image (takes a minute)...\n");
    g_mounted = mnt;   // from here a failure discards the mount before the folder is deleted
    DWORD mrc = run(dism + L" /Mount-Wim /WimFile:\"" + wimOut + L"\" /Index:1 /MountDir:\"" + mnt + L"\"");
    if (mrc != 0) {   // a mount left over from an earlier failed run blocks DISM: clean up once and try again
        wprintf(L"  DISM could not mount the image (code %lu) - cleaning up old mounts and trying once more...\n", mrc);
        run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" /Discard", nullptr, false);
        run(dism + L" /Cleanup-Wim", nullptr, false);
        mrc = run(dism + L" /Mount-Wim /WimFile:\"" + wimOut + L"\" /Index:1 /MountDir:\"" + mnt + L"\"");
        if (mrc != 0) { dismUnmount(dism, mnt, false); g_mounted.clear(); RemoveDirectoryW(mnt.c_str()); imageFailed(L"DISM could not mount the recovery image (code " + std::to_wstring(mrc) + L"; details in C:\\Windows\\Logs\\DISM\\dism.log)"); return false; }
    }
    testHold(L"SK_SETUP_TEST_HOLD");
    closeMountedImage(mnt);   // sec fix 2 + fix restore-image 2: close the image to normal accounts before anything of ours goes into it
    // fix restore-image: the restore system must be the same kind (32 / 64-bit) as this Windows - a 64-bit ISO on 32-bit
    // Windows (or the other way round) would not start, or SnapKit could not run in it
    int bits = imageBits(mnt);
    bool good = true; wstring reason;
    if (bits > 0 && (bits == 64) != g_os64) {
        good = false;
        reason = L"the recovery image is " + std::to_wstring(bits) + L"-bit but this Windows is " + (g_os64 ? L"64" : L"32") + L"-bit - choose a " + (g_os64 ? L"64" : L"32") + L"-bit Windows ISO";
        sayEnAr(g_os64 ? L"  ! This Windows is 64-bit: choose a 64-bit Windows ISO / USB." : L"  ! This Windows is 32-bit: choose a 32-bit Windows ISO / USB.",
                g_os64 ? L"  ! هذا الويندوز 64 بت: اختر ملف ISO أو USB لويندوز 64 بت." : L"  ! هذا الويندوز 32 بت: اختر ملف ISO أو USB لويندوز 32 بت.");
    }
    bool x64 = bits > 0 ? bits == 64 : exeName == L"snapkit64.exe";
    std::vector<Payload> img;   // files put into the image: checked when written and again right before the image is saved
    if (good) { good = fillImage(mnt, x64, img, g_imgMarker); if (!good) reason = L"a SnapKit file could not be put into the image (the line starting with ! above says which and why)"; }   // sec fix 9: the same filling as the /update refresh
    if (good) {   // sec fix 2: nothing in the image may belong to a normal account
        std::map<wstring, bool> cache; std::vector<wstring> bad; size_t items = 0;
        backupPriv(true); scanImage(longPath(mnt), 0, cache, bad, items); backupPriv(false);
        if (!bad.empty()) {
            wprintf(L"  ! The restore image contains items that do not belong to Windows or an administrator - someone else\n"
                    L"    wrote into it while it was being built. The image is thrown away:\n");
            for (auto& b : bad) wprintf(L"      %ls\n", b.c_str());
            good = false; reason = L"items in the image belong to a normal account";
        } else wprintf(L"  Restore image checked: %zu items, all owned by Windows or an administrator.\n", items);
    }
    if (good) testHold(L"SK_SETUP_TEST_HOLD2");
    wprintf(good ? L"  Saving image...\n" : L"  Throwing the unfinished image away...\n");
    DWORD rc = dismUnmount(dism, mnt, good);
    if (rc == 0) g_mounted.clear();
    RemoveDirectoryW(mnt.c_str());
    if (good && rc != 0) reason = L"DISM could not save the image (code " + std::to_wstring(rc) + L"; details in C:\\Windows\\Logs\\DISM\\dism.log)";
    if (!good || rc != 0) { imageFailed(reason); return false; }
    wprintf(L"  Restore system ready.\n");
    return true;
}

// sec fix 3 (H3b): a ready-made boot.wim (build-winpe.cmd, deploy) gets this PC's key too: mount, add
// System32\snapkit-pc.key (made by the engine), save. On any failure the image stays as it was (the restore system then
// ignores stores on removable drives and still restores from the SNAPSTORE partition).
static void injectPcKey(const wstring& work, const wstring& wim, const wstring& engine) {
    wstring mnt = work + L"\\mountkey";
    if (!CreateDirectoryW(mnt.c_str(), nullptr)) { wprintf(L"  ! PC key not added to the restore image (mount folder, error %lu).\n", GetLastError()); return; }
    wstring dism = L"\"" + g_sys + L"\\dism.exe\"";
    wprintf(L"  Adding this PC's key to the restore image...\n");
    g_mounted = mnt;
    if (run(dism + L" /Mount-Wim /WimFile:\"" + wim + L"\" /Index:1 /MountDir:\"" + mnt + L"\"", nullptr, false) != 0) {
        g_mounted.clear(); RemoveDirectoryW(mnt.c_str());
        wprintf(L"  ! PC key not added (the image could not be mounted) - removable drives will be ignored by the restore system.\n"); return;
    }
    // fix restore-image: the engine writes the key into the private work folder, setup puts it into the image with
    // backup rights (an existing old key or a TrustedInstaller-owned System32 no longer makes this fail silently)
    wstring kf = mnt + L"\\Windows\\System32\\snapkit-pc.key", ko, tk = work + L"\\pc-inject-" + randHex(6) + L".key";
    std::string key; bool ok = false;
    if (!exists(mnt + L"\\Windows\\System32")) wprintf(L"  ! the image has no Windows\\System32 folder.\n");
    else {
        DWORD krc = run(L"\"" + engine + L"\" pc-key export \"" + tk + L"\"", &ko, false);
        if (krc != 0 || !readWhole(tk, key, 1 << 16) || key.empty()) wprintf(L"  ! the PC key could not be made (code %lu).\n", krc);
        else { std::vector<Payload> one; backupPriv(true, true); ok = imgText(kf, key, one); backupPriv(false); }
    }
    if (!key.empty()) SecureZeroMemory(&key[0], key.size());
    DeleteFileW(tk.c_str());
    DWORD rc = run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" " + (ok ? L"/Commit" : L"/Discard"), nullptr, false);
    if (rc == 0) g_mounted.clear();
    RemoveDirectoryW(mnt.c_str());
    wprintf(ok && rc == 0 ? L"  PC key added to the restore image.\n" : L"  ! PC key not added to the restore image.\n");
}

// ---- sec fix 9: /update refreshes the restore image (SnapKit Restore boot entry) -----------------------------------
// Before sec fix 9, /update replaced only the program files, so an updated PC kept booting the OLD restore image with
// the old engine and menus (no boot gate H3, no seal checks H2, no parser bounds H6, no NTFS/path fixes H7/M4).
// Now /update (and /refreshimage) finds the image the "SnapKit Restore" boot entry really starts, copies it into the
// private work folder, mounts it, puts the new engine / boot screen / menus / PC key / marker in with the same code
// as a new install (fillImage), checks every item's owner, saves it, and only then swaps it in on the SnapKit partition:
// new copy written next to it and hash-checked, old one renamed to boot.wim.old, new one renamed to boot.wim, checked
// again; any failure puts the old image back. The boot entry points at the same file name, so it keeps working and is
// never touched. The old image is deleted only after the new one is in place and checked.
// Test hook (an admin's own environment only, like SK_SETUP_TEST_HOLD): SK_SETUP_TEST_IMGFAIL = mount | commit | swap.
enum ImgResult { IMG_REFRESHED, IMG_CURRENT, IMG_NOENTRY, IMG_FAILED };
static wstring g_imgWhy;   // plain reason when IMG_FAILED
static wstring testFail() { wchar_t b[32] = {0}; skHookVar(L"SK_SETUP_TEST_IMGFAIL", b, 32); return lowerW(b); }
static wstring hexWof(const uint8_t* p) { std::string h = hexA(p, 32); return wstring(h.begin(), h.end()); }
static bool readSmall(const wstring& path, std::string& out, size_t maxLen = 65536) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{}; bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart >= 0 && (uint64_t)sz.QuadPart <= maxLen;
    if (ok) { out.assign((size_t)sz.QuadPart, 0); DWORD r = 0; ok = out.empty() || (ReadFile(h, &out[0], (DWORD)out.size(), &r, nullptr) && r == out.size()); }
    CloseHandle(h); return ok;
}
// write a small file through a temp name + rename (never half-written), no link followed
static bool writeAtomic(const wstring& path, const std::string& text) {
    wstring tmp = path + L"." + randHex(8) + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0; bool ok = WriteFile(h, text.data(), (DWORD)text.size(), &w, nullptr) && w == text.size() && FlushFileBuffers(h);
    CloseHandle(h);
    if (ok) ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileW(tmp.c_str());
    return ok;
}
// "\Device\HarddiskVolume5" -> "\\?\Volume{...}\"; "S:" -> "S:\"
static wstring volumeRootOf(const wstring& spec) {
    if (spec.size() == 2 && spec[1] == L':' && iswalpha(spec[0])) return spec + L"\\";
    wchar_t vn[MAX_PATH]; HANDLE f = FindFirstVolumeW(vn, MAX_PATH); wstring found;
    if (f == INVALID_HANDLE_VALUE) return L"";
    do {
        wstring v = vn; if (v.size() < 6 || v.compare(0, 4, L"\\\\?\\") != 0) continue;
        wstring name = v.substr(4); if (!name.empty() && name.back() == L'\\') name.pop_back();
        wchar_t dev[MAX_PATH] = {0};
        if (QueryDosDeviceW(name.c_str(), dev, MAX_PATH) && _wcsicmp(dev, spec.c_str()) == 0) { found = v; break; }
    } while (FindNextVolumeW(f, vn, MAX_PATH));
    FindVolumeClose(f);
    return found;
}
static wstring fixedVolumeLabelled(const wchar_t* label) {   // fallback: the SNAPSTORE partition on a fixed disk (as copy-boot)
    wchar_t vn[MAX_PATH]; HANDLE f = FindFirstVolumeW(vn, MAX_PATH); wstring found;
    if (f == INVALID_HANDLE_VALUE) return L"";
    do {
        wchar_t lab[MAX_PATH + 1] = {0};
        if (GetDriveTypeW(vn) == DRIVE_FIXED && GetVolumeInformationW(vn, lab, MAX_PATH + 1, nullptr, nullptr, nullptr, nullptr, 0) && _wcsicmp(lab, label) == 0
            && exists(wstring(vn) + L"sources\\boot.wim")) { found = vn; break; }
    } while (FindNextVolumeW(f, vn, MAX_PATH));
    FindVolumeClose(f);
    return found;
}
// reinstall fix (2026-12-23): the hidden SNAPSTORE partition an earlier install left (uninstall keeps it, so no snapshot is
// lost). Setup then does not shrink the drive: install.cmd gives that partition a letter and uses it again.
static bool oldStorePartition(wstring& vol, uint64_t& sizeGB, int& snaps) {
    wchar_t vn[MAX_PATH]; HANDLE f = FindFirstVolumeW(vn, MAX_PATH);
    if (f == INVALID_HANDLE_VALUE) return false;
    bool found = false;
    do {
        wchar_t lab[MAX_PATH + 1] = {0};
        if (GetDriveTypeW(vn) == DRIVE_FIXED && GetVolumeInformationW(vn, lab, MAX_PATH + 1, nullptr, nullptr, nullptr, nullptr, 0) && _wcsicmp(lab, L"SNAPSTORE") == 0) {
            // two stores fix (2026-12-24): with two SnapKit partitions the one holding the most snapshots is named (the same one
            // install.cmd reuses through "store-part find")
            int n = 0; WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((wstring(vn) + L"snapkit\\*.ski").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) { do ++n; while (FindNextFileW(h, &fd)); FindClose(h); }
            if (!found || n > snaps) {
                vol = vn; ULARGE_INTEGER fr{}, tot{}; sizeGB = GetDiskFreeSpaceExW(vn, &fr, &tot, nullptr) ? (tot.QuadPart >> 30) : 0;
                snaps = n;
            }
            found = true;
        }
    } while (FindNextVolumeW(f, vn, MAX_PATH));
    FindVolumeClose(f);
    return found;
}
// the boot entry id from <dir>\bootentry.txt ("" = none)
static wstring bootEntryId(const wstring& dir) {
    std::string b; if (!readSmall(dir + L"\\bootentry.txt", b, 4096)) return L"";
    size_t s0 = b.find('{'), s1 = b.find('}');
    if (s0 == std::string::npos || s1 == std::string::npos || s1 < s0 || s1 - s0 != 37) return L"";
    for (size_t i = s0 + 1; i < s1; ++i) if (!(isxdigit((unsigned char)b[i]) || b[i] == '-')) return L"";
    return wstring(b.begin() + s0, b.begin() + s1 + 1);
}
// "bcdedit /enum {id} /v": does the entry exist, and which file does its "device" start?
static bool bootEntryWim(const wstring& id, wstring& volSpec, wstring& path) {
    wstring o; if (run(L"\"" + g_sys + L"\\bcdedit.exe\" /enum " + id + L" /v", &o, false) != 0) return false;
    if (lowerW(o).find(lowerW(id)) == wstring::npos) return false;   // "no matching objects" can still exit 0
    size_t st = 0;
    while (st < o.size()) {
        size_t e = o.find(L'\n', st); if (e == wstring::npos) e = o.size();
        wstring l = trimW(o.substr(st, e - st)); st = e + 1;
        if (lowerW(l.substr(0, 7)) != L"device " && lowerW(l.substr(0, 7)) != L"device\t") continue;
        wstring v = trimW(l.substr(6));
        size_t a = v.find(L'['), b = v.find(L']'), c = v.find(L',');
        if (a == wstring::npos || b == wstring::npos || b < a) return true;   // entry exists, device not readable
        volSpec = v.substr(a + 1, b - a - 1);
        path = v.substr(b + 1, (c == wstring::npos || c < b ? v.size() : c) - b - 1);
        return true;
    }
    return true;
}
// the bitness of a mounted image from its own cmd.exe (PE machine type); -1 unknown
static int imageBits(const wstring& mnt) {
    HANDLE h = CreateFileW((mnt + L"\\Windows\\System32\\cmd.exe").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint8_t hd[4096]; DWORD r = 0; bool ok = ReadFile(h, hd, sizeof(hd), &r, nullptr) && r >= 0x40; CloseHandle(h);
    if (!ok || hd[0] != 'M' || hd[1] != 'Z') return -1;
    uint32_t pe = *(uint32_t*)(hd + 0x3c); if (pe + 6 > r || memcmp(hd + pe, "PE\0\0", 4) != 0) return -1;
    uint16_t m = *(uint16_t*)(hd + pe + 4);
    return m == 0x8664 ? 64 : m == 0x14c ? 32 : -1;
}
static ImgResult refreshImage(const wstring& dir) {
    wprintf(L"\nRestore system (SnapKit Restore boot entry):\n");
    wstring id = bootEntryId(dir);
    if (id.empty()) { wprintf(L"  No SnapKit Restore boot entry is recorded in %ls (bootentry.txt) - restore system not changed.\n", dir.c_str()); return IMG_NOENTRY; }
    wstring spec, path;
    if (!bootEntryWim(id, spec, path)) { g_imgWhy = L"the SnapKit Restore boot entry " + id + L" is missing from the boot menu"; return IMG_FAILED; }
    wstring root = spec.empty() ? L"" : volumeRootOf(spec);
    if (!path.empty() && _wcsicmp(path.c_str(), L"\\sources\\boot.wim") != 0) root.clear();   // not ours: use the SnapKit partition
    if (root.empty()) root = fixedVolumeLabelled(L"SNAPSTORE");
    if (root.empty()) { g_imgWhy = L"the SnapKit partition with the restore system was not found"; return IMG_FAILED; }
    if (root.back() != L'\\') root += L'\\';
    wstring wim = root + L"sources\\boot.wim", mark = root + L"sources\\snapkit-image.txt";
    wprintf(L"  Boot entry %ls starts %ls\n", id.c_str(), wim.c_str());
    uint8_t curSha[32];
    if (!fileSha(wim, curSha)) { g_imgWhy = L"the restore system file boot.wim cannot be read"; return IMG_FAILED; }
    // what this setup would put in: needs this PC's key (from the engine that was just updated)
    wstring eng = dir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe"), kf = g_work + L"\\pc.key", ko;
    uint8_t keySha[32]; bool haveKey = run(L"\"" + eng + L"\" pc-key export \"" + kf + L"\"", &ko, false) == 0 && fileSha(kf, keySha);
    DeleteFileW(kf.c_str());
    std::string want = imageMarker(g_os64, haveKey ? keySha : nullptr), have;
    if (!want.empty() && readSmall(mark, have) && have == want + "wim=" + hexA(curSha, 32) + "\r\n") {
        wprintf(L"  The restore system already has SnapKit %ls (engine, menus, PC key) - nothing to do.\n", SETUP_VER_IMG);
        return IMG_CURRENT;
    }
    wprintf(L"  The restore system is older than this SnapKit (%ls) - updating it now (takes a few minutes).\n", have.empty() ? L"made before version markers" : L"different files");
    // room for the new copy next to the old one until the swap
    WIN32_FILE_ATTRIBUTE_DATA fa{}; GetFileAttributesExW(wim.c_str(), GetFileExInfoStandard, &fa);
    uint64_t wsz = ((uint64_t)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
    ULARGE_INTEGER fr{}; GetDiskFreeSpaceExW(root.c_str(), &fr, nullptr, nullptr);
    if (fr.QuadPart < wsz + wsz / 8 + (64ull << 20)) {
        g_imgWhy = L"not enough free space on the SnapKit partition (" + std::to_wstring(fr.QuadPart >> 20) + L" MB free, about " + std::to_wstring((wsz + wsz / 8 + (64ull << 20)) >> 20) + L" MB needed)";
        return IMG_FAILED;
    }
    // 1. private copy (the image on the partition is not touched until the new one is ready)
    wstring work = g_work + L"\\refresh.wim", mnt = g_work + L"\\mountimg";
    uint8_t cpSha[32];
    if (!CopyFileW(wim.c_str(), work.c_str(), FALSE) || !fileSha(work, cpSha) || !skc::ctEqual(cpSha, curSha, 32)) { g_imgWhy = L"the restore system could not be copied"; return IMG_FAILED; }
    SetFileAttributesW(work.c_str(), FILE_ATTRIBUTE_NORMAL);
    // 2. mount, fill, check, save
    if (!CreateDirectoryW(mnt.c_str(), nullptr)) { g_imgWhy = L"no mount folder"; return IMG_FAILED; }
    wstring dism = L"\"" + g_sys + L"\\dism.exe\"";
    wprintf(L"  Mounting the restore system (takes a minute)...\n");
    g_mounted = mnt;
    if (testFail() == L"mount" || run(dism + L" /Mount-Wim /WimFile:\"" + work + L"\" /Index:1 /MountDir:\"" + mnt + L"\"") != 0) {
        run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" /Discard", nullptr, false); g_mounted.clear(); RemoveDirectoryW(mnt.c_str());
        g_imgWhy = L"the restore system could not be opened (DISM mount)"; return IMG_FAILED;
    }
    closeMountedImage(mnt);
    int bits = imageBits(mnt); bool x64 = bits == 64 || (bits < 0 && g_os64);
    if (bits > 0 && (bits == 64) != g_os64) wprintf(L"  note: the restore system is %d-bit, Windows is %ls-bit - the %d-bit SnapKit goes into it.\n", bits, g_os64 ? L"64" : L"32", bits);
    std::vector<Payload> img; std::string mk;
    bool good = fillImage(mnt, x64, img, mk);
    if (good) {
        std::map<wstring, bool> cache; std::vector<wstring> bad; size_t items = 0;
        backupPriv(true); scanImage(longPath(mnt), 0, cache, bad, items); backupPriv(false);
        if (!bad.empty()) { wprintf(L"  ! The restore image contains items that do not belong to Windows or an administrator:\n"); for (auto& b : bad) wprintf(L"      %ls\n", b.c_str()); good = false; }
        else wprintf(L"  Restore image checked: %zu items, all owned by Windows or an administrator.\n", items);
    }
    if (good && testFail() == L"commit") { wprintf(L"  (test) failure injected before the image is saved\n"); good = false; }
    wprintf(good ? L"  Saving the restore system...\n" : L"  Throwing the unfinished copy away...\n");
    DWORD rc = run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" " + (good ? L"/Commit" : L"/Discard"));
    if (rc == 0) g_mounted.clear();
    RemoveDirectoryW(mnt.c_str());
    if (!good || rc != 0) { g_imgWhy = good ? L"the new restore system could not be saved (DISM)" : L"the new restore system could not be prepared"; return IMG_FAILED; }
    wstring wo; if (run(dism + L" /Get-WimInfo /WimFile:\"" + work + L"\" /Index:1", &wo, false) != 0) { g_imgWhy = L"the new restore system file is not readable"; return IMG_FAILED; }
    uint8_t newSha[32]; if (!fileSha(work, newSha)) { g_imgWhy = L"the new restore system file cannot be read"; return IMG_FAILED; }
    // 3. swap on the SnapKit partition: new copy next to it (checked), old -> boot.wim.old, new -> boot.wim (checked); any failure = old back
    wstring nw = wim + L".new", old = wim + L".old";
    DeleteFileW(nw.c_str()); DeleteFileW(old.c_str());
    uint8_t chk[32];
    bool okNew = CopyFileW(work.c_str(), nw.c_str(), FALSE) != 0;
    if (okNew) { HANDLE h = CreateFileW(nw.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr); if (h != INVALID_HANDLE_VALUE) { FlushFileBuffers(h); CloseHandle(h); } }
    if (!okNew || !fileSha(nw, chk) || !skc::ctEqual(chk, newSha, 32)) { DeleteFileW(nw.c_str()); g_imgWhy = L"the new restore system could not be written to the SnapKit partition"; return IMG_FAILED; }
    if (!MoveFileExW(wim.c_str(), old.c_str(), MOVEFILE_WRITE_THROUGH)) { DeleteFileW(nw.c_str()); g_imgWhy = L"the old restore system could not be set aside"; return IMG_FAILED; }
    bool placed = testFail() != L"swap" && MoveFileExW(nw.c_str(), wim.c_str(), MOVEFILE_WRITE_THROUGH) != 0;
    if (testFail() == L"swap") wprintf(L"  (test) failure injected while the new restore system is put in place\n");
    if (!placed || !fileSha(wim, chk) || !skc::ctEqual(chk, newSha, 32)) {
        if (placed) DeleteFileW(wim.c_str());
        bool back = MoveFileExW(old.c_str(), wim.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0 && fileSha(wim, chk) && skc::ctEqual(chk, curSha, 32);
        DeleteFileW(nw.c_str());
        wprintf(back ? L"  The previous restore system was put back (checked).\n" : L"  ! The previous restore system could NOT be put back: it is %ls\n", old.c_str());
        g_imgWhy = back ? L"the new restore system could not be put in place" : L"the new restore system could not be put in place and the old one is at " + old;
        return IMG_FAILED;
    }
    // 4. the boot entry still starts the same file; the old image goes; the marker is written
    wstring s2, p2;
    if (!bootEntryWim(id, s2, p2)) wprintf(L"  ! the boot entry %ls is not readable any more - check the boot menu.\n", id.c_str());
    else wprintf(L"  Boot entry %ls kept (it starts the same file).\n", id.c_str());
    if (!DeleteFileW(old.c_str())) MoveFileExW(old.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    if (!writeAtomic(mark, mk + "wim=" + hexA(newSha, 32) + "\r\n")) wprintf(L"  note: the version note next to the restore system could not be written (the next update checks the image again).\n");
    g_imgMarker = mk;
    wprintf(L"  Restore system updated: engine %ls..., SHA-256 of boot.wim %ls...\n", wstring(mk.begin() + mk.find("engine=") + 7, mk.begin() + mk.find("engine=") + 23).c_str(), hexWof(newSha).substr(0, 16).c_str());
    return IMG_REFRESHED;
}
// result for the window app: %ProgramData%\SnapKit\restore-image.txt (notice=1 -> it shows one message, EN or AR)
static void writeImageNotice(const wchar_t* state, const wstring& why) {
    wchar_t pd[MAX_PATH] = {0}; ExpandEnvironmentStringsW(L"%ProgramData%\\SnapKit", pd, MAX_PATH);
    if (!exists(pd)) return;
    SYSTEMTIME t; GetLocalTime(&t); char ts[40]; snprintf(ts, sizeof(ts), "%04u-%02u-%02u %02u:%02u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
    std::string s = "state=" + toUtf8W(state) + "\r\nversion=" + toUtf8W(SETUP_VER_IMG) + "\r\ntime=" + ts + "\r\n";
    if (!why.empty()) s += "reason=" + toUtf8W(why) + "\r\n";
    if (wcscmp(state, L"updated") == 0) s += "usb=remake\r\n";
    s += "notice=1\r\n";
    writeAtomic(wstring(pd) + L"\\restore-image.txt", s);
}
// run the refresh and tell the customer in plain EN + AR. Returns 0 (updated / current / no entry) or 14 (failed, old kept).
static int refreshAndTell(const wstring& dir) {
    if (g_work.empty()) { wstring err; if (!makeWorkDir(err)) { g_imgWhy = err; } }
    ImgResult r = g_work.empty() ? IMG_FAILED : refreshImage(dir);
    if (!g_mounted.empty()) { wstring o; if (run(L"\"" + g_sys + L"\\dism.exe\" /Unmount-Wim /MountDir:\"" + g_mounted + L"\" /Discard", &o, false) == 0) g_mounted.clear(); }
    if (r == IMG_REFRESHED) {
        writeImageNotice(L"updated", L"");
        sayEnAr(L"The SnapKit Restore system on this PC was updated too (new protection at start-up). If you made a SnapKit Rescue USB, make it again.",
                L"تم تحديث نظام استعادة SnapKit على هذا الجهاز أيضاً (حماية جديدة عند بدء التشغيل). إذا صنعت قرص USB للإنقاذ من SnapKit، فاصنعه مرة أخرى.");
        return 0;
    }
    if (r == IMG_CURRENT || r == IMG_NOENTRY) return 0;
    writeImageNotice(L"failed", g_imgWhy);
    wprintf(L"  ! restore system not updated: %ls\n", g_imgWhy.c_str());
    sayEnAr(L"The SnapKit Restore system could NOT be updated - the previous one is kept and still works. SnapKit tries again at the next update.",
            L"تعذّر تحديث نظام استعادة SnapKit - تم الإبقاء على النظام السابق وما زال يعمل. سيحاول SnapKit مرة أخرى في التحديث القادم.");
    return 14;
}

// ---- 0.7 F2: /update [/dir <folder>] - replaces ONLY the program files of an existing installation (engine, window app,
// scripts). Started by "snapkit update install" after the download was checked against the signed manifest (size + SHA-256).
// Partition, boot entry, settings, licence and snapshots are not touched. Each old file is first renamed to <name>.old
// (Windows allows renaming a running program), the new one put in place; on any failure every file is put back.
// Exit codes: 0 updated, 11 SnapKit not installed in that folder, 12 a file could not be replaced (everything rolled back),
// 13 program folder not safe, 14 (sec fix 9) program files updated but the restore system could not be (old one kept).
static const wchar_t* SETUP_VER = L"0.7";                       // registry DisplayVersion / version.txt: always plain
static const wchar_t* SETUP_VER_SHOW = L"0.7" SK_BUILD_TAG_W;   // sec fix 4: what the banner shows
static int doUpdate(wstring dir) {
    bool isDefault = dir.empty();
    if (isDefault) {
        wchar_t pfd[MAX_PATH]; ExpandEnvironmentStringsW(g_os64 ? L"%ProgramW6432%" : L"%ProgramFiles%", pfd, MAX_PATH);
        dir = pfd; if (dir.find(L'%') != wstring::npos) { ExpandEnvironmentStringsW(L"%ProgramFiles%", pfd, MAX_PATH); dir = pfd; }
        dir += L"\\SnapKit";
    }
    while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
    wprintf(L"SnapKit update %ls -> %ls\n", SETUP_VER, dir.c_str());
    if (!exists(dir + L"\\snapkit64.exe") && !exists(dir + L"\\snapkit32.exe")) { wprintf(L"  ! SnapKit is not installed in %ls - use the full setup.\n", dir.c_str()); return 11; }
    {   // sec fix 2: the program folder must be a real folder (not a link) owned by an administrator
        HANDLE h = CreateFileW(dir.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        BY_HANDLE_FILE_INFORMATION fi{}; std::vector<BYTE> sd;
        bool ok = h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &fi) && !(fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && handleSd(h, sd) && trustedOwner(sdOwner(sd));
        wstring who = ok || sd.empty() ? L"" : sidName(sdOwner(sd));
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (!ok) { wprintf(L"  ! %ls is a link or is not owned by an administrator (%ls) - not updated.\n", dir.c_str(), who.c_str()); return 13; }
    }
    Sleep(1500);   // let the engine that started this update exit
    // self-repair (2026-12-24): the program folder is locked (owner SYSTEM, Administrators + Users read + run only). It is
    // taken over (SeRestore / SeTakeOwnership) while the files are replaced, then sealed copies are made and it is locked
    // again - also when the update stops (the old files are put back first).
    skpf::unlockProgramDir(dir);
    struct Relock { wstring d; ~Relock() { std::wstring why; if (!skpf::lockProgramDirChecked(d, why)) wprintf(L"  ! the program folder could not be locked again (%ls) - SnapKit locks it at its next check.\n", why.c_str()); } } relock{dir};
    struct F { int id; const wchar_t* name; bool always; } files[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe", true}, {IDR_SNAPKIT64, L"snapkit64.exe", true}, {IDR_GUI, L"SnapKit.exe", true},
        {IDR_SNAPNOW, L"snapshot-now.cmd", false}, {IDR_DAILY, L"schedule-daily.cmd", false}, {IDR_UNINSTALL, L"uninstall.cmd", false},
        {IDR_MAKEUSB, L"make-rescue-usb.cmd", false} };   // sec fix 7: trust-cert.cmd + SnapKit.cer no longer shipped
    std::vector<std::pair<wstring, wstring>> done;   // (name, where its old copy is now: <name>.old or <name>.<random>.old)
    bool ok = true;
    for (auto& f : files) {
        wstring cur = dir + L"\\" + f.name, nw = cur + L".new", old = cur + L".old";
        if (!f.always && !exists(cur)) continue;
        DeleteFileW(nw.c_str());   // sec fix 2: written fresh and checked against the copy inside this exe before it replaces anything
        if (!extractChecked(f.id, nw, nullptr)) { wprintf(L"  ! could not unpack %ls\n", f.name); DeleteFileW(nw.c_str()); ok = false; break; }
        // sec fix 9: a running old copy from an earlier update this session (LAN agent, tray) cannot be deleted or
        // replaced until a restart - the next old copy then gets its own name (two updates without a restart used to fail 12)
        if (!DeleteFileW(old.c_str()) && exists(old)) old = cur + L"." + randHex(4) + L".old";
        bool had = exists(cur), moved = false;
        for (int t = 0; t < 20 && had && !moved; ++t) { moved = MoveFileExW(cur.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING) != 0; if (!moved) Sleep(500); }
        if (had && !moved) { wprintf(L"  ! %ls is in use and could not be replaced (error %lu)\n", f.name, GetLastError()); DeleteFileW(nw.c_str()); ok = false; break; }
        if (!MoveFileExW(nw.c_str(), cur.c_str(), MOVEFILE_REPLACE_EXISTING)) { wprintf(L"  ! could not put the new %ls in place\n", f.name); if (moved) MoveFileExW(old.c_str(), cur.c_str(), MOVEFILE_REPLACE_EXISTING); ok = false; break; }
        done.push_back({f.name, old});
        wprintf(L"  updated %ls\n", f.name);
    }
    if (!ok) {
        for (auto& n : done) { wstring cur = dir + L"\\" + n.first; MoveFileExW(n.second.c_str(), cur.c_str(), MOVEFILE_REPLACE_EXISTING); }
        wprintf(L"  ! Update stopped - the previous SnapKit files were put back. Nothing else was changed.\n");
        return 12;
    }
    // sec fix 7 (H5): an older SnapKit shipped trust-cert.cmd + SnapKit.cer and made Windows trust the certificate.
    // Remove both files and, with the new engine, exactly that certificate from every trust store (nothing else is touched).
    for (const wchar_t* gone : {L"trust-cert.cmd", L"SnapKit.cer"}) {
        wstring p = dir + L"\\" + gone;
        if (exists(p) && DeleteFileW(p.c_str())) wprintf(L"  removed %ls (no longer used)\n", gone);
    }
    {
        DWORD crc = run(L"\"" + dir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe") + L"\" cert-clean");   // output shown in the update log
        if (crc) wprintf(L"  ! the old SnapKit certificate could not be removed everywhere (code %lu) - run \"snapkit cert-clean\" as administrator.\n", crc);
    }
    for (auto& n : done) {   // old copies: delete now, or at the next restart when still running
        const wstring& old = n.second;
        if (!DeleteFileW(old.c_str())) MoveFileExW(old.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    std::string v = "0.7\r\n"; HANDLE h = CreateFileW((dir + L"\\version.txt").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h, v.data(), (DWORD)v.size(), &w, nullptr); CloseHandle(h); }
    if (isDefault) {
        HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\SnapKit", 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            RegSetValueExW(k, L"DisplayVersion", 0, REG_SZ, (const BYTE*)SETUP_VER, (DWORD)((wcslen(SETUP_VER) + 1) * sizeof(wchar_t))); RegCloseKey(k);
        }
        run(L"\"" + dir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe") + L"\" online task on", nullptr, false);   // daily light check (licence + updates)
    }
    // sec fix 1: an update from 0.7 or older locks %ProgramData%\SnapKit + every store and re-wraps old secrets now
    run(L"\"" + dir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe") + L"\" secure", nullptr, false);
    {   // self-repair: sealed clean copies of the new program files (hidden SnapKit partition + %ProgramData%\SnapKit-Sealed).
        // New 4 real PC fix: from this setup's own copy (a virus may change the files just written), by an engine unpacked into
        // a private admin-only folder; copies of another build left in any sealed place are replaced.
        wstring eng = dir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe"), from;
        wstring werr; if (g_work.empty()) makeWorkDir(werr);
        if (!g_work.empty()) {
            wstring seal = g_work + L"\\seal";
            if (stageSealed(seal)) from = L" --from \"" + seal + L"\"";
            wstring weng = g_work + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe");
            if (extractChecked(g_os64 ? IDR_SNAPKIT64 : IDR_SNAPKIT32, weng, nullptr)) eng = weng;
        }
        DWORD src = run(L"\"" + eng + L"\" progfiles seal --dir \"" + dir + L"\"" + from);
        if (src) wprintf(L"  ! the sealed copies of the program files could not all be made (code %lu) - SnapKit cannot repair itself until the next update.\n", src);
    }
    wprintf(L"SnapKit is updated to %ls (%zu files). Snapshots, settings and the licence were not touched.\n", SETUP_VER, done.size());
    // sec fix 9: the restore system (boot entry "SnapKit Restore") gets the new engine and menus too; on any failure the
    // old one stays in place and keeps working (exit 14: program updated, restore system not)
    int irc = refreshAndTell(dir);
    wprintf(L"SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com\n");
    return irc;
}

// ---- gui pass 2: the wizard window ------------------------------------------------------------------------------
struct WzState {
    std::vector<wchar_t> letters;   // fixed drives that can be protected (NTFS)
    std::vector<bool> protect;      // checked
    std::vector<wchar_t> others;    // drives that can hold snapshots (not FAT)
    int where = 0;                  // 0 automatic, 1 another drive
    int other = -1;                 // index in others
    wstring daily = L"20:00"; bool noDaily = false; wstring key, iso;
};
enum { WZ_LANG = 100, WZ_AUTO = 101, WZ_OTHER = 102, WZ_COMBO = 103, WZ_DAILY = 104, WZ_NODAILY = 105, WZ_KEY = 106, WZ_ISO = 107, WZ_BROWSE = 108, WZ_CREDIT = 109, WZ_DRIVE0 = 120 };
static WzState g_wz; static HWND g_wzWnd = nullptr; static HFONT g_wzFont = nullptr; static int g_wzResult = 0; static bool g_wzDone = false;
static void wzScanDrives(WzState& st) {
    wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH);
    for (wchar_t c = L'C'; c <= L'Z'; c++) {
        wchar_t root[4] = { c, L':', L'\\', 0 }; UINT t = GetDriveTypeW(root);
        if (t != DRIVE_FIXED && t != DRIVE_REMOVABLE) continue;
        wchar_t fs[32] = {0}; if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs, 32)) continue;
        if (_wcsnicmp(fs, L"FAT", 3) == 0) continue;
        st.others.push_back(c);
        if (t == DRIVE_FIXED && _wcsicmp(fs, L"NTFS") == 0) { st.letters.push_back(c); st.protect.push_back(towupper(win[0]) == c); }
    }
}
// answers -> the same values a deploy config gives; returns -1 when fine, else the W_ message to show
static int wzToCfg(const WzState& st, std::map<wstring, wstring>& cfg, wstring& winre) {
    wstring prot;
    for (size_t i = 0; i < st.letters.size() && i < st.protect.size(); i++) if (st.protect[i]) { if (!prot.empty()) prot += L","; prot += st.letters[i]; prot += L":"; }
    if (prot.empty()) return W_NEED_DRIVE;
    wstring store = L"auto";
    if (st.where == 1) {
        if (st.other < 0 || st.other >= (int)st.others.size()) return W_NEED_LETTER;
        wchar_t c = st.others[(size_t)st.other];
        if (prot.find(c) != wstring::npos) return W_BAD_LETTER;
        store = wstring(1, c);
    }
    wstring daily = L"N";
    if (!st.noDaily) {
        unsigned hh = 99, mm = 99; wchar_t extra = 0;
        if (swscanf(st.daily.c_str(), L"%u:%u%lc", &hh, &mm, &extra) != 2 || hh > 23 || mm > 59) return W_BAD_TIME;
        wchar_t b[8]; swprintf(b, 8, L"%02u:%02u", hh, mm); daily = b;
    }
    cfg[L"protect"] = prot; cfg[L"store"] = store; cfg[L"dailytime"] = daily;
    wstring k; for (wchar_t c : st.key) if (c > L' ') k += c;
    if (!k.empty()) cfg[L"licensekey"] = k;
    wstring iso = st.iso; while (!iso.empty() && (iso.back() == L' ' || iso.back() == L'"')) iso.pop_back(); while (!iso.empty() && (iso[0] == L' ' || iso[0] == L'"')) iso.erase(0, 1);
    if (!iso.empty()) winre = iso;
    return -1;
}
static HWND wzCtl(HWND p, const wchar_t* cls, const wstring& t, DWORD style, int x, int y, int w, int h, int id) {
    HWND c = CreateWindowExW(g_wlang ? WS_EX_LAYOUTRTL : 0, cls, t.c_str(), WS_CHILD | WS_VISIBLE | style, x, y, w, h, p, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_wzFont, TRUE); return c;
}
static wstring wzText(HWND h) { int n = GetWindowTextLengthW(h); wstring s(n + 1, 0); GetWindowTextW(h, &s[0], n + 1); s.resize(n); return s; }
static void wzRead(HWND w) {
    for (size_t i = 0; i < g_wz.letters.size(); i++) g_wz.protect[i] = SendDlgItemMessageW(w, WZ_DRIVE0 + (int)i, BM_GETCHECK, 0, 0) == BST_CHECKED;
    g_wz.where = SendDlgItemMessageW(w, WZ_OTHER, BM_GETCHECK, 0, 0) == BST_CHECKED ? 1 : 0;
    g_wz.other = (int)SendDlgItemMessageW(w, WZ_COMBO, CB_GETCURSEL, 0, 0);
    g_wz.daily = wzText(GetDlgItem(w, WZ_DAILY)); g_wz.noDaily = SendDlgItemMessageW(w, WZ_NODAILY, BM_GETCHECK, 0, 0) == BST_CHECKED;
    g_wz.key = wzText(GetDlgItem(w, WZ_KEY)); g_wz.iso = wzText(GetDlgItem(w, WZ_ISO));
}
static void wzBuild(HWND w) {   // (re)creates every control in the current language
    for (HWND c = GetWindow(w, GW_CHILD); c; c = GetWindow(w, GW_CHILD)) DestroyWindow(c);
    LONG_PTR ex = GetWindowLongPtrW(w, GWL_EXSTYLE);
    SetWindowLongPtrW(w, GWL_EXSTYLE, g_wlang ? (ex | WS_EX_LAYOUTRTL) : (ex & ~(LONG_PTR)WS_EX_LAYOUTRTL));
    SetWindowTextW(w, WT(W_TITLE));
    const int W = 600; int y = 12;
    wzCtl(w, L"BUTTON", WT(W_LANG), WS_TABSTOP, W - 112, y, 100, 28, WZ_LANG);
    wzCtl(w, L"STATIC", WT(W_INTRO), 0, 12, y, W - 136, 48, -1); y += 56;
    wzCtl(w, L"STATIC", WT(W_DRIVES), 0, 12, y, W - 24, 20, -1); y += 22;
    for (size_t i = 0; i < g_wz.letters.size() && i < 12; i++) {
        wchar_t t[8] = { g_wz.letters[i], L':', 0 };
        HWND b = wzCtl(w, L"BUTTON", t, WS_TABSTOP | BS_AUTOCHECKBOX, 24 + (int)(i % 6) * 90, y + (int)(i / 6) * 26, 80, 24, WZ_DRIVE0 + (int)i);
        SendMessageW(b, BM_SETCHECK, g_wz.protect[i] ? BST_CHECKED : BST_UNCHECKED, 0);
    }
    y += g_wz.letters.size() > 6 ? 58 : 32;
    wzCtl(w, L"STATIC", WT(W_WHERE), 0, 12, y, W - 24, 20, -1); y += 22;
    HWND ra = wzCtl(w, L"BUTTON", WT(W_AUTO), WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON | BS_MULTILINE, 24, y, W - 36, 36, WZ_AUTO); y += 40;
    HWND ro = wzCtl(w, L"BUTTON", WT(W_OTHER), WS_TABSTOP | BS_AUTORADIOBUTTON, 24, y, 360, 24, WZ_OTHER);
    HWND cb = wzCtl(w, L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 392, y - 2, 120, 200, WZ_COMBO);
    for (wchar_t c : g_wz.others) { wchar_t t[4] = { c, L':', 0 }; SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)t); }
    if (g_wz.other >= 0) SendMessageW(cb, CB_SETCURSEL, g_wz.other, 0);
    SendMessageW(g_wz.where ? ro : ra, BM_SETCHECK, BST_CHECKED, 0); y += 36;
    wzCtl(w, L"STATIC", WT(W_DAILY), 0, 12, y + 3, 380, 20, -1);
    wzCtl(w, L"EDIT", g_wz.daily, WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 392, y, 80, 24, WZ_DAILY);
    HWND nd = wzCtl(w, L"BUTTON", WT(W_DAILY_NONE), WS_TABSTOP | BS_AUTOCHECKBOX, 24, y + 28, 360, 24, WZ_NODAILY);
    SendMessageW(nd, BM_SETCHECK, g_wz.noDaily ? BST_CHECKED : BST_UNCHECKED, 0); y += 62;
    wzCtl(w, L"STATIC", WT(W_KEY), 0, 12, y, W - 24, 20, -1); y += 22;
    wzCtl(w, L"EDIT", g_wz.key, WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 12, y, W - 24, 24, WZ_KEY); y += 34;
    wzCtl(w, L"STATIC", WT(W_ISO), 0, 12, y, W - 24, 20, -1); y += 22;
    wzCtl(w, L"EDIT", g_wz.iso, WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 12, y, W - 144, 24, WZ_ISO);
    wzCtl(w, L"BUTTON", WT(W_BROWSE), WS_TABSTOP, W - 124, y - 1, 112, 26, WZ_BROWSE); y += 36;
    wzCtl(w, L"STATIC", WT(W_WARN), 0, 12, y, W - 24, 52, -1); y += 58;
    wzCtl(w, L"STATIC", WT(W_CREDIT), 0, 12, y + 6, W - 284, 20, WZ_CREDIT);
    wzCtl(w, L"BUTTON", WT(W_INSTALL), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 264, y, 120, 32, IDOK);
    wzCtl(w, L"BUTTON", WT(W_CANCEL), WS_TABSTOP, W - 136, y, 120, 32, IDCANCEL); y += 44;
    RECT r{0, 0, W, y}; AdjustWindowRectEx(&r, WS_CAPTION | WS_SYSMENU, FALSE, 0);
    SetWindowPos(w, nullptr, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);
    InvalidateRect(w, nullptr, TRUE);
}
static LRESULT CALLBACK wzProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_CLOSE) { g_wzResult = 0; g_wzDone = true; return 0; }
    if (m == WM_COMMAND && HIWORD(wp) == BN_CLICKED) {
        int id = LOWORD(wp);
        if (id == WZ_LANG) { wzRead(w); g_wlang = 1 - g_wlang; wzBuild(w); return 0; }
        if (id == WZ_BROWSE) { wstring p; if (wzBrowseIso(w, p)) SetDlgItemTextW(w, WZ_ISO, p.c_str()); return 0; }
        if (id == IDCANCEL) { g_wzResult = 0; g_wzDone = true; return 0; }
        if (id == IDOK) {
            wzRead(w);
            std::map<wstring, wstring> cfg; wstring winre;
            int bad = wzToCfg(g_wz, cfg, winre);
            if (bad >= 0) { MessageBoxW(w, WT(bad), WT(W_TITLE), MB_ICONWARNING | wzMb()); return 0; }
            wstring where = cfg[L"store"] == L"auto" ? wstring(WT(W_AUTO)) : cfg[L"store"] + L":";
            wstring daily = cfg[L"dailytime"] == L"N" ? wstring(WT(W_DAILY_NONE)) : cfg[L"dailytime"];
            wstring q = WF(W_CONFIRM, cfg[L"protect"].c_str(), where.c_str(), daily.c_str()) + L"\n\n" + WT(W_WARN);
            if (MessageBoxW(w, q.c_str(), WT(W_TITLE), MB_YESNO | MB_ICONQUESTION | wzMb()) != IDYES) return 0;
            for (auto& kv : cfg) g_cfg[kv.first] = kv.second;
            if (!winre.empty()) g_winreArg = winre;
            g_wzResult = 1; g_wzDone = true; return 0;
        }
    }
    if (m == WM_CTLCOLORSTATIC && (HWND)lp == GetDlgItem(w, WZ_CREDIT)) { HDC dc = (HDC)wp; SetTextColor(dc, RGB(90, 90, 90)); SetBkMode(dc, TRANSPARENT); return (LRESULT)GetSysColorBrush(COLOR_BTNFACE); }
    return DefWindowProcW(w, m, wp, lp);
}
static HWND wzCreate(bool show) {
    WNDCLASSW wc{}; wc.lpfnWndProc = wzProc; wc.hInstance = GetModuleHandleW(nullptr); wc.lpszClassName = L"SnapKitSetupWizard";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW); wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassW(&wc);
    if (!g_wzFont) { NONCLIENTMETRICSW nm{}; nm.cbSize = sizeof(nm); SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(nm), &nm, 0); g_wzFont = CreateFontIndirectW(&nm.lfMessageFont); }
    HWND w = CreateWindowExW(0, wc.lpszClassName, WT(W_TITLE), WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, 640, 640, nullptr, nullptr, wc.hInstance, nullptr);
    if (!w) return nullptr;
    wzBuild(w);
    if (show) {
        RECT r; GetWindowRect(w, &r); int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
        SetWindowPos(w, HWND_TOP, (sw - (r.right - r.left)) / 2, (sh - (r.bottom - r.top)) / 2, 0, 0, SWP_NOSIZE);
        ShowWindow(w, SW_SHOW); SetForegroundWindow(w);
    }
    return w;
}
// returns true = install with the answers (g_cfg filled), false = cancelled
static bool setupWizard() {
    wzScanDrives(g_wz);
    LANGID ui = GetUserDefaultUILanguage(); if (PRIMARYLANGID(ui) == LANG_ARABIC) g_wlang = 1;
    HWND con = GetConsoleWindow(); if (con) ShowWindow(con, SW_MINIMIZE);
    g_wzWnd = wzCreate(true); if (!g_wzWnd) { if (con) ShowWindow(con, SW_RESTORE); return false; }
    MSG msg; g_wzDone = false;
    while (!g_wzDone && GetMessageW(&msg, nullptr, 0, 0) > 0) { if (!IsDialogMessageW(g_wzWnd, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); } }
    DestroyWindow(g_wzWnd); g_wzWnd = nullptr;
    if (con) ShowWindow(con, SW_RESTORE);
    return g_wzResult == 1;
}
// SnapKitSetup.exe /wizardtest <log>: builds the window in English and Arabic without showing it and checks it (CI)
static int wizardSelftest(const wstring& logPath) {
    FILE* f = _wfopen(logPath.c_str(), L"wb"); int fails = 0, n = 0;
    auto put = [&](bool ok, const wstring& name) { ++n; if (!ok) ++fails; std::string u = toUtf8W(wstring(ok ? L"PASS  " : L"FAIL  ") + name + L"\r\n"); if (f) { fwrite(u.data(), 1, u.size(), f); fflush(f); } };
    if (f) fwrite("\xEF\xBB\xBF", 1, 3, f);
    bool tbl = sizeof(WZ) / sizeof(WZ[0]) == W_COUNT;
    for (int i = 0; tbl && i < W_COUNT; i++) {
        if (WZ[i].id != i || !*WZ[i].en || !*WZ[i].ar) tbl = false;
        bool arabic = false; for (const wchar_t* c = WZ[i].ar; *c; c++) if (*c >= 0x0600 && *c <= 0x06FF) arabic = true;
        if (i != W_LANG && !arabic) tbl = false;
    }
    put(tbl, L"gui2: wizard text table complete (English + Arabic)");
    g_wz = WzState(); g_wz.letters = { L'C', L'D' }; g_wz.protect = { true, false }; g_wz.others = { L'C', L'D', L'E' };
    for (int lang = 0; lang < 2; lang++) {
        g_wlang = lang; const wchar_t* L_ = lang ? L" - Arabic" : L" - English";
        HWND w = wzCreate(false);
        bool rtl = w && (GetWindowLongPtrW(w, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0;
        put(w && rtl == (lang == 1) && wzText(w) == WT(W_TITLE), wstring(L"gui2: wizard window, title, right-to-left only in Arabic") + L_);
        bool ctl = w && GetDlgItem(w, WZ_DRIVE0) && GetDlgItem(w, WZ_DRIVE0 + 1) && GetDlgItem(w, WZ_AUTO) && GetDlgItem(w, WZ_OTHER) && GetDlgItem(w, WZ_COMBO) &&
                   GetDlgItem(w, WZ_DAILY) && GetDlgItem(w, WZ_NODAILY) && GetDlgItem(w, WZ_KEY) && GetDlgItem(w, WZ_ISO) && GetDlgItem(w, WZ_BROWSE) && GetDlgItem(w, IDOK) && GetDlgItem(w, IDCANCEL);
        put(ctl && wzText(GetDlgItem(w, IDOK)) == WT(W_INSTALL) && SendDlgItemMessageW(w, WZ_DRIVE0, BM_GETCHECK, 0, 0) == BST_CHECKED && wzText(GetDlgItem(w, WZ_DAILY)) == L"20:00",
            wstring(L"gui2: drives, where, daily time, key, Windows ISO + Browse, Install / Cancel") + L_);
        wstring cr = w ? wzText(GetDlgItem(w, WZ_CREDIT)) : L"";
        put(cr.find(L"Anis Ansari") != wstring::npos && cr.find(L"anis.ansari1991@gmail.com") != wstring::npos, wstring(L"gui2: credit line + email") + L_);
        put(w && wzText(GetDlgItem(w, WZ_LANG)) == (lang ? L"English" : WZ[W_LANG].en), wstring(L"gui2: language button offers the other language") + L_);
        if (w) {   // live switch keeps the answers
            SetDlgItemTextW(w, WZ_DAILY, L"21:15"); SendDlgItemMessageW(w, WZ_DRIVE0 + 1, BM_SETCHECK, BST_CHECKED, 0);
            SendMessageW(w, WM_COMMAND, MAKEWPARAM(WZ_LANG, BN_CLICKED), (LPARAM)GetDlgItem(w, WZ_LANG));
            bool kept = wzText(GetDlgItem(w, WZ_DAILY)) == L"21:15" && SendDlgItemMessageW(w, WZ_DRIVE0 + 1, BM_GETCHECK, 0, 0) == BST_CHECKED && g_wlang == 1 - lang &&
                        ((GetWindowLongPtrW(w, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0) == (g_wlang == 1);
            put(kept, wstring(L"gui2: live language switch keeps the answers and flips right-to-left") + L_);
            g_wlang = lang; DestroyWindow(w);
            g_wz.daily = L"20:00"; g_wz.protect = { true, false };
        }
    }
    g_wlang = 0;
    {   std::map<wstring, wstring> c; wstring wr; WzState a = g_wz;
        int r = wzToCfg(a, c, wr);
        put(r == -1 && c[L"protect"] == L"C:" && c[L"store"] == L"auto" && c[L"dailytime"] == L"20:00" && !c.count(L"licensekey") && wr.empty(), L"gui2: answers -> Protect=C: Store=auto DailyTime=20:00 (trial)");
        a.protect = { true, true }; a.where = 1; a.other = 2; a.noDaily = true; a.key = L" ABCD-EFGH "; a.iso = L"\"D:\\Win10.iso\"";
        c.clear(); r = wzToCfg(a, c, wr);
        put(r == -1 && c[L"protect"] == L"C:,D:" && c[L"store"] == L"E" && c[L"dailytime"] == L"N" && c[L"licensekey"] == L"ABCD-EFGH" && wr == L"D:\\Win10.iso", L"gui2: answers -> two drives, other drive E, no daily, key, Windows ISO");
        WzState b = g_wz; b.protect = { false, false }; c.clear(); put(wzToCfg(b, c, wr) == W_NEED_DRIVE, L"gui2: no drive chosen -> message");
        b = g_wz; b.daily = L"25:00"; put(wzToCfg(b, c, wr) == W_BAD_TIME, L"gui2: bad time -> message");
        b = g_wz; b.daily = L"7:5"; c.clear(); put(wzToCfg(b, c, wr) == -1 && c[L"dailytime"] == L"07:05", L"gui2: time 7:5 -> 07:05");
        b = g_wz; b.where = 1; b.other = -1; put(wzToCfg(b, c, wr) == W_NEED_LETTER, L"gui2: other drive not chosen -> message");
        b = g_wz; b.where = 1; b.other = 0; put(wzToCfg(b, c, wr) == W_BAD_LETTER, L"gui2: snapshots on a protected drive -> message");
    }
    put(WF(W_FAILED, 3).find(L"3") != wstring::npos && WF(W_CONFIRM, L"C:", L"E:", L"20:00").find(L"E:") != wstring::npos, L"gui2: end / confirm messages carry their values");
    std::string sum = std::to_string(n) + " checks, " + std::to_string(fails) + " failure(s)\r\n";
    if (f) { fwrite(sum.data(), 1, sum.size(), f); fclose(f); }
    return fails;
}
// Start menu + desktop shortcut "SnapKit" (gui pass 2: a non-technical user finds the app)
static void makeShortcuts(const wstring& skdir) {
    CoInitialize(nullptr);
    for (int csidl : { CSIDL_COMMON_PROGRAMS, CSIDL_COMMON_DESKTOPDIRECTORY }) {
        wchar_t dir[MAX_PATH] = {0}; if (FAILED(SHGetFolderPathW(nullptr, csidl, nullptr, 0, dir))) continue;
        IShellLinkW* sl = nullptr;
        if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, (void**)&sl))) continue;
        wstring exe = skdir + L"\\SnapKit.exe";
        sl->SetPath(exe.c_str()); sl->SetWorkingDirectory(skdir.c_str()); sl->SetIconLocation(exe.c_str(), 0);
        sl->SetDescription(L"SnapKit - snapshot & restore. Developed by Anis Ansari - anis.ansari1991@gmail.com");
        IPersistFile* pf = nullptr;
        if (SUCCEEDED(sl->QueryInterface(IID_IPersistFile, (void**)&pf))) { wstring lnk = wstring(dir) + L"\\SnapKit.lnk"; pf->Save(lnk.c_str(), TRUE); pf->Release(); }
        sl->Release();
    }
    CoUninitialize();
}
int wmain(int argc, wchar_t** argv) {
    SetConsoleTitleW(L"SnapKit Setup");
    {   // sec fix 2: DLLs only from System32 (Windows 7 without KB2533623: unchanged), and cmd / child programs never look
        // for a program in the current folder (it can be a normal user's Downloads folder when an admin approves the UAC prompt)
        typedef BOOL (WINAPI *SddFn)(DWORD);
        if (auto f = (SddFn)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetDefaultDllDirectories")) f(0x00000800 /*LOAD_LIBRARY_SEARCH_SYSTEM32*/);
        SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"1");
    }
    // ---- 0.6 switches: /silent /config <file> /log <file> /dryrun /makeconfig <file> /help ----
    wstring cfgPath, logPath, makeCfg, buildImg, updDir; bool help = false, update = false, refreshImg = false, textMode = false;
    for (int i = 1; i < argc; i++) {
        wstring a = lowerW(argv[i]);
        if (!a.empty() && a[0] == L'-') a[0] = L'/';
        if (a == L"/silent" || a == L"/s" || a == L"/q" || a == L"/quiet") g_silent = true;
        else if (a == L"/dryrun") g_dry = true;
        else if (a == L"/config" && i + 1 < argc) cfgPath = argv[++i];
        else if (a == L"/winre" && i + 1 < argc) g_winreArg = argv[++i];
        else if (a == L"/log" && i + 1 < argc) logPath = argv[++i];
        else if (a == L"/makeconfig" && i + 1 < argc) makeCfg = argv[++i];
        else if (a == L"/buildimage" && i + 1 < argc) buildImg = argv[++i];
        else if (a == L"/update") { update = true; g_silent = true; }
        else if (a == L"/refreshimage") { refreshImg = true; g_silent = true; }   // sec fix 9: only the restore system
        else if (a == L"/dir" && i + 1 < argc) updDir = argv[++i];
        else if (a == L"/text") textMode = true;                                      // gui pass 2: old console questions
        else if (a == L"/wizardtest" && i + 1 < argc) return wizardSelftest(argv[++i]);   // gui pass 2: CI check of the wizard window
        else if (a == L"/help" || a == L"/?" || a == L"/h") help = true;
        else { fwprintf(stdout, L"Unknown option: %ls  (SnapKitSetup.exe /help)\n", argv[i]); return 10; }
    }
    auto fullPath = [](wstring& p) { if (p.empty()) return; wchar_t b[MAX_PATH * 2]; DWORD n = GetFullPathNameW(p.c_str(), MAX_PATH * 2, b, nullptr); if (n && n < MAX_PATH * 2) p = b; };
    fullPath(cfgPath); fullPath(logPath); fullPath(makeCfg); fullPath(buildImg); fullPath(updDir);   // before the current folder changes below
    if (!logPath.empty()) {
        g_logf = _wfopen(logPath.c_str(), L"wb");
        if (!g_logf) { fwprintf(stdout, L"Cannot write the log file %ls\n", logPath.c_str()); return 10; }
    }
    wprintf(L"==============================================\n"
            L"   SnapKit Setup %ls  -  snapshot & restore\n"
            L"   Developed by Anis Ansari\n"
            L"   Contact: anis.ansari1991@gmail.com\n"
            L"==============================================\n\n", SETUP_VER_SHOW);
    if (help) {
        wprintf(L"Usage:\n"
                L"  SnapKitSetup.exe                         interactive setup (asks questions)\n"
                L"  SnapKitSetup.exe /silent [/config file.ini] [/log file.txt] [/dryrun]\n"
                L"      silent install / mass deploy: no questions, answers from the config file\n"
                L"      (snapkit-deploy.ini next to the exe is used automatically when an administrator owns it), defaults otherwise\n"
                L"  SnapKitSetup.exe /makeconfig file.ini    write a commented example config\n"
                L"  SnapKitSetup.exe /update [/dir folder] [/log file]   replace only the program files of an\n"
                L"      existing SnapKit (used by automatic updates; snapshots, settings, licence untouched)\n"
                L"  SnapKitSetup.exe /refreshimage [/dir folder] [/log file]   only bring the SnapKit Restore system\n"
                L"      (boot entry) up to this version; the old one is kept if anything fails (/update does this too)\n"
                L"  SnapKitSetup.exe /winre <iso|wim|esd|drive>  use this Windows disc / USB / image when the PC has no Windows Recovery\n"
                L"  SnapKitSetup.exe /text   ask the questions in this console window instead of the setup window (English only)\n"
                L"  SnapKitSetup.exe /buildimage <folder>    only build the restore system (boot.wim + boot.sdi) from this PC's\n"
                L"      Windows Recovery image into <folder> (nothing is installed)\n"
                L"  /dryrun  check the config and show what would be done, change nothing\n"
                L"Exit codes: 0 ok, 1 not administrator, 2-4 install step failed, 5 first snapshot failed, 10 config error,\n"
                L"  11-13 update: not installed / a file could not be replaced / program folder not safe (link or not admin-owned)\n"
                L"  14 program updated but the restore system could not be (the previous one is kept), 15 no restore boot entry\n");
        return finish(0);
    }
    if (!makeCfg.empty()) {
        if (!writeText(makeCfg, kDeployTemplate)) { wprintf(L"  ! could not write %ls\n", makeCfg.c_str()); return finish(10); }
        wprintf(L"Example deploy config written: %ls\n", makeCfg.c_str());
        return finish(0);
    }
    if (g_silent || g_dry) {
        wchar_t me[MAX_PATH]; GetModuleFileNameW(nullptr, me, MAX_PATH);
        wstring autoCfg = dirOf(me) + L"\\snapkit-deploy.ini";
        if (cfgPath.empty() && exists(autoCfg)) {
            // sec fix 23 (audit L7): the automatic snapkit-deploy.ini (no /config) is used only when an administrator owns it
            // and it is not a link; it stays open (nobody may change or swap it) until it was read. Otherwise it is ignored.
            static HANDLE cfgHold = INVALID_HANDLE_VALUE; std::vector<BYTE> sd; BY_HANDLE_FILE_INFORMATION fi{};
            cfgHold = CreateFileW(autoCfg.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            bool trusted = cfgHold != INVALID_HANDLE_VALUE && GetFileInformationByHandle(cfgHold, &fi) && !(fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                           && handleSd(cfgHold, sd) && trustedOwner(sdOwner(sd));
            if (trusted) cfgPath = autoCfg;
            else {
                wstring en = L"  ! snapkit-deploy.ini next to SnapKitSetup.exe NOT used: " + wstring(cfgHold == INVALID_HANDLE_VALUE ? L"it cannot be opened" : (sd.empty() ? L"it is a link" : L"it belongs to " + sidName(sdOwner(sd)) + L", not to an administrator")) + L". Give it with /config <file> to use it anyway.";
                sayEnAr(en.c_str(), L"  ! لم يُستخدم الملف snapkit-deploy.ini الموجود بجوار SnapKitSetup.exe: مالكه ليس مسؤول النظام (أو هو رابط أو لا يمكن فتحه). لاستخدامه رغم ذلك: ‎/config <الملف>.");   // sec fix 27: Arabic line
                if (cfgHold != INVALID_HANDLE_VALUE) { CloseHandle(cfgHold); cfgHold = INVALID_HANDLE_VALUE; }
            }
        }
        wprintf(L"Mode: %ls%ls\n", g_silent ? L"silent install" : L"interactive", g_dry ? L" (dry run - nothing will be changed)" : L"");
        if (!cfgPath.empty()) {
            wstring err;
            if (!loadConfig(cfgPath, err)) { wprintf(L"  ! deploy config: %ls\n", err.c_str()); return cfgFail(); }
            wprintf(L"Deploy config: %ls\n", cfgPath.c_str());
        } else wprintf(L"Deploy config: none (defaults: Protect=C, Store=auto, StoreGB=auto, DailyTime=20:00)\n");
        // check values that the questions below cannot catch
        auto st = g_cfg.find(L"store");
        if (st != g_cfg.end()) {
            wstring v = lowerW(st->second);
            bool letter = (v.size() == 1 || (v.size() == 2 && v[1] == L':')) && iswalpha(v[0]);
            if (!(v == L"auto" || v == L"hidden" || v == L"cross" || letter)) { wprintf(L"  ! Store=%ls is not valid (auto, hidden, cross or a drive letter).\n", st->second.c_str()); return cfgFail(); }
        }
        auto gbIt = g_cfg.find(L"storegb");
        if (gbIt != g_cfg.end()) {
            wstring v = lowerW(gbIt->second);
            if (v == L"auto" || v.empty()) g_cfg.erase(gbIt);
            else { for (wchar_t c : v) if (!iswdigit(c)) { wprintf(L"  ! StoreGB=%ls is not a number (or auto).\n", gbIt->second.c_str()); return cfgFail(); } }
        }
        auto dt = g_cfg.find(L"dailytime");
        if (dt != g_cfg.end()) { wstring v = lowerW(dt->second); if (v == L"none" || v == L"off" || v == L"no" || v == L"n") dt->second = L"N"; }
        wprintf(L"\n");
    }
    if (!isAdmin()) { wprintf(L"Please right-click SnapKitSetup.exe and choose 'Run as administrator'.\n"); pauseI(); return finish(1); }

    wchar_t wd[MAX_PATH]; GetWindowsDirectoryW(wd, MAX_PATH); g_win = wd;
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    g_os64 = si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64;
    BOOL wow = FALSE; IsWow64Process(GetCurrentProcess(), &wow);
    g_sys = g_win + (wow ? L"\\Sysnative" : L"\\System32");
    SetCurrentDirectoryW(g_win.c_str());   // sec fix 2: an admin-only current folder for every program started from here
    if (si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64 && si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_INTEL) {
        wprintf(L"This processor type is not supported (only x86 / x64).\n"); pauseI(); return finish(1);
    }
    wstring exeName = g_os64 ? L"snapkit64.exe" : L"snapkit32.exe";
    wprintf(L"Windows: %ls-bit\n\n", g_os64 ? L"64" : L"32");

    wchar_t self[MAX_PATH]; GetModuleFileNameW(nullptr, self, MAX_PATH);
    wstring here = dirOf(self);
    if (!buildImg.empty()) {   // 0.6: restore image only (tests, spare Rescue USB images)
        wstring err;   // sec fix 2: built in a private work folder, then only boot.wim + boot.sdi are copied to <folder>
        if (!makeWorkDir(err)) { wprintf(L"  ! %ls\n", err.c_str()); return finish(3); }
        wprintf(L"  Private work folder created (admin-only, random name, in %ls\\Temp).\n", g_win.c_str());
        wstring wim, sdi;
        if (!buildFromWinRE(g_work, exeName, wim, sdi)) return finish(3);
        CreateDirectoryW(buildImg.c_str(), nullptr);
        wstring ow = buildImg + L"\\boot.wim", os = buildImg + L"\\boot.sdi";
        if (!CopyFileW(wim.c_str(), ow.c_str(), FALSE) || !CopyFileW(sdi.c_str(), os.c_str(), FALSE)) { wprintf(L"  ! cannot copy the restore system to %ls (error %lu)\n", buildImg.c_str(), GetLastError()); return finish(3); }
        wprintf(L"Restore system built: %ls  %ls\n", ow.c_str(), os.c_str());
        return finish(0);
    }
    if (update) return finish(doUpdate(updDir));   // 0.7 F2: automatic update - program files (+ sec fix 9: restore system)
    if (refreshImg) {   // sec fix 9: bring the restore system up to this setup's version (retry after a failed refresh)
        wstring dir = updDir;
        if (dir.empty()) { wchar_t pfd[MAX_PATH]; ExpandEnvironmentStringsW(g_os64 ? L"%ProgramW6432%" : L"%ProgramFiles%", pfd, MAX_PATH); dir = pfd; if (dir.find(L'%') != wstring::npos) { ExpandEnvironmentStringsW(L"%ProgramFiles%", pfd, MAX_PATH); dir = pfd; } dir += L"\\SnapKit"; }
        while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
        if (!exists(dir + L"\\snapkit64.exe") && !exists(dir + L"\\snapkit32.exe")) { wprintf(L"  ! SnapKit is not installed in %ls - use the full setup.\n", dir.c_str()); return finish(11); }
        if (bootEntryId(dir).empty()) { wprintf(L"  ! No SnapKit Restore boot entry is recorded in %ls - run the full setup.\n", dir.c_str()); return finish(15); }
        return finish(refreshAndTell(dir));
    }

    // gui pass 2: a double-clicked setup asks in a window (English + Arabic); /text keeps the console questions
    // (only when typed answers would come from a console: answers piped in by a script or a test keep the console questions)
    if (!g_silent && !g_dry && !textMode && GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_CHAR) {
        if (!setupWizard()) { wprintf(L"Cancelled.\n"); return finish(0); }
        g_wizard = true; g_silent = true;   // the answers are in g_cfg now, like a deploy config; no console pauses
        g_cfg[L"_yes"] = L"YES";
        wprintf(L"Answers from the setup window: Protect=%ls  Store=%ls  DailyTime=%ls\n", g_cfg[L"protect"].c_str(), g_cfg[L"store"].c_str(), g_cfg[L"dailytime"].c_str());
    }
    // ---- questions --------------------------------------------------------------------
    auto usedGBof = [](wchar_t L, uint64_t* freeOut) -> uint64_t {
        ULARGE_INTEGER fr{}, tot{};
        wchar_t root[4] = { L, L':', L'\\', 0 };
        if (!GetDiskFreeSpaceExW(root, &fr, &tot, nullptr)) return 0;
        if (freeOut) *freeOut = fr.QuadPart >> 30;
        return (tot.QuadPart - fr.QuadPart + (1ull << 30) - 1) >> 30;
    };
    // drives to protect: "C" or "C,D" or "C D"
    wstring protect, drive;
    uint64_t usedGB = 0;
    for (;;) {
        wstring in = ask(L"Drives to protect (example: C  or  C,D)", L"C", L"protect");
        protect.clear(); usedGB = 0; bool bad = false;
        for (wchar_t c : in) {
            if (!iswalpha(c)) continue;
            c = (wchar_t)towupper(c);
            wchar_t root[4] = { c, L':', L'\\', 0 };
            if (GetDriveTypeW(root) != DRIVE_FIXED && GetDriveTypeW(root) != DRIVE_REMOVABLE) { wprintf(L"  ! drive %lc: not found.\n", c); bad = true; break; }
            if (protect.find(c) != wstring::npos) continue;
            if (!protect.empty()) protect += L",";
            protect += c; protect += L":";
            uint64_t u = usedGBof(c, nullptr); usedGB += u;
            wprintf(L"  %lc: uses %llu GB\n", c, (unsigned long long)u);
        }
        if (!bad && !protect.empty()) break;
        if (g_silent) return cfgFail();
    }
    drive = protect.substr(0, 1);               // the hidden partition is taken from the first drive
    uint64_t freeGB = 0; usedGBof(drive[0], &freeGB);
    wstring oldVol; uint64_t oldGB = 0; int oldSnaps = 0;
    bool reuse = oldStorePartition(oldVol, oldGB, oldSnaps);

    // 0.5b: protected drives on two (or more) physical disks -> cross-store is the default
    int disk0 = diskOf(drive[0]);
    uint64_t otherUsedGB = 0; wstring otherDrives;
    for (size_t i = 0; i + 1 < protect.size(); i += 3) {
        wchar_t c = protect[i];
        int d = diskOf(c);
        if (d >= 0 && disk0 >= 0 && d != disk0) { otherUsedGB += usedGBof(c, nullptr); if (!otherDrives.empty()) otherDrives += L","; otherDrives += c; otherDrives += L":"; }
    }
    bool twoDisks = !otherDrives.empty();
    wstring where, mode;
    if (g_silent) {   // Store=auto | hidden | cross | <letter>  ->  the menu answer
        wstring v = lowerW(g_cfg.count(L"store") ? g_cfg[L"store"] : L"auto");
        bool letter = v != L"auto" && v != L"hidden" && v != L"cross";
        if (letter) g_cfg[L"_ext"] = wstring(1, (wchar_t)towupper(v[0]));
        if (twoDisks) g_cfg[L"_where"] = letter ? L"3" : (v == L"hidden" ? L"2" : L"1");
        else {
            if (v == L"cross") wprintf(L"  note: Store=cross needs protected drives on two disks; using the hidden partition.\n");
            g_cfg[L"_where"] = letter ? L"2" : L"1";
        }
    }
    if (twoDisks) {
        wprintf(L"\nYour drives are on two disks. Where should snapshots be kept?\n"
                L"  1 = cross-store (recommended): snapshots of %ls go to the hidden part of %ls:'s disk,\n"
                L"      snapshots of the drives on %ls:'s disk go to %ls - one dead disk never takes its own snapshots\n"
                L"  2 = all on one disk: hidden partition on %ls:\n"
                L"  3 = another drive: a third HDD or a USB hard disk\n",
                otherDrives.c_str(), drive.c_str(), drive.c_str(), otherDrives.substr(0, 2).c_str(), drive.c_str());
        where = ask(L"Choose 1, 2 or 3", L"1", L"_where");
        if (where == L"1") mode = L"cross";
        where = where == L"3" ? L"2" : L"1";
    } else {
        wprintf(L"\nWhere should snapshots be kept?\n"
                L"  1 = hidden partition on %ls: (simple, always available)\n"
                L"  2 = another drive: second internal HDD or USB hard disk (safer if %ls:'s disk fails)\n", drive.c_str(), drive.c_str());
        where = ask(L"Choose 1 or 2", L"1", L"_where");
    }
    wstring ext, gb;
    // compressed snapshots (~70% of used) + restore system (~1 GB); in cross-store mode the hidden part only holds the other disk's drives
    uint64_t minGB = (mode == L"cross" ? otherUsedGB : usedGB) * 3 / 4 + 2;
    if (mode == L"cross") usedGB = otherUsedGB;
    if (where == L"2") {
        for (;;) {
            ext = ask(L"Drive letter for snapshots (example: E)", L"", L"_ext");
            if (ext.empty()) { if (g_silent) return cfgFail(); continue; }
            wchar_t c = (wchar_t)towupper(ext[0]); ext = wstring(1, c);
            wchar_t root[4] = { c, L':', L'\\', 0 };
            wchar_t fs[32] = {0};
            if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs, 32)) { wprintf(L"  ! drive %lc: not found.\n", c); if (g_silent) return cfgFail(); continue; }
            if (protect.find(c) != wstring::npos) { wprintf(L"  ! %lc: is being protected - snapshots must go to a different drive.\n", c); if (g_silent) return cfgFail(); continue; }
            if (_wcsnicmp(fs, L"FAT", 3) == 0) { wprintf(L"  ! %lc: is %ls (max 4 GB per file). Format it as NTFS first.\n", c, fs); if (g_silent) return cfgFail(); continue; }
            uint64_t ef = 0; usedGBof(c, &ef);
            if (ef < usedGB * 3 / 4 + 1) wprintf(L"  ! warning: %lc: has %llu GB free, about %llu GB is needed for one snapshot.\n", c, (unsigned long long)ef, (unsigned long long)(usedGB * 3 / 4 + 1));
            if (GetDriveTypeW(root) == DRIVE_REMOVABLE) wprintf(L"  note: keep this USB drive connected when snapshots are taken.\n");
            break;
        }
        gb = L"2";                                    // only the restore system goes on the hidden partition
        if (!reuse && 5 > freeGB) { wprintf(L"  ! %ls: needs at least 5 GB free.\n", drive.c_str()); pauseI(); return finish(1); }
    } else {
        uint64_t sugGB = usedGB + 2;                  // room for 1-2 snapshots
        if (sugGB + 5 > freeGB) sugGB = minGB;
        wchar_t sug[32]; swprintf(sug, 32, L"%llu", (unsigned long long)sugGB);
        if (reuse) { gb = g_cfg.count(L"storegb") ? g_cfg[L"storegb"] : wstring(sug); if (gb.empty()) gb = sug; }   // nothing is shrunk: no size question
        else for (;;) {
            gb = ask(L"GB for the hidden SnapKit store", sug, L"storegb");
            uint64_t g = (uint64_t)_wtoi64(gb.c_str());
            if (g < minGB)          { wprintf(L"  ! too small: the protected drives use %llu GB, so the store needs at least %llu GB.\n", (unsigned long long)usedGB, (unsigned long long)minGB); if (g_silent) return cfgFail(); continue; }
            if (g + 3 > freeGB)     { wprintf(L"  ! %ls: has only %llu GB free (3 GB must stay free).\n", drive.c_str(), (unsigned long long)freeGB); if (minGB + 3 > freeGB) { wprintf(L"  Free up space on %ls: first, or choose option 2.\n", drive.c_str()); pauseI(); return finish(1); } if (g_silent) return cfgFail(); continue; }
            break;
        }
    }
    // daily automatic snapshot: the user picks the time (default 20:00, evening). The task skips the snapshot when nothing changed.
    wstring daily;
    for (;;) {
        daily = ask(L"Daily automatic snapshot time (HH:MM 24-hour, or N for none)", L"20:00", L"dailytime");
        if (_wcsicmp(daily.c_str(), L"N") == 0) break;
        unsigned hh = 99, mm = 99; wchar_t extra = 0;
        if (swscanf(daily.c_str(), L"%u:%u%lc", &hh, &mm, &extra) == 2 && hh < 24 && mm < 60) {
            wchar_t b[8]; swprintf(b, 8, L"%02u:%02u", hh, mm); daily = b; break;
        }
        wprintf(L"  ! %ls is not a valid time. Use HH:MM, for example 20:00 or 07:30.\n", daily.c_str());
        if (g_silent) return cfgFail();
    }
    if (_wcsicmp(daily.c_str(), L"N") != 0) wprintf(L"  Daily snapshot at %ls (skipped automatically on days when nothing changed).\n", daily.c_str());
    if (reuse) {
        wchar_t en[600], ar[600];
        swprintf(en, 600, L"\nFound the SnapKit snapshot store from an earlier install - using it again (%d snapshots kept).\n"
                          L"%ls: is NOT made smaller and no new partition is made (the old store is %llu GB).", oldSnaps, drive.c_str(), (unsigned long long)oldGB);
        swprintf(ar, 600, L"تم العثور على مخزن لقطات SnapKit من تثبيت سابق - سيُستخدم مرة أخرى (تم الاحتفاظ بـ %d لقطة).\n"
                          L"لن يتم تصغير %ls: ولن يُنشأ قسم جديد (حجم المخزن القديم %llu GB).", oldSnaps, drive.c_str(), (unsigned long long)oldGB);
        sayEnAr(en, ar);
        uint64_t want = ext.empty() ? (uint64_t)_wtoi64(gb.c_str()) : 0;
        if (want > oldGB + 1) {
            swprintf(en, 600, L"  The old store is %llu GB, smaller than the %llu GB you chose - it is used as it is. For a bigger store: uninstall\n"
                              L"  with \"Also delete all snapshots\", then install again.", (unsigned long long)oldGB, (unsigned long long)want);
            swprintf(ar, 600, L"  المخزن القديم حجمه %llu GB، أصغر من %llu GB التي اخترتها - سيُستخدم كما هو. لمخزن أكبر: أزل التثبيت مع\n"
                              L"  \"احذف أيضاً كل اللقطات\" ثم ثبّت من جديد.", (unsigned long long)oldGB, (unsigned long long)want);
            sayEnAr(en, ar);
        }
        SetEnvironmentVariableW(L"SK_REUSE_SAID", L"1");
    }
    if (reuse) wprintf(L"\nProtect: %ls   Snapshots on: %ls%ls\n"
            L"The hidden SnapKit partition from the earlier install is used again (%ls: is not changed); \"SnapKit Restore\"\n"
            L"is added to the boot menu. Make a backup and suspend BitLocker first.\n",
            protect.c_str(), ext.empty() ? L"hidden partition" : (ext + L":").c_str(), mode == L"cross" ? (L" + " + otherDrives.substr(0, 2) + L" (cross-store)").c_str() : L"", drive.c_str());
    else wprintf(L"\nProtect: %ls   Snapshots on: %ls%ls\n"
            L"This will shrink %ls: by %ls GB, create a hidden partition and add\n"
            L"\"SnapKit Restore\" to the boot menu. Make a backup and suspend BitLocker first.\n",
            protect.c_str(), ext.empty() ? L"hidden partition" : (ext + L":").c_str(), mode == L"cross" ? (L" + " + otherDrives.substr(0, 2) + L" (cross-store)").c_str() : L"", drive.c_str(), gb.c_str());
    if (g_dry) {
        wprintf(L"\nDry run - the plan above is valid. Nothing was changed on this PC.\n"
                L"  Protect=%ls  Store=%ls  StoreGB=%ls  DailyTime=%ls\n",
                protect.c_str(), mode == L"cross" ? L"cross" : (ext.empty() ? L"hidden" : (ext + L":").c_str()), gb.c_str(),
                _wcsicmp(daily.c_str(), L"N") == 0 ? L"none" : daily.c_str());
        return finish(0);
    }
    g_cfg[L"_yes"] = L"YES";
    if (_wcsicmp(ask(L"Type YES to continue", L"no", L"_yes").c_str(), L"YES") != 0) { wprintf(L"Cancelled.\n"); pauseI(); return finish(0); }

    // ---- 1. unpack --------------------------------------------------------------------
    // sec fix 2 (H1): a NEW private folder with a random name, admin-only from the moment it exists (the old fixed
    // <drive>:\SnapKitSetup.tmp could be made in advance by a normal user, who then owned it). An old folder of that name is never used.
    wprintf(L"\n[1/4] Unpacking files...\n");
    {
        wstring err;
        if (!makeWorkDir(err)) { wprintf(L"  ! %ls\n", err.c_str()); pauseI(); return finish(2); }
        wprintf(L"  Private work folder created (admin-only, random name, in %ls\\Temp).\n", g_win.c_str());
    }
    const wstring work = g_work;
    struct { int id; const wchar_t* name; } files[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe"}, {IDR_SNAPKIT64, L"snapkit64.exe"}, {IDR_INSTALL, L"install.cmd"},
        {IDR_SNAPNOW, L"snapshot-now.cmd"}, {IDR_DAILY, L"schedule-daily.cmd"}, {IDR_UNINSTALL, L"uninstall.cmd"},
        {IDR_RESTOREMENU, L"restore-menu.cmd"},   // sec fix 7: no trust-cert.cmd / SnapKit.cer
        {IDR_RESCUE, L"rescue.cmd"}, {IDR_MAKEUSB, L"make-rescue-usb.cmd"}, {IDR_GUI, L"SnapKit.exe"} };
    for (auto& f : files) if (!extractChecked(f.id, work + L"\\" + f.name)) { wprintf(L"  ! could not unpack %ls\n", f.name); pauseI(); return finish(2); }
    wprintf(L"  %zu files unpacked and checked (SHA-256 = the copy inside SnapKitSetup.exe).\n", g_payloads.size());
    {   // New 4 real PC fix: the sealed copies come from this setup's own files (install.cmd step 10 reads SK_SEAL_SRC)
        wstring seal = work + L"\\seal";
        if (stageSealed(seal)) SetEnvironmentVariableW(L"SK_SEAL_SRC", seal.c_str());
        else wprintf(L"  ! the clean copies for self-repair could not be prepared - SnapKit seals the installed files instead.\n");
    }

    // ---- 2. restore system ------------------------------------------------------------
    wstring wim, sdi;
    bool given = false;
    if (exists(here + L"\\boot.wim") && exists(here + L"\\boot.sdi")) {
        // sec fix 2: used only when an administrator owns both files; they are copied into the private folder first
        wstring why;
        if (copyTrusted(here + L"\\boot.wim", work + L"\\boot.wim", why) && copyTrusted(here + L"\\boot.sdi", work + L"\\boot.sdi", why)) {
            wprintf(L"\n[2/4] Using boot.wim + boot.sdi found next to SnapKitSetup.exe (owned by an administrator).\n");
            {   uint8_t hw[32], hs[32];   // sec fix 23 (L7): show which files were taken, so the admin can compare them
                if (fileSha(work + L"\\boot.wim", hw) && fileSha(work + L"\\boot.sdi", hs))
                {   wprintf(L"      boot.wim SHA-256 %hs\n      boot.sdi SHA-256 %hs\n", hexA(hw, 32).c_str(), hexA(hs, 32).c_str());
                    sayEnAr(L"      Compare these SHA-256 values with the files you prepared.", L"      قارن قيم SHA-256 هذه بالملفات التي جهّزتها."); } }   // sec fix 27
            wim = work + L"\\boot.wim"; sdi = work + L"\\boot.sdi"; given = true;
        } else {
            wprintf(L"\n  ! boot.wim / boot.sdi next to SnapKitSetup.exe NOT used: %ls.\n", why.c_str());
            sayEnAr(L"    Building the restore system from this PC instead.", L"  ! لم يُستخدم boot.wim / boot.sdi الموجودان بجوار SnapKitSetup.exe (يجب أن يملكهما مسؤول النظام). يُبنى نظام الاستعادة من هذا الجهاز بدلاً منهما.");   // sec fix 27
            DeleteFileW((work + L"\\boot.wim").c_str()); DeleteFileW((work + L"\\boot.sdi").c_str());
        }
    }
    if (!given && !buildFromWinRE(work, exeName, wim, sdi)) { pauseI(); return finish(3); }
    if (given) injectPcKey(work, wim, work + L"\\" + exeName);   // sec fix 3: this PC's key into the ready-made image

    // ---- 3. install -------------------------------------------------------------------
    wprintf(L"\n[3/4] Installing (partition, boot menu, first snapshot - this can take a while)...\n");
    if (!given && !g_imgMarker.empty()) {   // sec fix 9: version note next to boot.wim, so /update sees the image is current
        uint8_t ws[32];
        if (fileSha(wim, ws) && writeText(work + L"\\snapkit-image.txt", g_imgMarker + "wim=" + hexA(ws, 32) + "\r\n"))
            SetEnvironmentVariableW(L"SK_IMGMARK", (work + L"\\snapkit-image.txt").c_str());
    }
    SetEnvironmentVariableW(L"SK_WIM", wim.c_str());
    SetEnvironmentVariableW(L"SK_SDI", sdi.c_str());
    if (!recheck(g_payloads, L"before install.cmd")) { pauseI(); return finish(2); }   // sec fix 2: nothing changed since unpacking
    DWORD rc = run(L"\"" + g_sys + L"\\cmd.exe\" /c \"\"" + work + L"\\install.cmd\" " + drive + L" " + gb + L" \"" + protect + L"\" \"" + ext + L"\" " + mode + L"\"");
    // vss writers fix (2026-12-23, real Win10 32-bit VM): exit 5 = installed, first snapshot not taken. The old message blamed
    // "store too small" for every failure (the real one was 0x80042318, VSS writers not answering) and setup stopped here, so
    // the daily task and the shortcuts were never made. Now: the real reason (EN + AR), and setup finishes every step.
    bool firstFailed = rc == 5;
    if (firstFailed) firstSnapshotReason();
    else if (rc == 7) {   // reinstall fix: MBR disk with 4 primary partitions and no SnapKit store - nothing was changed
        sayEnAr(L"\n  ! There is no room on this disk for the hidden SnapKit partition: it already has 4 main partitions, the most this\n"
                L"    kind of disk can have. Nothing was changed on your PC. Run SnapKit Setup again and choose \"Another drive\"\n"
                L"    (a second internal disk or a USB hard disk) for the snapshots.",
                L"  ! لا توجد مساحة على هذا القرص لقسم SnapKit المخفي: فيه 4 أقسام رئيسية بالفعل، وهو الحد الأقصى لهذا النوع من الأقراص.\n"
                L"    لم يتغير شيء على جهازك. شغّل إعداد SnapKit مرة أخرى واختر \"قرص آخر\" (قرص داخلي ثانٍ أو قرص USB خارجي) لحفظ اللقطات.");
        pauseI(); return finish(4);
    }
    else if (rc != 0) { wprintf(L"\n  ! install.cmd stopped with code %lu.\n", rc); pauseI(); return finish(4); }

    // ---- 4. extras --------------------------------------------------------------------
    wprintf(L"\n[4/4] Finishing...\n");
    wstring pf = L"\"" + g_sys + L"\\cmd.exe\" /c \"\"";
    wchar_t pfd[MAX_PATH]; ExpandEnvironmentStringsW(g_os64 ? L"%ProgramW6432%" : L"%ProgramFiles%", pfd, MAX_PATH);
    wstring skdir = pfd; if (skdir.find(L'%') != wstring::npos) { ExpandEnvironmentStringsW(L"%ProgramFiles%", pfd, MAX_PATH); skdir = pfd; }
    skdir += L"\\SnapKit";
    if (_wcsicmp(daily.c_str(), L"N") != 0) run(pf + skdir + L"\\schedule-daily.cmd\" " + daily + L"\"");
    makeShortcuts(skdir);   // gui pass 2: "SnapKit" in the Start menu and on the desktop
    wprintf(L"  Shortcut \"SnapKit\" added to the Start menu and the desktop.\n");
    // sec fix 7 (H5): no certificate is trusted any more (install.cmd already removed the old one with "snapkit cert-clean")
    // 0.7: optional activation (the 15-day trial already started in install.cmd; it never restarts on a reinstall)
    {
        wstring key = g_silent ? (g_cfg.count(L"licensekey") ? g_cfg[L"licensekey"] : L"")
                               : ask(L"Activation key (paste it, or press Enter to use the 15-day trial; later: SnapKit -> Activate SnapKit)", L"");
        if (!trimW(key).empty()) {
            DWORD lrc = run(L"\"" + skdir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe") + L"\" license activate \"" + trimW(key) + L"\"");
            if (lrc) wprintf(L"  ! The activation key was not accepted (code %lu). SnapKit runs as a 15-day trial; activate later in SnapKit.\n", lrc);
        } else wprintf(L"  15-day trial. Activate any time: open SnapKit and press \"Activate SnapKit\".\n");
    }
    // extra stores fix (2026-12-24): a SnapKit store partition of an earlier install that SnapKit does not use. No snapshots in
    // it -> ask (window, EN + AR, default No; deploy config RemoveUnusedStore=yes); with snapshots -> only listed, never deleted.
    {
        wstring eng = L"\"" + skdir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe") + L"\"", lo;
        run(eng + L" store-part list --tsv", &lo, false);
        int unused = 0, extra = 0;
        for (size_t p0 = 0; p0 < lo.size();) { size_t e = lo.find(L'\n', p0); if (e == wstring::npos) e = lo.size(); wstring l = lo.substr(p0, e - p0); p0 = e + 1;
            while (!l.empty() && (l.back() == L'\r' || l.back() == L' ')) l.pop_back();
            if (l.size() > 7 && l.compare(l.size() - 7, 7, L"\tunused") == 0) ++unused; else if (l.size() > 6 && l.compare(l.size() - 6, 6, L"\textra") == 0) ++extra; }
        if (extra) sayEnAr(L"  Note: another SnapKit store partition with snapshots was found - it is kept and listed in SnapKit (Stores & disks).",
                           L"  ملاحظة: تم العثور على قسم مخزن SnapKit آخر يحتوي على لقطات - يُحتفظ به ويظهر في SnapKit (المخازن والأقراص).");
        if (unused) {
            sayEnAr(L"  Found an unused SnapKit partition from an earlier install (no snapshots).", L"  تم العثور على قسم SnapKit غير مستخدم من تثبيت سابق (بلا لقطات).");
            bool yes = false;
            if (g_cfg.count(L"removeunusedstore")) yes = lowerW(g_cfg[L"removeunusedstore"]) == L"yes";
            else if (g_wizard || (!g_silent && GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_CHAR)) {
                const wchar_t* q = L"Remove the unused SnapKit partition and give the space back to C:?\n(It holds no snapshots. The partition SnapKit uses and your snapshots are not touched.)\n\n"
                                   L"هل تريد حذف قسم SnapKit غير المستخدم وإرجاع المساحة إلى C:؟\n(لا يحتوي على لقطات. لن يُمس القسم الذي يستخدمه SnapKit ولا لقطاتك.)";
                yes = MessageBoxW(nullptr, q, L"SnapKit Setup", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST) == IDYES;
            }
            if (yes) { DWORD urc = run(eng + L" store-part remove-unused --yes"); if (urc) wprintf(L"  ! the unused partition could not be removed (code %lu) - SnapKit -> Stores & disks can try again.\n", urc); }
            else sayEnAr(L"  Kept. To remove it later: SnapKit -> Stores & disks -> SnapKit partitions.", L"  تم الاحتفاظ به. لحذفه لاحقاً: SnapKit -> المخازن والأقراص -> أقسام SnapKit.");
        }
    }

    {   // New 4 real PC fix: one last program-file check with the engine from the private folder - a file a virus changed
        // after it was sealed is put back now, a missing sealed copy is made again (only from an original), the folder is
        // locked again. Shown only when something was found.
        wstring o, weng = work + L"\\" + exeName;
        DWORD prc = run(L"\"" + (exists(weng) ? weng : skdir + L"\\" + exeName) + L"\" progfiles check --repair --dir \"" + skdir + L"\"", &o, false);
        if (prc != 0) wprintf(L"%ls", o.c_str());
    }
    cleanupWork();   // sec fix 2: the whole private folder goes (finish() does this too after any failure)
    if (firstFailed) {
        sayEnAr(L"\n  SnapKit is installed and works, but has no snapshot yet. Open SnapKit and press \"Take snapshot now\".\n"
                L"  The daily snapshot still runs at the time you chose. (Setup exit code 5.)",
                L"  تم تثبيت SnapKit ويعمل، لكن لا توجد لقطة بعد. افتح SnapKit واضغط \"التقاط لقطة الآن\". ستعمل اللقطة اليومية في الوقت الذي اخترته.");
    }

    wprintf(L"\n==============================================\n"
            L" SnapKit is installed.\n"
            L"  - Snapshot now :  %ls\\snapshot-now.cmd\n"
            L"  - Restore      :  restart, choose \"SnapKit Restore\" in the boot menu\n"
            L"  - Rescue USB   :  %ls\\make-rescue-usb.cmd  (for a failed hard disk)\n"
            L"  - Uninstall    :  %ls\\uninstall.cmd (as administrator)\n"
            L"----------------------------------------------\n"
            L"  SnapKit - Developed by Anis Ansari\n"
            L"  Contact: anis.ansari1991@gmail.com\n"
            L"==============================================\n", skdir.c_str(), skdir.c_str(), skdir.c_str());
    pauseI();
    return finish(firstFailed ? 5 : 0);
}
