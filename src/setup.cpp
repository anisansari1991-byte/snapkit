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
//   4. Optionally schedules a daily snapshot and trusts the SnapKit certificate.
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <cstdarg>
#include <cstdlib>
#include <cwctype>
#include "setup_res.h"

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
static void pauseI() { if (!g_silent) system("pause"); }
static int finish(int code) {
    if (g_silent || g_dry) wprintf(L"SnapKit Setup finished with exit code %d.\n", code);
    if (g_logf) { fclose(g_logf); g_logf = nullptr; }
    return code;
}
static int cfgFail() { wprintf(L"  ! Setup stopped: fix the deploy config and run it again (exit code 10).\n"); return finish(10); }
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
    static const wchar_t* known[] = { L"protect", L"store", L"storegb", L"dailytime", L"licensekey" };
    size_t pos = 0; int lineNo = 0;
    while (pos <= text.size()) {
        size_t e = text.find(L'\n', pos); if (e == wstring::npos) e = text.size();
        wstring line = trimW(text.substr(pos, e - pos)); pos = e + 1; lineNo++;
        if (line.empty() || line[0] == L';' || line[0] == L'#' || line[0] == L'[') { if (e == text.size()) break; continue; }
        size_t eq = line.find(L'=');
        if (eq == wstring::npos) { err = L"line " + std::to_wstring(lineNo) + L" is not key=value: " + line; return false; }
        wstring k = lowerW(trimW(line.substr(0, eq))), v = trimW(line.substr(eq + 1));
        bool ok = false; for (auto kk : known) if (k == kk) ok = true;
        if (!ok) { err = L"unknown setting on line " + std::to_wstring(lineNo) + L": " + k + L" (known: Protect, Store, StoreGB, DailyTime, LicenseKey)"; return false; }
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
    "; A file named snapkit-deploy.ini next to SnapKitSetup.exe is used automatically with /silent.\r\n"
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
static DWORD run(const wstring& cmdline, wstring* out = nullptr, bool echo = true) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    CreatePipe(&rd, &wr, &sa, 0);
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

static bool extractRes(int id, const wstring& path) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(nullptr, r); DWORD sz = SizeofResource(nullptr, r);
    const void* p = LockResource(g);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0; BOOL ok = WriteFile(h, p, sz, &w, nullptr); CloseHandle(h);
    return ok && w == sz;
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

// ---- Build boot.wim from the PC's own WinRE --------------------------------------------
static bool findWinRE(wstring& wimOut, bool& reDisabledByUs) {
    reDisabledByUs = false;
    wstring local = g_sys + L"\\Recovery\\Winre.wim";
    if (exists(local)) { wimOut = local; return true; }
    wprintf(L"  Windows Recovery is enabled; temporarily disabling it to copy its image...\n");
    wstring out;
    run(L"\"" + g_sys + L"\\reagentc.exe\" /disable", &out, false);
    if (exists(local)) { wimOut = local; reDisabledByUs = true; return true; }
    return false;
}

static bool buildFromWinRE(const wstring& work, const wstring& exeName, wstring& wimOut, wstring& sdiOut) {
    wprintf(L"\n[2/4] Building the SnapKit Restore system from this PC's Windows Recovery image...\n");
    wstring src; bool reOff = false;
    if (!findWinRE(src, reOff)) {
        wprintf(L"  ! winre.wim not found on this PC (some OEM installs remove it).\n"
                L"    Put an ADK-built boot.wim + boot.sdi next to SnapKitSetup.exe and run it again.\n");
        return false;
    }
    wimOut = work + L"\\boot.wim";
    BOOL ok = CopyFileW(src.c_str(), wimOut.c_str(), FALSE);
    if (reOff) {   // give Windows its recovery back immediately
        wstring o; run(L"\"" + g_sys + L"\\reagentc.exe\" /enable", &o, false);
        wprintf(L"  Windows Recovery re-enabled.\n");
    }
    if (!ok) { wprintf(L"  ! copy of winre.wim failed (error %lu)\n", GetLastError()); return false; }
    SetFileAttributesW(wimOut.c_str(), FILE_ATTRIBUTE_NORMAL);

    wstring mnt = work + L"\\mount";
    CreateDirectoryW(mnt.c_str(), nullptr);
    wstring dism = L"\"" + g_sys + L"\\dism.exe\"";
    wprintf(L"  Mounting image (takes a minute)...\n");
    if (run(dism + L" /Mount-Wim /WimFile:\"" + wimOut + L"\" /Index:1 /MountDir:\"" + mnt + L"\"") != 0) {
        wprintf(L"  ! DISM mount failed.\n"); return false;
    }
    wstring s32 = mnt + L"\\Windows\\System32";
    bool x64 = exeName == L"snapkit64.exe";
    bool good = extractRes(x64 ? IDR_SNAPKIT64 : IDR_SNAPKIT32, s32 + L"\\snapkit.exe")
             && extractRes(IDR_RESTOREMENU, s32 + L"\\restore-menu.cmd")
             && extractRes(IDR_RESCUE, s32 + L"\\rescue.cmd")
             // 0.6: simple picture screen (skboot.exe) started by restore-start.cmd; the text menu stays as the fallback
             && extractRes(x64 ? IDR_SKBOOT64 : IDR_SKBOOT32, s32 + L"\\skboot.exe")
             && extractRes(IDR_RESTSTART, s32 + L"\\restore-start.cmd");
    // fonts with Arabic letters from this PC's own Windows, so Arabic never shows as boxes in the restore screen
    // (WinRE images often carry only Latin fonts); skboot loads them privately from System32\SnapKitFonts
    int fonts = 0;
    if (good) {
        wstring fd = s32 + L"\\SnapKitFonts"; CreateDirectoryW(fd.c_str(), nullptr);
        const wchar_t* ff[] = { L"segoeui.ttf", L"segoeuib.ttf", L"tahoma.ttf", L"tahomabd.ttf", L"arial.ttf" };
        for (auto f : ff) if (exists(g_win + L"\\Fonts\\" + f) && CopyFileW((g_win + L"\\Fonts\\" + f).c_str(), (fd + L"\\" + f).c_str(), FALSE)) ++fonts;
        wprintf(L"  Restore screen: picture screen + text menu fallback, %d font file(s) for Arabic.\n", fonts);
    }
    std::string ini = "[LaunchApps]\r\n";
    if (exists(s32 + L"\\wpeinit.exe")) ini += "%SYSTEMROOT%\\System32\\wpeinit.exe\r\n";
    ini += "%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\restore-start.cmd\r\n";
    good = good && writeText(s32 + L"\\winpeshl.ini", ini);
    wprintf(L"  Saving image...\n");
    DWORD rc = run(dism + L" /Unmount-Wim /MountDir:\"" + mnt + L"\" " + (good ? L"/Commit" : L"/Discard"));
    RemoveDirectoryW(mnt.c_str());
    if (!good || rc != 0) { wprintf(L"  ! could not finish the restore image.\n"); return false; }

    const wchar_t* sdiCands[] = { L"\\Boot\\DVD\\PCAT\\boot.sdi", L"\\Boot\\DVD\\EFI\\boot.sdi", L"\\Boot\\PCAT\\boot.sdi" };
    for (auto c : sdiCands) if (exists(g_win + c)) { sdiOut = work + L"\\boot.sdi"; CopyFileW((g_win + c).c_str(), sdiOut.c_str(), FALSE); break; }
    if (sdiOut.empty()) { wprintf(L"  ! boot.sdi not found in %ls\\Boot\n", g_win.c_str()); return false; }
    wprintf(L"  Restore system ready.\n");
    return true;
}

// ---- 0.7 F2: /update [/dir <folder>] - replaces ONLY the program files of an existing installation (engine, window app,
// scripts). Started by "snapkit update install" after the download was checked against the signed manifest (size + SHA-256).
// Partition, boot entry, settings, licence and snapshots are not touched. Each old file is first renamed to <name>.old
// (Windows allows renaming a running program), the new one put in place; on any failure every file is put back.
// Exit codes: 0 updated, 11 SnapKit not installed in that folder, 12 a file could not be replaced (everything rolled back).
static const wchar_t* SETUP_VER = L"0.7";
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
    Sleep(1500);   // let the engine that started this update exit
    struct F { int id; const wchar_t* name; bool always; } files[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe", true}, {IDR_SNAPKIT64, L"snapkit64.exe", true}, {IDR_GUI, L"SnapKit.exe", true},
        {IDR_SNAPNOW, L"snapshot-now.cmd", false}, {IDR_DAILY, L"schedule-daily.cmd", false}, {IDR_UNINSTALL, L"uninstall.cmd", false},
        {IDR_TRUST, L"trust-cert.cmd", false}, {IDR_MAKEUSB, L"make-rescue-usb.cmd", false}, {IDR_CER, L"SnapKit.cer", false} };
    std::vector<wstring> done;   // names whose old copy is now <name>.old
    bool ok = true;
    for (auto& f : files) {
        wstring cur = dir + L"\\" + f.name, nw = cur + L".new", old = cur + L".old";
        if (!f.always && !exists(cur)) continue;
        if (!extractRes(f.id, nw)) { wprintf(L"  ! could not unpack %ls\n", f.name); ok = false; break; }
        DeleteFileW(old.c_str());
        bool had = exists(cur), moved = false;
        for (int t = 0; t < 20 && had && !moved; ++t) { moved = MoveFileExW(cur.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING) != 0; if (!moved) Sleep(500); }
        if (had && !moved) { wprintf(L"  ! %ls is in use and could not be replaced (error %lu)\n", f.name, GetLastError()); DeleteFileW(nw.c_str()); ok = false; break; }
        if (!MoveFileExW(nw.c_str(), cur.c_str(), MOVEFILE_REPLACE_EXISTING)) { wprintf(L"  ! could not put the new %ls in place\n", f.name); if (moved) MoveFileExW(old.c_str(), cur.c_str(), MOVEFILE_REPLACE_EXISTING); ok = false; break; }
        done.push_back(f.name);
        wprintf(L"  updated %ls\n", f.name);
    }
    if (!ok) {
        for (auto& n : done) { wstring cur = dir + L"\\" + n; MoveFileExW((cur + L".old").c_str(), cur.c_str(), MOVEFILE_REPLACE_EXISTING); }
        wprintf(L"  ! Update stopped - the previous SnapKit files were put back. Nothing else was changed.\n");
        return 12;
    }
    for (auto& n : done) {   // old copies: delete now, or at the next restart when still running
        wstring old = dir + L"\\" + n + L".old";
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
    wprintf(L"SnapKit is updated to %ls (%zu files). Snapshots, settings and the licence were not touched.\n"
            L"SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com\n", SETUP_VER, done.size());
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleTitleW(L"SnapKit Setup");
    // ---- 0.6 switches: /silent /config <file> /log <file> /dryrun /makeconfig <file> /help ----
    wstring cfgPath, logPath, makeCfg, buildImg, updDir; bool help = false, update = false;
    for (int i = 1; i < argc; i++) {
        wstring a = lowerW(argv[i]);
        if (!a.empty() && a[0] == L'-') a[0] = L'/';
        if (a == L"/silent" || a == L"/s" || a == L"/q" || a == L"/quiet") g_silent = true;
        else if (a == L"/dryrun") g_dry = true;
        else if (a == L"/config" && i + 1 < argc) cfgPath = argv[++i];
        else if (a == L"/log" && i + 1 < argc) logPath = argv[++i];
        else if (a == L"/makeconfig" && i + 1 < argc) makeCfg = argv[++i];
        else if (a == L"/buildimage" && i + 1 < argc) buildImg = argv[++i];
        else if (a == L"/update") { update = true; g_silent = true; }
        else if (a == L"/dir" && i + 1 < argc) updDir = argv[++i];
        else if (a == L"/help" || a == L"/?" || a == L"/h") help = true;
        else { fwprintf(stdout, L"Unknown option: %ls  (SnapKitSetup.exe /help)\n", argv[i]); return 10; }
    }
    if (!logPath.empty()) {
        g_logf = _wfopen(logPath.c_str(), L"wb");
        if (!g_logf) { fwprintf(stdout, L"Cannot write the log file %ls\n", logPath.c_str()); return 10; }
    }
    wprintf(L"==============================================\n"
            L"   SnapKit Setup 0.7  -  snapshot & restore\n"
            L"   Developed by Anis Ansari\n"
            L"   Contact: anis.ansari1991@gmail.com\n"
            L"==============================================\n\n");
    if (help) {
        wprintf(L"Usage:\n"
                L"  SnapKitSetup.exe                         interactive setup (asks questions)\n"
                L"  SnapKitSetup.exe /silent [/config file.ini] [/log file.txt] [/dryrun]\n"
                L"      silent install / mass deploy: no questions, answers from the config file\n"
                L"      (snapkit-deploy.ini next to the exe is used automatically), defaults otherwise\n"
                L"  SnapKitSetup.exe /makeconfig file.ini    write a commented example config\n"
                L"  SnapKitSetup.exe /update [/dir folder] [/log file]   replace only the program files of an\n"
                L"      existing SnapKit (used by automatic updates; snapshots, settings, licence untouched)\n"
                L"  SnapKitSetup.exe /buildimage <folder>    only build the restore system (boot.wim + boot.sdi) from this PC's\n"
                L"      Windows Recovery image into <folder> (nothing is installed)\n"
                L"  /dryrun  check the config and show what would be done, change nothing\n"
                L"Exit codes: 0 ok, 1 not administrator, 2-4 install step failed, 5 first snapshot failed, 10 config error\n");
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
        if (cfgPath.empty() && exists(autoCfg)) cfgPath = autoCfg;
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
    if (si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64 && si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_INTEL) {
        wprintf(L"This processor type is not supported (only x86 / x64).\n"); pauseI(); return finish(1);
    }
    wstring exeName = g_os64 ? L"snapkit64.exe" : L"snapkit32.exe";
    wprintf(L"Windows: %ls-bit\n\n", g_os64 ? L"64" : L"32");

    wchar_t self[MAX_PATH]; GetModuleFileNameW(nullptr, self, MAX_PATH);
    wstring here = dirOf(self);
    if (!buildImg.empty()) {   // 0.6: restore image only (tests, spare Rescue USB images)
        CreateDirectoryW(buildImg.c_str(), nullptr);
        wstring wim, sdi;
        if (!buildFromWinRE(buildImg, exeName, wim, sdi)) return finish(3);
        wprintf(L"Restore system built: %ls  %ls\n", wim.c_str(), sdi.c_str());
        return finish(0);
    }
    if (update) return finish(doUpdate(updDir));   // 0.7 F2: automatic update - program files only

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
        if (5 > freeGB) { wprintf(L"  ! %ls: needs at least 5 GB free.\n", drive.c_str()); pauseI(); return finish(1); }
    } else {
        uint64_t sugGB = usedGB + 2;                  // room for 1-2 snapshots
        if (sugGB + 5 > freeGB) sugGB = minGB;
        wchar_t sug[32]; swprintf(sug, 32, L"%llu", (unsigned long long)sugGB);
        for (;;) {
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
    wprintf(L"\nProtect: %ls   Snapshots on: %ls%ls\n"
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
    wstring work = drive + L":\\SnapKitSetup.tmp";   // NTFS folder on the local drive (DISM needs it)
    CreateDirectoryW(work.c_str(), nullptr);
    wprintf(L"\n[1/4] Unpacking files...\n");
    struct { int id; const wchar_t* name; } files[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe"}, {IDR_SNAPKIT64, L"snapkit64.exe"}, {IDR_INSTALL, L"install.cmd"},
        {IDR_SNAPNOW, L"snapshot-now.cmd"}, {IDR_DAILY, L"schedule-daily.cmd"}, {IDR_UNINSTALL, L"uninstall.cmd"},
        {IDR_TRUST, L"trust-cert.cmd"}, {IDR_CER, L"SnapKit.cer"}, {IDR_RESTOREMENU, L"restore-menu.cmd"},
        {IDR_RESCUE, L"rescue.cmd"}, {IDR_MAKEUSB, L"make-rescue-usb.cmd"}, {IDR_GUI, L"SnapKit.exe"} };
    for (auto& f : files) if (!extractRes(f.id, work + L"\\" + f.name)) { wprintf(L"  ! could not unpack %ls\n", f.name); pauseI(); return finish(2); }

    // ---- 2. restore system ------------------------------------------------------------
    wstring wim, sdi;
    if (exists(here + L"\\boot.wim") && exists(here + L"\\boot.sdi")) {
        wprintf(L"\n[2/4] Using boot.wim + boot.sdi found next to SnapKitSetup.exe.\n");
        wim = here + L"\\boot.wim"; sdi = here + L"\\boot.sdi";
    } else if (!buildFromWinRE(work, exeName, wim, sdi)) { pauseI(); return finish(3); }

    // ---- 3. install -------------------------------------------------------------------
    wprintf(L"\n[3/4] Installing (partition, boot menu, first snapshot - this can take a while)...\n");
    SetEnvironmentVariableW(L"SK_WIM", wim.c_str());
    SetEnvironmentVariableW(L"SK_SDI", sdi.c_str());
    DWORD rc = run(L"\"" + g_sys + L"\\cmd.exe\" /c \"\"" + work + L"\\install.cmd\" " + drive + L" " + gb + L" \"" + protect + L"\" \"" + ext + L"\" " + mode + L"\"");
    if (rc == 5) { wprintf(L"\n  ! Installed, but the first snapshot failed (store too small?). Run uninstall.cmd and install again with a bigger store.\n"); pauseI(); return finish(5); }
    if (rc != 0) { wprintf(L"\n  ! install.cmd stopped with code %lu.\n", rc); pauseI(); return finish(4); }

    // ---- 4. extras --------------------------------------------------------------------
    wprintf(L"\n[4/4] Finishing...\n");
    wstring pf = L"\"" + g_sys + L"\\cmd.exe\" /c \"\"";
    wchar_t pfd[MAX_PATH]; ExpandEnvironmentStringsW(g_os64 ? L"%ProgramW6432%" : L"%ProgramFiles%", pfd, MAX_PATH);
    wstring skdir = pfd; if (skdir.find(L'%') != wstring::npos) { ExpandEnvironmentStringsW(L"%ProgramFiles%", pfd, MAX_PATH); skdir = pfd; }
    skdir += L"\\SnapKit";
    if (_wcsicmp(daily.c_str(), L"N") != 0) run(pf + skdir + L"\\schedule-daily.cmd\" " + daily + L"\"");
    run(pf + skdir + L"\\trust-cert.cmd\"\"", nullptr, false);
    // 0.7: optional activation (the 15-day trial already started in install.cmd; it never restarts on a reinstall)
    {
        wstring key = g_silent ? (g_cfg.count(L"licensekey") ? g_cfg[L"licensekey"] : L"")
                               : ask(L"Activation key (paste it, or press Enter to use the 15-day trial; later: SnapKit -> Activate SnapKit)", L"");
        if (!trimW(key).empty()) {
            DWORD lrc = run(L"\"" + skdir + (g_os64 ? L"\\snapkit64.exe" : L"\\snapkit32.exe") + L"\" license activate \"" + trimW(key) + L"\"");
            if (lrc) wprintf(L"  ! The activation key was not accepted (code %lu). SnapKit runs as a 15-day trial; activate later in SnapKit.\n", lrc);
        } else wprintf(L"  15-day trial. Activate any time: open SnapKit and press \"Activate SnapKit\".\n");
    }

    // clean temp files (keep nothing big behind)
    for (auto& f : files) DeleteFileW((work + L"\\" + f.name).c_str());
    DeleteFileW((work + L"\\boot.wim").c_str()); DeleteFileW((work + L"\\boot.sdi").c_str());
    RemoveDirectoryW(work.c_str());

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
    return finish(0);
}
