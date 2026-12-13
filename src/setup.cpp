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
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include "setup_res.h"

using std::wstring;

static wstring g_sys;      // native System32 (Sysnative when running 32-bit on 64-bit Windows)
static wstring g_win;      // %WINDIR%
static bool    g_os64 = false;

static wstring dirOf(const wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == wstring::npos ? L"." : p.substr(0, i); }
static bool exists(const wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

static wstring ask(const wchar_t* prompt, const wchar_t* def) {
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
        if (echo) { fwrite(b, 1, n, stdout); fflush(stdout); }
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
    bool good = extractRes(exeName == L"snapkit64.exe" ? IDR_SNAPKIT64 : IDR_SNAPKIT32, s32 + L"\\snapkit.exe")
             && extractRes(IDR_RESTOREMENU, s32 + L"\\restore-menu.cmd");
    std::string ini = "[LaunchApps]\r\n";
    if (exists(s32 + L"\\wpeinit.exe")) ini += "%SYSTEMROOT%\\System32\\wpeinit.exe\r\n";
    ini += "%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\restore-menu.cmd\r\n";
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

int wmain() {
    SetConsoleTitleW(L"SnapKit Setup");
    wprintf(L"==============================================\n"
            L"   SnapKit Setup 0.3  -  snapshot & restore\n"
            L"==============================================\n\n");
    if (!isAdmin()) { wprintf(L"Please right-click SnapKitSetup.exe and choose 'Run as administrator'.\n"); system("pause"); return 1; }

    wchar_t wd[MAX_PATH]; GetWindowsDirectoryW(wd, MAX_PATH); g_win = wd;
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    g_os64 = si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64;
    BOOL wow = FALSE; IsWow64Process(GetCurrentProcess(), &wow);
    g_sys = g_win + (wow ? L"\\Sysnative" : L"\\System32");
    if (si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64 && si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_INTEL) {
        wprintf(L"This processor type is not supported (only x86 / x64).\n"); system("pause"); return 1;
    }
    wstring exeName = g_os64 ? L"snapkit64.exe" : L"snapkit32.exe";
    wprintf(L"Windows: %ls-bit\n\n", g_os64 ? L"64" : L"32");

    wchar_t self[MAX_PATH]; GetModuleFileNameW(nullptr, self, MAX_PATH);
    wstring here = dirOf(self);

    // ---- questions --------------------------------------------------------------------
    wstring drive = ask(L"Drive to protect and take space from", L"C");
    if (drive.size() >= 1) drive = drive.substr(0, 1);
    ULARGE_INTEGER fr{}, tot{};
    GetDiskFreeSpaceExW((drive + L":\\").c_str(), &fr, &tot, nullptr);
    wprintf(L"  %ls: has %llu GB free of %llu GB.\n", drive.c_str(), fr.QuadPart >> 30, tot.QuadPart >> 30);
    uint64_t usedGB = (tot.QuadPart - fr.QuadPart + (1ull << 30) - 1) >> 30, freeGB = fr.QuadPart >> 30;
    uint64_t minGB = usedGB * 3 / 4 + 2;              // compressed snapshot (~70% of used) + restore system (~1 GB)
    uint64_t sugGB = usedGB + 2;                       // room for 1-2 snapshots
    if (sugGB + 5 > freeGB) sugGB = minGB;
    wchar_t sug[32]; swprintf(sug, 32, L"%llu", (unsigned long long)sugGB);
    wstring gb;
    for (;;) {
        gb = ask(L"GB for the hidden SnapKit store", sug);
        uint64_t g = (uint64_t)_wtoi64(gb.c_str());
        if (g < minGB)          { wprintf(L"  ! too small: %ls: uses %llu GB, so the store needs at least %llu GB.\n", drive.c_str(), (unsigned long long)usedGB, (unsigned long long)minGB); continue; }
        if (g + 3 > freeGB)     { wprintf(L"  ! %ls: has only %llu GB free (3 GB must stay free).\n", drive.c_str(), (unsigned long long)freeGB); if (minGB + 3 > freeGB) { wprintf(L"  Free up space on %ls: first.\n", drive.c_str()); system("pause"); return 1; } continue; }
        break;
    }
    wstring daily = ask(L"Daily automatic snapshot time (HH:MM, or N for none)", L"13:00");
    wprintf(L"\nThis will shrink %ls: by %ls GB, create a hidden partition and add\n"
            L"\"SnapKit Restore\" to the boot menu. Make a backup and suspend BitLocker first.\n", drive.c_str(), gb.c_str());
    if (_wcsicmp(ask(L"Type YES to continue", L"no").c_str(), L"YES") != 0) { wprintf(L"Cancelled.\n"); system("pause"); return 0; }

    // ---- 1. unpack --------------------------------------------------------------------
    wstring work = drive + L":\\SnapKitSetup.tmp";   // NTFS folder on the local drive (DISM needs it)
    CreateDirectoryW(work.c_str(), nullptr);
    wprintf(L"\n[1/4] Unpacking files...\n");
    struct { int id; const wchar_t* name; } files[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe"}, {IDR_SNAPKIT64, L"snapkit64.exe"}, {IDR_INSTALL, L"install.cmd"},
        {IDR_SNAPNOW, L"snapshot-now.cmd"}, {IDR_DAILY, L"schedule-daily.cmd"}, {IDR_UNINSTALL, L"uninstall.cmd"},
        {IDR_TRUST, L"trust-cert.cmd"}, {IDR_CER, L"SnapKit.cer"}, {IDR_RESTOREMENU, L"restore-menu.cmd"} };
    for (auto& f : files) if (!extractRes(f.id, work + L"\\" + f.name)) { wprintf(L"  ! could not unpack %ls\n", f.name); system("pause"); return 2; }

    // ---- 2. restore system ------------------------------------------------------------
    wstring wim, sdi;
    if (exists(here + L"\\boot.wim") && exists(here + L"\\boot.sdi")) {
        wprintf(L"\n[2/4] Using boot.wim + boot.sdi found next to SnapKitSetup.exe.\n");
        wim = here + L"\\boot.wim"; sdi = here + L"\\boot.sdi";
    } else if (!buildFromWinRE(work, exeName, wim, sdi)) { system("pause"); return 3; }

    // ---- 3. install -------------------------------------------------------------------
    wprintf(L"\n[3/4] Installing (partition, boot menu, first snapshot - this can take a while)...\n");
    SetEnvironmentVariableW(L"SK_WIM", wim.c_str());
    SetEnvironmentVariableW(L"SK_SDI", sdi.c_str());
    DWORD rc = run(L"\"" + g_sys + L"\\cmd.exe\" /c \"\"" + work + L"\\install.cmd\" " + drive + L" " + gb + L"\"");
    if (rc == 5) { wprintf(L"\n  ! Installed, but the first snapshot failed (store too small?). Run uninstall.cmd and install again with a bigger store.\n"); system("pause"); return 5; }
    if (rc != 0) { wprintf(L"\n  ! install.cmd stopped with code %lu.\n", rc); system("pause"); return 4; }

    // ---- 4. extras --------------------------------------------------------------------
    wprintf(L"\n[4/4] Finishing...\n");
    wstring pf = L"\"" + g_sys + L"\\cmd.exe\" /c \"\"";
    wchar_t pfd[MAX_PATH]; ExpandEnvironmentStringsW(g_os64 ? L"%ProgramW6432%" : L"%ProgramFiles%", pfd, MAX_PATH);
    wstring skdir = pfd; if (skdir.find(L'%') != wstring::npos) { ExpandEnvironmentStringsW(L"%ProgramFiles%", pfd, MAX_PATH); skdir = pfd; }
    skdir += L"\\SnapKit";
    if (_wcsicmp(daily.c_str(), L"N") != 0) run(pf + skdir + L"\\schedule-daily.cmd\" " + daily + L"\"");
    run(pf + skdir + L"\\trust-cert.cmd\"\"", nullptr, false);

    // clean temp files (keep nothing big behind)
    for (auto& f : files) DeleteFileW((work + L"\\" + f.name).c_str());
    DeleteFileW((work + L"\\boot.wim").c_str()); DeleteFileW((work + L"\\boot.sdi").c_str());
    RemoveDirectoryW(work.c_str());

    wprintf(L"\n==============================================\n"
            L" SnapKit is installed.\n"
            L"  - Snapshot now :  %ls\\snapshot-now.cmd\n"
            L"  - Restore      :  restart, choose \"SnapKit Restore\" in the boot menu\n"
            L"  - Uninstall    :  %ls\\uninstall.cmd (as administrator)\n"
            L"==============================================\n", skdir.c_str(), skdir.c_str());
    system("pause");
    return 0;
}
