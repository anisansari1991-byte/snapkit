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
    bool good = extractRes(exeName == L"snapkit64.exe" ? IDR_SNAPKIT64 : IDR_SNAPKIT32, s32 + L"\\snapkit.exe")
             && extractRes(IDR_RESTOREMENU, s32 + L"\\restore-menu.cmd")
             && extractRes(IDR_RESCUE, s32 + L"\\rescue.cmd");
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
            L"   SnapKit Setup 0.5b -  snapshot & restore\n"
            L"   Developed by Anis Ansari\n"
            L"   Contact: anis.ansari1991@gmail.com\n"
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
        wstring in = ask(L"Drives to protect (example: C  or  C,D)", L"C");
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
    if (twoDisks) {
        wprintf(L"\nYour drives are on two disks. Where should snapshots be kept?\n"
                L"  1 = cross-store (recommended): snapshots of %ls go to the hidden part of %ls:'s disk,\n"
                L"      snapshots of the drives on %ls:'s disk go to %ls - one dead disk never takes its own snapshots\n"
                L"  2 = all on one disk: hidden partition on %ls:\n"
                L"  3 = another drive: a third HDD or a USB hard disk\n",
                otherDrives.c_str(), drive.c_str(), drive.c_str(), otherDrives.substr(0, 2).c_str(), drive.c_str());
        where = ask(L"Choose 1, 2 or 3", L"1");
        if (where == L"1") mode = L"cross";
        where = where == L"3" ? L"2" : L"1";
    } else {
        wprintf(L"\nWhere should snapshots be kept?\n"
                L"  1 = hidden partition on %ls: (simple, always available)\n"
                L"  2 = another drive: second internal HDD or USB hard disk (safer if %ls:'s disk fails)\n", drive.c_str(), drive.c_str());
        where = ask(L"Choose 1 or 2", L"1");
    }
    wstring ext, gb;
    // compressed snapshots (~70% of used) + restore system (~1 GB); in cross-store mode the hidden part only holds the other disk's drives
    uint64_t minGB = (mode == L"cross" ? otherUsedGB : usedGB) * 3 / 4 + 2;
    if (mode == L"cross") usedGB = otherUsedGB;
    if (where == L"2") {
        for (;;) {
            ext = ask(L"Drive letter for snapshots (example: E)", L"");
            if (ext.empty()) continue;
            wchar_t c = (wchar_t)towupper(ext[0]); ext = wstring(1, c);
            wchar_t root[4] = { c, L':', L'\\', 0 };
            wchar_t fs[32] = {0};
            if (!GetVolumeInformationW(root, nullptr, 0, nullptr, nullptr, nullptr, fs, 32)) { wprintf(L"  ! drive %lc: not found.\n", c); continue; }
            if (protect.find(c) != wstring::npos) { wprintf(L"  ! %lc: is being protected - snapshots must go to a different drive.\n", c); continue; }
            if (_wcsnicmp(fs, L"FAT", 3) == 0) { wprintf(L"  ! %lc: is %ls (max 4 GB per file). Format it as NTFS first.\n", c, fs); continue; }
            uint64_t ef = 0; usedGBof(c, &ef);
            if (ef < usedGB * 3 / 4 + 1) wprintf(L"  ! warning: %lc: has %llu GB free, about %llu GB is needed for one snapshot.\n", c, (unsigned long long)ef, (unsigned long long)(usedGB * 3 / 4 + 1));
            if (GetDriveTypeW(root) == DRIVE_REMOVABLE) wprintf(L"  note: keep this USB drive connected when snapshots are taken.\n");
            break;
        }
        gb = L"2";                                    // only the restore system goes on the hidden partition
        if (5 > freeGB) { wprintf(L"  ! %ls: needs at least 5 GB free.\n", drive.c_str()); system("pause"); return 1; }
    } else {
        uint64_t sugGB = usedGB + 2;                  // room for 1-2 snapshots
        if (sugGB + 5 > freeGB) sugGB = minGB;
        wchar_t sug[32]; swprintf(sug, 32, L"%llu", (unsigned long long)sugGB);
        for (;;) {
            gb = ask(L"GB for the hidden SnapKit store", sug);
            uint64_t g = (uint64_t)_wtoi64(gb.c_str());
            if (g < minGB)          { wprintf(L"  ! too small: the protected drives use %llu GB, so the store needs at least %llu GB.\n", (unsigned long long)usedGB, (unsigned long long)minGB); continue; }
            if (g + 3 > freeGB)     { wprintf(L"  ! %ls: has only %llu GB free (3 GB must stay free).\n", drive.c_str(), (unsigned long long)freeGB); if (minGB + 3 > freeGB) { wprintf(L"  Free up space on %ls: first, or choose option 2.\n", drive.c_str()); system("pause"); return 1; } continue; }
            break;
        }
    }
    // daily automatic snapshot: the user picks the time (default 20:00, evening). The task skips the snapshot when nothing changed.
    wstring daily;
    for (;;) {
        daily = ask(L"Daily automatic snapshot time (HH:MM 24-hour, or N for none)", L"20:00");
        if (_wcsicmp(daily.c_str(), L"N") == 0) break;
        unsigned hh = 99, mm = 99; wchar_t extra = 0;
        if (swscanf(daily.c_str(), L"%u:%u%lc", &hh, &mm, &extra) == 2 && hh < 24 && mm < 60) {
            wchar_t b[8]; swprintf(b, 8, L"%02u:%02u", hh, mm); daily = b; break;
        }
        wprintf(L"  ! %ls is not a valid time. Use HH:MM, for example 20:00 or 07:30.\n", daily.c_str());
    }
    if (_wcsicmp(daily.c_str(), L"N") != 0) wprintf(L"  Daily snapshot at %ls (skipped automatically on days when nothing changed).\n", daily.c_str());
    wprintf(L"\nProtect: %ls   Snapshots on: %ls%ls\n"
            L"This will shrink %ls: by %ls GB, create a hidden partition and add\n"
            L"\"SnapKit Restore\" to the boot menu. Make a backup and suspend BitLocker first.\n",
            protect.c_str(), ext.empty() ? L"hidden partition" : (ext + L":").c_str(), mode == L"cross" ? (L" + " + otherDrives.substr(0, 2) + L" (cross-store)").c_str() : L"", drive.c_str(), gb.c_str());
    if (_wcsicmp(ask(L"Type YES to continue", L"no").c_str(), L"YES") != 0) { wprintf(L"Cancelled.\n"); system("pause"); return 0; }

    // ---- 1. unpack --------------------------------------------------------------------
    wstring work = drive + L":\\SnapKitSetup.tmp";   // NTFS folder on the local drive (DISM needs it)
    CreateDirectoryW(work.c_str(), nullptr);
    wprintf(L"\n[1/4] Unpacking files...\n");
    struct { int id; const wchar_t* name; } files[] = {
        {IDR_SNAPKIT32, L"snapkit32.exe"}, {IDR_SNAPKIT64, L"snapkit64.exe"}, {IDR_INSTALL, L"install.cmd"},
        {IDR_SNAPNOW, L"snapshot-now.cmd"}, {IDR_DAILY, L"schedule-daily.cmd"}, {IDR_UNINSTALL, L"uninstall.cmd"},
        {IDR_TRUST, L"trust-cert.cmd"}, {IDR_CER, L"SnapKit.cer"}, {IDR_RESTOREMENU, L"restore-menu.cmd"},
        {IDR_RESCUE, L"rescue.cmd"}, {IDR_MAKEUSB, L"make-rescue-usb.cmd"}, {IDR_GUI, L"SnapKit.exe"} };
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
    DWORD rc = run(L"\"" + g_sys + L"\\cmd.exe\" /c \"\"" + work + L"\\install.cmd\" " + drive + L" " + gb + L" \"" + protect + L"\" \"" + ext + L"\" " + mode + L"\"");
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
            L"  - Rescue USB   :  %ls\\make-rescue-usb.cmd  (for a failed hard disk)\n"
            L"  - Uninstall    :  %ls\\uninstall.cmd (as administrator)\n"
            L"----------------------------------------------\n"
            L"  SnapKit - Developed by Anis Ansari\n"
            L"  Contact: anis.ansari1991@gmail.com\n"
            L"==============================================\n", skdir.c_str(), skdir.c_str(), skdir.c_str());
    system("pause");
    return 0;
}
