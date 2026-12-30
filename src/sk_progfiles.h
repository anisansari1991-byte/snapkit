// SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
// ---- self-repair of the program files (2026-12-24, approved by Anis)
// Real Win10 32-bit test PC: a file-infector virus (Virut / Sality style) changed C:\Program Files\SnapKit\snapkit32.exe
// after setup (last section grown + made writable/executable, 3 code bytes patched, header fields changed). The engine's
// self-check saw it (exit 87) but SnapKit just stopped. Now:
//   * setup / update keep a SEALED clean copy of every program file (engines, window app, scripts) on the hidden SnapKit
//     store partition (no drive letter) and in %ProgramData%\SnapKit-Sealed: "<name>.sealed" (not .exe, so an infector that
//     looks for programs skips it), owner SYSTEM, SYSTEM + Administrators read only, plus manifest.txt.
//   * no new trust root: an engine copy is good when its own build stamp (tools/stamp_selfhash.py) matches its content and
//     its file table (tools/stamp_filetab.py: build id + hash of every other program file, stamped into the engine before the
//     self-hash) is the running build's; any other file is good when its hash is in that table. The manifest only lists.
//   * a changed file is replaced from a sealed copy that passes these checks (a file in use is renamed aside first, or
//     replaced at the next restart), the program runs again, the user is told (EN + AR) and the audit / licence logs keep
//     the old and new SHA-256.
//   * C:\Program Files\SnapKit: owner SYSTEM, SYSTEM full control, Administrators + Users read + run only; setup, update,
//     uninstall and the repair take it over with SeRestore / SeTakeOwnership while they write, then lock it again.
// Shared by the engine (snapkit.cpp), the window app (gui.cpp) and setup (setup.cpp). Windows 7+ APIs only.
#pragma once
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include <map>
#include <algorithm>

namespace skpf {

static const wchar_t* SEALED_DIR = L"SnapKit-Sealed";
static const wchar_t* SEALED_EXT = L".sealed";
// program folder: owner SYSTEM, SYSTEM full, Administrators + Users read + run (0x1200a9)
static const wchar_t* DACL_LOCKED   = L"D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)";
static const wchar_t* DACL_LOCKED_F = L"D:P(A;;FA;;;SY)(A;;0x1200a9;;;BA)(A;;0x1200a9;;;BU)";
static const wchar_t* DACL_OPEN     = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
static const wchar_t* DACL_OPEN_F   = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
// sealed copies: owner SYSTEM, SYSTEM + Administrators read only
static const wchar_t* DACL_SEALED   = L"D:P(A;OICI;0x1200a9;;;SY)(A;OICI;0x1200a9;;;BA)";
static const wchar_t* DACL_SEALED_F = L"D:P(A;;0x1200a9;;;SY)(A;;0x1200a9;;;BA)";

inline bool sha256(const void* p, size_t n, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE a = nullptr; BCRYPT_HASH_HANDLE h = nullptr; bool ok = false;
    if (BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptCreateHash(a, &h, nullptr, 0, nullptr, 0, 0) == 0) {
        const uint8_t* b = (const uint8_t*)p; ok = true;
        while (n && ok) { ULONG k = n > 0x40000000 ? 0x40000000 : (ULONG)n; ok = BCryptHashData(h, (PUCHAR)b, k, 0) == 0; b += k; n -= k; }
        ok = ok && BCryptFinishHash(h, out, 32, 0) == 0;
        BCryptDestroyHash(h);
    }
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}
inline std::wstring hex(const uint8_t* p, size_t n) {
    static const wchar_t* H = L"0123456789abcdef"; std::wstring s;
    for (size_t i = 0; i < n; ++i) { s += H[p[i] >> 4]; s += H[p[i] & 15]; }
    return s;
}
inline bool unhex(const std::wstring& s, uint8_t* out, size_t n) {
    if (s.size() != n * 2) return false;
    for (size_t i = 0; i < n; ++i) {
        int v = 0;
        for (int k = 0; k < 2; ++k) { wchar_t c = s[i * 2 + k]; int d = c >= L'0' && c <= L'9' ? c - L'0' : c >= L'a' && c <= L'f' ? c - L'a' + 10 : c >= L'A' && c <= L'F' ? c - L'A' + 10 : -1; if (d < 0) return false; v = v * 16 + d; }
        out[i] = (uint8_t)v;
    }
    return true;
}
inline std::wstring lowerW(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }
inline std::wstring baseName(const std::wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == std::wstring::npos ? p : p.substr(i + 1); }
inline std::wstring dirName(const std::wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == std::wstring::npos ? L"." : p.substr(0, i); }
inline bool exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
inline std::wstring now() { SYSTEMTIME st; GetLocalTime(&st); wchar_t b[40]; swprintf(b, 40, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute); return b; }
inline std::string utf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0); WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr); return s;
}
inline std::wstring wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n); return w;
}

// read a whole file sharing everything (a running program, a scanner or a second SnapKit may hold it), short retry
inline bool readFile(const std::wstring& path, std::vector<uint8_t>& f, DWORD* errOut = nullptr) {
    DWORD err = 0;
    for (int t = 0; t < 12; ++t) {
        if (t) Sleep(t < 4 ? 100 : 250);
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) { err = GetLastError(); if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) break; continue; }
        LARGE_INTEGER sz{}; bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart >= 0 && sz.QuadPart <= (96ll << 20);
        if (ok) {
            f.resize((size_t)sz.QuadPart); size_t got = 0;
            while (ok && got < f.size()) { DWORD n = 0; DWORD want = (DWORD)std::min<size_t>(f.size() - got, 1 << 20); ok = ReadFile(h, f.data() + got, want, &n, nullptr) && n; got += n; }
        }
        if (!ok) err = GetLastError() ? GetLastError() : ERROR_READ_FAULT;
        CloseHandle(h);
        if (ok) { if (errOut) *errOut = 0; return true; }
    }
    if (errOut) *errOut = err;
    return false;
}
inline bool isPe(const std::vector<uint8_t>& f, size_t& opt, size_t& certDir, size_t& end) {
    if (f.size() < 0x200 || f[0] != 'M' || f[1] != 'Z') return false;
    uint32_t pe; memcpy(&pe, &f[0x3C], 4);
    if ((size_t)pe + 0x100 > f.size() || memcmp(&f[pe], "PE\0\0", 4) != 0) return false;
    opt = pe + 24; uint16_t magic; memcpy(&magic, &f[opt], 2);
    certDir = opt + (magic == 0x20b ? 112 : 96) + 4 * 8;
    if (certDir + 8 > f.size()) return false;
    uint32_t c; memcpy(&c, &f[certDir], 4);
    end = (c && c <= f.size()) ? c : f.size();
    return true;
}
// hash of a program file that survives code signing: up to the certificate table, PE checksum + certificate entry zeroed
// (= tools/stamp_filetab.py pe_hash). Non-PE files (scripts): plain SHA-256 of the whole file.
inline bool contentHash(const std::wstring& name, const std::vector<uint8_t>& f, uint8_t out[32]) {
    std::wstring n = lowerW(name);
    if (n.size() > 4 && n.compare(n.size() - 4, 4, L".exe") == 0) {
        size_t opt, cd, end; if (!isPe(f, opt, cd, end)) return false;
        std::vector<uint8_t> g(f.begin(), f.begin() + end);
        memset(&g[opt + 64], 0, 4); memset(&g[cd], 0, 8);
        return sha256(g.data(), g.size(), out);
    }
    return sha256(f.data(), f.size(), out);
}
inline size_t findMark(const std::vector<uint8_t>& f, const uint8_t* mark, size_t len, size_t end) {
    if (end > f.size()) end = f.size();
    for (size_t i = 0; i + len <= end; ++i) if (f[i] == mark[0] && memcmp(&f[i], mark, len) == 0) return i;
    return std::string::npos;
}
// the engine's build stamp (tools/stamp_selfhash.py): 0 content matches the stamp, 1 changed, 2 no stamp / not a program.
// stampOut = the stamp the file carries (identifies the build), hashOut = what its content hashes to now
inline int stampCheck(const std::vector<uint8_t>& f0, const uint8_t mark[16], uint8_t stampOut[32], uint8_t* hashOut = nullptr) {
    size_t opt, cd, end; if (!isPe(f0, opt, cd, end)) return 2;
    std::vector<uint8_t> f(f0);
    memset(&f[opt + 64], 0, 4); memset(&f[cd], 0, 8);
    size_t at = findMark(f, mark, 16, end);
    if (at == std::string::npos || at + 48 > end) return 2;
    memcpy(stampOut, &f[at + 16], 32);
    bool zero = true; for (int i = 0; i < 32; ++i) if (stampOut[i]) zero = false;
    if (zero) return 2;
    memset(&f[at + 16], 0, 32);
    uint8_t h[32]; if (!sha256(f.data(), end, h)) return 2;
    if (hashOut) memcpy(hashOut, h, 32);
    return memcmp(h, stampOut, 32) == 0 ? 0 : 1;
}
// the file table stamped into both engines (tools/stamp_filetab.py): marker(16) build id(16) count(4) reserved(12)
// then count x { name 32 bytes ASCII zero padded, hash 32 }
static const size_t TAB_HEAD = 48, TAB_ENTRY = 64, TAB_MAX = 16, TAB_SIZE = TAB_HEAD + TAB_ENTRY * TAB_MAX;
struct Table { bool ok = false; uint8_t build[16] = {0}; std::vector<std::pair<std::wstring, std::vector<uint8_t>>> e; std::vector<uint8_t> raw; };
inline Table parseTable(const uint8_t* p) {
    Table t; uint32_t n; memcpy(&n, p + 32, 4);
    if (n == 0 || n > TAB_MAX) return t;
    memcpy(t.build, p + 16, 16);
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t* e = p + TAB_HEAD + i * TAB_ENTRY; std::wstring name;
        for (int k = 0; k < 32 && e[k]; ++k) name += (wchar_t)e[k];
        if (name.empty()) return t;
        t.e.push_back({name, std::vector<uint8_t>(e + 32, e + 64)});
    }
    t.raw.assign(p, p + TAB_SIZE);
    t.ok = true; return t;
}
inline Table readTable(const std::vector<uint8_t>& f, const uint8_t tmark[16]) {
    size_t at = findMark(f, tmark, 16, f.size());
    if (at == std::string::npos || at + TAB_SIZE > f.size()) return Table();
    return parseTable(&f[at]);
}
inline const std::vector<uint8_t>* tableHash(const Table& t, const std::wstring& name) {
    for (auto& e : t.e) if (_wcsicmp(e.first.c_str(), name.c_str()) == 0) return &e.second;
    return nullptr;
}
// the two engines. NOT "snapkit.exe": Windows names ignore case, so that is also the window app SnapKit.exe (the engine is
// called snapkit.exe only inside the restore system, where the caller knows it is checking itself)
inline bool isEngineName(const std::wstring& n) { std::wstring l = lowerW(n); return l == L"snapkit32.exe" || l == L"snapkit64.exe"; }

// ---- privileges + permissions
inline bool privs(bool on) {
    HANDLE t; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return false;
    bool all = true;
    for (const wchar_t* n : { SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME }) {
        TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1;
        if (!LookupPrivilegeValueW(nullptr, n, &tp.Privileges[0].Luid)) { all = false; continue; }
        tp.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0;
        SetLastError(0);
        if (!AdjustTokenPrivileges(t, FALSE, &tp, 0, nullptr, nullptr) || GetLastError() == ERROR_NOT_ALL_ASSIGNED) all = false;
    }
    CloseHandle(t); return all;
}
// nested users (seal -> clear folder -> set permissions) share one switch-on: only the outermost switches them off again
inline int& privDepth() { static int d = 0; return d; }
struct Privs { bool ok; Privs() { ok = privDepth()++ == 0 ? privs(true) : true; } ~Privs() { if (--privDepth() == 0) privs(false); } };
// the last Windows error of a permission change that failed (shown in the lock report)
inline DWORD& lastSecErr() { static DWORD e = 0; return e; }
// owner + protected DACL through a handle opened with backup semantics (SeRestore: works whatever the current permissions say)
inline bool setSec(const std::wstring& path, WELL_KNOWN_SID_TYPE owner, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    BOOL present = FALSE, def = FALSE; PACL dacl = nullptr; GetSecurityDescriptorDacl(sd, &present, &dacl, &def);
    BYTE ob[SECURITY_MAX_SID_SIZE]; DWORD on = sizeof(ob); CreateWellKnownSid(owner, nullptr, ob, &on);
    bool ok = false;
    HANDLE h = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC | WRITE_OWNER, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD e = SetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, (PSID)ob, nullptr, dacl, nullptr);
        ok = e == ERROR_SUCCESS; if (!ok) lastSecErr() = e;
        CloseHandle(h);
    } else lastSecErr() = GetLastError();
    if (!ok) {   // fallback: by name (take ownership first, then the DACL as owner)
        DWORD e = SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, (PSID)ob, nullptr, dacl, nullptr);
        ok = e == ERROR_SUCCESS;
        if (!ok) {   // New 4 real PC fix: owner and DACL in two steps (some Windows / antivirus setups refuse the combined change)
            DWORD e1 = SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, (PSID)ob, nullptr, nullptr, nullptr);
            DWORD e2 = SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr);
            ok = e1 == ERROR_SUCCESS && e2 == ERROR_SUCCESS;
            if (!ok) lastSecErr() = e1 ? e1 : e2 ? e2 : e;
        }
    }
    LocalFree(sd);
    return ok;
}
// a folder + everything directly in it (program folder / sealed folder have no sub-folders); returns items that failed
inline int setTree(const std::wstring& dir, WELL_KNOWN_SID_TYPE owner, const wchar_t* dirSddl, const wchar_t* fileSddl) {
    int bad = 0;
    if (!setSec(dir, owner, dirSddl)) ++bad;
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            std::wstring n = fd.cFileName; if (n == L"." || n == L"..") continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if (!setSec(dir + L"\\" + n, owner, (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? dirSddl : fileSddl)) ++bad;
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    return bad;
}
inline int lockProgramDir(const std::wstring& dir) { Privs p; return setTree(dir, WinLocalSystemSid, DACL_LOCKED, DACL_LOCKED_F); }
inline std::wstring sidText(PSID s) {
    wchar_t n[256], d[256]; DWORD nn = 256, dn = 256; SID_NAME_USE u;
    if (s && LookupAccountSidW(nullptr, s, n, &nn, d, &dn, &u)) return dn && d[0] ? std::wstring(d) + L"\\" + n : std::wstring(n);
    LPWSTR p = nullptr; std::wstring r = L"unknown account"; if (s && ConvertSidToStringSidW(s, &p)) { r = p; LocalFree(p); } return r;
}
// 1 locked as designed, 0 not locked, -1 cannot read. why (New 4 real PC fix): what is wrong, in plain words
inline int programDirLocked(const std::wstring& dir, std::wstring* whyOut = nullptr) {
    PSID owner = nullptr; PACL dacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD ge = GetNamedSecurityInfoW(dir.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &dacl, nullptr, &sd);
    if (ge != ERROR_SUCCESS) { if (whyOut) *whyOut = L"its permissions cannot be read (Windows error " + std::to_wstring(ge) + L")"; return -1; }
    BYTE sy[SECURITY_MAX_SID_SIZE], ba[SECURITY_MAX_SID_SIZE], bu[SECURITY_MAX_SID_SIZE]; DWORD n1 = sizeof(sy), n2 = sizeof(ba), n3 = sizeof(bu);
    CreateWellKnownSid(WinLocalSystemSid, nullptr, sy, &n1); CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, ba, &n2); CreateWellKnownSid(WinBuiltinUsersSid, nullptr, bu, &n3);
    std::wstring why;
    bool ok = true;
    if (!owner || !EqualSid(owner, (PSID)sy)) { ok = false; why = L"its owner is " + (owner ? sidText(owner) : std::wstring(L"nobody")) + L" (should be SYSTEM)"; }
    if (!dacl) { ok = false; why += std::wstring(why.empty() ? L"" : L"; ") + L"it has no permission list (everyone may change it)"; }
    const DWORD WRITEISH = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; dacl && i < dacl->AceCount; ++i) {
        ACE_HEADER* h = nullptr; if (!GetAce(dacl, i, (LPVOID*)&h)) { ok = false; break; }
        if (h->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
        ACCESS_ALLOWED_ACE* a = (ACCESS_ALLOWED_ACE*)h; PSID s = (PSID)&a->SidStart;
        if (EqualSid(s, (PSID)sy)) continue;
        if (a->Mask & WRITEISH) { ok = false; why += std::wstring(why.empty() ? L"" : L"; ") + sidText(s) + L" may change files in it"; }   // nobody but SYSTEM may write
    }
    (void)ba; (void)bu;
    LocalFree(sd);
    if (whyOut) *whyOut = why;
    return ok ? 1 : 0;
}

// lock + check that it took (New 4 real PC fix: "lock no" with nothing said). why = what is still wrong + the Windows error
inline bool lockProgramDirChecked(const std::wstring& dir, std::wstring& why) {
    why.clear(); lastSecErr() = 0;
    Privs p;
    for (int t = 0; t < 3; ++t) {
        if (t) Sleep(300);
        lockProgramDir(dir);
        std::wstring w; if (programDirLocked(dir, &w) == 1) return true;
        why = w;
    }
    if (!p.ok) why += std::wstring(why.empty() ? L"" : L"; ") + L"SnapKit does not have the administrator rights to change permissions (run it as administrator)";
    if (lastSecErr()) why += L" (Windows error " + std::to_wstring(lastSecErr()) + L")";
    return false;
}
inline int unlockProgramDir(const std::wstring& dir) { Privs p; return setTree(dir, WinBuiltinAdministratorsSid, DACL_OPEN, DACL_OPEN_F); }
// ---- sealed sets
struct SealedSet { std::wstring folder, dir, date; uint8_t build[16] = {0}; bool haveBuild = false; std::map<std::wstring, std::wstring> sha; };   // sha: lower-case name -> hex
inline bool readManifest(const std::wstring& folder, SealedSet& s) {
    std::vector<uint8_t> b; if (!readFile(folder + L"\\manifest.txt", b) || b.size() > 65536) return false;
    std::wstring t = wide(std::string(b.begin(), b.end()));
    if (t.compare(0, 16, L"SNAPKIT-SEALED-1") != 0) return false;
    s.folder = folder; size_t p = 0;
    while (p < t.size()) {
        size_t e = t.find(L'\n', p); if (e == std::wstring::npos) e = t.size();
        std::wstring l = t.substr(p, e - p); p = e + 1;
        while (!l.empty() && (l.back() == L'\r' || l.back() == L' ')) l.pop_back();
        if (l.compare(0, 4, L"dir=") == 0) s.dir = l.substr(4);
        else if (l.compare(0, 5, L"date=") == 0) s.date = l.substr(5);
        else if (l.compare(0, 6, L"build=") == 0) s.haveBuild = unhex(l.substr(6), s.build, 16);
        else if (l.compare(0, 5, L"file=") == 0) { size_t a = l.find(L'|', 5); size_t c = a == std::wstring::npos ? a : l.find(L'|', a + 1); if (a != std::wstring::npos) s.sha[lowerW(l.substr(5, a - 5))] = lowerW(l.substr(a + 1, c == std::wstring::npos ? std::wstring::npos : c - a - 1)); }
    }
    return !s.sha.empty();
}
inline std::wstring programDataDir() { wchar_t b[MAX_PATH] = {0}; DWORD n = GetEnvironmentVariableW(L"ProgramData", b, MAX_PATH); return n && n < MAX_PATH ? b : L""; }
// every place a sealed set can be: the root of each fixed volume (the hidden store partition has no letter - found by its
// volume name), <volume>\ProgramData\SnapKit-Sealed (the Windows drive seen from the restore system) and %ProgramData%
inline std::vector<std::wstring> sealedFolders(bool all = true) {
    std::vector<std::wstring> v; std::vector<std::pair<DWORD, uint64_t>> ids;
    // the same folder can be reached two ways (C:\ProgramData\... and \\?\Volume{...}\ProgramData\...): one entry per real folder
    auto add = [&](const std::wstring& f) {
        for (auto& x : v) if (_wcsicmp(x.c_str(), f.c_str()) == 0) return;
        if (!(exists(f + L"\\manifest.txt") || (!all && exists(f)))) return;
        HANDLE h = CreateFileW(f.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION fi{}; bool got = GetFileInformationByHandle(h, &fi) != 0; CloseHandle(h);
            if (got) { std::pair<DWORD, uint64_t> id{fi.dwVolumeSerialNumber, ((uint64_t)fi.nFileIndexHigh << 32) | fi.nFileIndexLow}; for (auto& x : ids) if (x == id) return; ids.push_back(id); }
        }
        v.push_back(f);
    };
    wchar_t name[MAX_PATH] = {0};
    HANDLE fv = FindFirstVolumeW(name, MAX_PATH);
    if (fv != INVALID_HANDLE_VALUE) {
        do {
            std::wstring g = name;
            UINT t = GetDriveTypeW(g.c_str());
            if (t != DRIVE_FIXED) continue;
            add(g + SEALED_DIR);
            add(g + L"ProgramData\\" + SEALED_DIR);
        } while (FindNextVolumeW(fv, name, MAX_PATH));
        FindVolumeClose(fv);
    }
    std::wstring pd = programDataDir(); if (!pd.empty()) add(pd + L"\\" + SEALED_DIR);
    return v;
}
inline std::vector<SealedSet> sealedSets() {
    std::vector<SealedSet> out;
    for (auto& f : sealedFolders()) { SealedSet s; if (readManifest(f, s)) out.push_back(s); }
    return out;
}
inline bool sameDir(const std::wstring& a, const std::wstring& b) {
    std::wstring x = lowerW(a), y = lowerW(b);
    while (!x.empty() && x.back() == L'\\') x.pop_back();
    while (!y.empty() && y.back() == L'\\') y.pop_back();
    return x == y;
}

// ---- replace one program file with clean bytes. The damaged file is renamed aside first (works while it runs), the clean
// copy is written under the real name and read back. 0 replaced now, 1 replaced at the next restart (could not be renamed),
// -1 failed. aside = where the damaged file is now (deleted now when possible, else at the next restart).
inline bool writeAll(const std::wstring& path, const std::vector<uint8_t>& d, DWORD& err) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = GetLastError(); return false; }
    size_t done = 0; bool ok = true;
    while (ok && done < d.size()) { DWORD w = 0, k = (DWORD)std::min<size_t>(d.size() - done, 1 << 20); ok = WriteFile(h, d.data() + done, k, &w, nullptr) && w == k; done += w; }
    if (!ok) err = GetLastError();
    FlushFileBuffers(h); CloseHandle(h);
    if (!ok) DeleteFileW(path.c_str());
    return ok;
}
inline int replaceFile(const std::wstring& target, const std::vector<uint8_t>& data, std::wstring& aside, std::wstring& why) {
    aside.clear(); why.clear();
    wchar_t rnd[16]; swprintf(rnd, 16, L"%08lx", (unsigned long)(GetTickCount() ^ (GetCurrentProcessId() << 12)));
    bool had = exists(target);
    if (had) {
        aside = target + L".damaged-" + rnd;
        SetFileAttributesW(target.c_str(), FILE_ATTRIBUTE_NORMAL);
        bool moved = false;
        for (int t = 0; t < 10 && !moved; ++t) { moved = MoveFileExW(target.c_str(), aside.c_str(), MOVEFILE_REPLACE_EXISTING) != 0; if (!moved) Sleep(200); }
        if (!moved) {   // cannot even be renamed: write the clean copy next to it and swap at the next restart
            DWORD e = GetLastError(); std::wstring nw = target + L".repaired-" + rnd; DWORD we = 0;
            if (!writeAll(nw, data, we)) { why = L"the file is in use and the clean copy could not be written (Windows error " + std::to_wstring(we) + L")"; aside.clear(); return -1; }
            if (!MoveFileExW(nw.c_str(), target.c_str(), MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING)) { why = L"the file is in use (Windows error " + std::to_wstring(e) + L") and the swap at the next restart could not be set"; DeleteFileW(nw.c_str()); aside.clear(); return -1; }
            why = L"the file is in use (Windows error " + std::to_wstring(e) + L") - it is replaced at the next restart"; aside.clear();
            return 1;
        }
    }
    DWORD we = 0;
    if (!writeAll(target, data, we)) {
        why = L"the clean copy could not be written (Windows error " + std::to_wstring(we) + L")";
        if (!aside.empty()) MoveFileExW(aside.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING);   // put the old one back
        aside.clear(); return -1;
    }
    std::vector<uint8_t> back; uint8_t a[32], b[32];
    if (!readFile(target, back) || back.size() != data.size() || !sha256(back.data(), back.size(), a) || !sha256(data.data(), data.size(), b) || memcmp(a, b, 32) != 0) {
        why = L"the clean copy did not read back correctly"; return -1;
    }
    if (!aside.empty()) { SetFileAttributesW(aside.c_str(), FILE_ATTRIBUTE_NORMAL); if (DeleteFileW(aside.c_str())) aside.clear(); else MoveFileExW(aside.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT); }
    return 0;
}
// damaged copies renamed aside earlier (their program has ended since): delete them (the locked folder lets nobody but
// SYSTEM delete, so with backup semantics + SeRestore)
inline bool delPriv(const std::wstring& p) {
    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileW(p.c_str())) return true;
    HANDLE h = CreateFileW(p.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h); return !exists(p);
}
inline int cleanupAside(const std::wstring& dir) {
    int n = 0; WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*.damaged-*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;
    Privs pv;
    do { if (delPriv(dir + L"\\" + fd.cFileName)) ++n; } while (FindNextFileW(f, &fd));
    FindClose(f); return n;
}
// the message the user sees after a repair (EN + AR) - same words in the engine, the window app and the notice file
static const wchar_t* NOTICE_EN = L"SnapKit found that one of its program files was changed by another program (often a virus) and repaired it. Please scan this PC for viruses.";
static const wchar_t* NOTICE_AR = L"اكتشف SnapKit أن أحد ملفات برنامجه قد غيّره برنامج آخر (غالباً فيروس) وقام بإصلاحه. يرجى فحص هذا الجهاز بحثاً عن الفيروسات.";
// New 4 real PC fix: Windows error 225 / 226 = the antivirus blocks the file (it may be infected) - its own plain message
static const wchar_t* AV_EN = L"Your antivirus blocked this file because it may be infected. Scan the PC, then run SnapKitSetup.exe /update.";
static const wchar_t* AV_AR = L"قام برنامج مكافحة الفيروسات بحظر هذا الملف لأنه قد يكون مصاباً. افحص الجهاز، ثم شغّل SnapKitSetup.exe /update.";
static const wchar_t* FAIL_EN = L"A SnapKit program file was changed by another program and SnapKit could not repair it. Run SnapKitSetup.exe /update (it puts back the original program files), then scan this PC for viruses.";
static const wchar_t* FAIL_AR = L"تم تغيير أحد ملفات برنامج SnapKit ببرنامج آخر ولم يتمكن SnapKit من إصلاحه. شغّل SnapKitSetup.exe /update (يعيد ملفات البرنامج الأصلية)، ثم افحص هذا الجهاز بحثاً عن الفيروسات.";
inline bool isAvError(DWORD e) { return e == 225 || e == 226; }   // ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED
inline std::wstring noticePath() { std::wstring pd = programDataDir(); return pd.empty() ? L"" : pd + L"\\SnapKit\\progfiles.txt"; }
// progfiles.txt: last=<date>  files=<names>  notice=1 (the window app shows it once and writes notice=0)
inline void writeNotice(const std::wstring& files) {
    std::wstring p = noticePath(); if (p.empty()) return;
    CreateDirectoryW(dirName(p).c_str(), nullptr);
    std::string t = "last=" + utf8(now()) + "\r\nfiles=" + utf8(files) + "\r\nnotice=1\r\n";
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h, t.data(), (DWORD)t.size(), &w, nullptr); CloseHandle(h); }
}
inline bool readNotice(std::wstring& last, std::wstring& files, bool& notice) {
    std::vector<uint8_t> b; std::wstring p = noticePath(); if (p.empty() || !readFile(p, b) || b.size() > 8192) return false;
    std::wstring t = wide(std::string(b.begin(), b.end())); notice = false; size_t q = 0;
    while (q < t.size()) {
        size_t e = t.find(L'\n', q); if (e == std::wstring::npos) e = t.size();
        std::wstring l = t.substr(q, e - q); q = e + 1; while (!l.empty() && (l.back() == L'\r' || l.back() == L' ')) l.pop_back();
        if (l.compare(0, 5, L"last=") == 0) last = l.substr(5); else if (l.compare(0, 6, L"files=") == 0) files = l.substr(6); else if (l == L"notice=1") notice = true;
    }
    return !last.empty();
}
inline void clearNotice() {
    std::wstring last, files; bool n = false; if (!readNotice(last, files, n) || !n) return;
    std::string t = "last=" + utf8(last) + "\r\nfiles=" + utf8(files) + "\r\nnotice=0\r\n";
    HANDLE h = CreateFileW(noticePath().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h, t.data(), (DWORD)t.size(), &w, nullptr); CloseHandle(h); }
}
inline void appendLine(const std::wstring& path, const std::wstring& line) {
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    std::string u = utf8(line + L"\r\n"); DWORD w; WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(h);
}

}   // namespace skpf
