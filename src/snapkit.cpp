// SnapKit - driver-free snapshot / restore tool for Windows 7..11 (x86 + x64) and WinPE.
// Copyright (c) 2026 Anis Ansari (anis.ansari1991@gmail.com). Developed by Anis Ansari. Written from scratch.
// The ONLY third-party code is zstd (BSD licence, Copyright (c) Meta Platforms, Inc. and affiliates), vendored
// unchanged in third_party/zstd and used for compression. LZNT1 (ntdll) is kept only to read 0.4 / 0.5a images.
//
// create  : VSS snapshot of an NTFS volume -> compressed image (.ski); full or incremental (changed chunks only)
// restore : writes an image (and its parent chain) back onto its volume (run from the WinPE restore menu)
// list / verify / delete (merges into children) / prune (GFS) / stores / store-move / NAS / health (SMART) ...
//
// No kernel driver. Uses only documented user-mode APIs: VSS, DeviceIoControl, CNG, DPAPI, Task Scheduler (schtasks).

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <shellapi.h>
#include <winioctl.h>
#include <winnetwk.h>
#include <wtsapi32.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <aclapi.h>
#include <winhttp.h>
#include <objbase.h>
#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <netlistmgr.h>
#include <cstdio>
#include <cstdint>
#include <cwchar>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <memory>
#include <algorithm>
#include <cstdarg>
#include <functional>
#include <deque>
#include <cmath>
#include "sk_crypto.h"
#include "sk_ntfs.h"
#include "sk_smart.h"
#include "sk_pdf.h"
#include "sk_progfiles.h"   // self-repair of the program files (2026-12-24)
#include "sk_pubkey.h"
#include "sk_zstd_license.h"
#include "../third_party/zstd/lib/zstd.h"
#include "../third_party/zstd/lib/common/xxhash.h"

// 0.5b is switched on ONE FEATURE AT A TIME; each one gets its CI tests and must be green before the next (rule of 2026-12-14).
#define SKF_ZSTD     1   // zstd compression, 3 levels, new image format v3 (old LZNT1 images still read)
#define SKF_EXCLUDE  1   // exclude list: Skip (not saved) and Keep (not rolled back)
#define SKF_INC      1   // incremental snapshots (changed chunks only) + merge on delete
#define SKF_GFS      1   // smart retention 7 daily / 4 weekly / 12 monthly + prune
#define SKF_VERIFY   1   // verify-all + log + scheduled tasks (weekly verify)
#define SKF_BG       1   // background priority, pause on battery
#define SKF_STOREMAP 1   // store per drive (cross-store on 2-disk PCs) + store-plan
#define SKF_MOVE     1   // store-move + low-space alert
#define SKF_NAS      1   // network / NAS store
#define SKF_HEALTH   1   // Disk Health Guard (SMART / NVMe)
// 0.5c, same rule: one feature at a time, each CI-green before the next.
#define SKF_AUDIT    1   // audit log: who / when / what, SHA-256 hash chain + registry head anchor
#define SKF_DELTA    1   // fast (delta) full restore: only chunks that differ from the target are written (--full = all)
#define SKF_DIFF     1   // snapshot diff report (NTFS MFT of two snapshots): added / changed / deleted, text + CSV
#define SKF_RESTDEL  1   // restore deleted files only (snapshot vs live drive; copies back missing files, never overwrites)
#define SKF_WATCH    1   // pre-install / Windows Update auto snapshot watcher (no driver), rate-limited
#define SKF_BOOTKEY  1   // boot hotkey / boot menu timeout for SnapKit Restore (bcdedit)
#define SKF_RESCUE   1   // boot-fail auto rescue (3 failed starts -> SnapKit Restore)
#define SKF_SHIELD   1   // ransomware shield: USN rate + entropy + canary files
#define SKF_TELEGRAM 1   // Telegram alerts + PIN commands (own bot token, DPAPI)
#define SKF_REPORT   1   // one-page health report PDF (EN + AR), written from scratch
#define SKF_CLONE    1   // 0.6: disk clone HDD -> SSD (VSS, used blocks only, grow/shrink, new ids, bcdboot)
#define SKF_HWFIX    1   // 0.6: restore to different hardware (boot-start storage drivers, DISM drivers, MountedDevices, bcdboot)
#define SKF_DATASHIFT 1  // 0.6: data shift wizard (user folders + app data old user -> new user, never overwrite; software list + winget)
#define SKF_LAN      1   // 0.6: LAN console (agent in a light boot task: UDP discovery + paired, AES-256-GCM encrypted commands; console scan / status / snapshot / restore)
#define SKF_CLOUD    1   // 0.6: encrypted copy to the customer's own Google Drive (OAuth installed app, resumable upload, AES-256-GCM)
// 0.7, same rule.
#define SKF_LICENSE  1   // 0.7: offline signed keys (master -> credit pack -> key, ECDSA P-256), motherboard-bound, 15-day trial
#include <ctime>
#include "sk_lic.h"
#include "sk_lic_pub.h"
static int g_licSnapsMade = 0;    // snapshots finished in this run (trial counter)
static int  licGate(const std::wstring& cmd, const std::vector<std::wstring>& a, int newSnaps = 0, const std::vector<std::wstring>* drives = nullptr);
static void licGuard(const wchar_t* what);
static void licAddSnaps(int n);

static const char*    SK_MAGIC   = "SNAPKIT1";
static const uint32_t SK_VERSION = 1;          // plain image (0.4)
static const uint32_t SK_VERSION_ENC = 2;      // encrypted image (0.5a)
static const uint32_t SK_VERSION3 = 3;         // 0.5b: zstd + chunk map (+ optional parent = incremental), plain or encrypted
static const uint32_t CHUNK      = 1u << 20;        // 1 MiB per chunk
static const wchar_t* STORE_LABEL = L"SNAPSTORE";
static const wchar_t* STORE_DIR   = L"snapkit";
static const wchar_t* STORE_MARK  = L"snapkit.store";   // marker file: any volume with <root>\snapkit\snapkit.store is a store
static const wchar_t* SK_VER      = L"0.7";
// sec fix 4 (H4): the version as SHOWN (about, --version, usage, licenses, license status): "0.7 TEST BUILD" in a TEST build
// (TEST keys, test switches on - never ship), plain "0.7" in a release build. SK_VER itself stays plain (update + LAN compare it).
static const wchar_t* SK_VER_SHOW = L"0.7" SK_BUILD_TAG_W;
static const wchar_t* SK_CREDIT   = L"Developed by Anis Ansari  -  anis.ansari1991@gmail.com";
static const wchar_t* ZSTD_NOTE   = L"Compression: zstd 1.5.7 (BSD licence) - Copyright (c) Meta Platforms, Inc. and affiliates. See 'snapkit licenses'.";

enum : uint32_t { F_COMPRESSED = 1, F_ZERO = 2, F_ENC = 4, F_ZSTD = 8 };   // record flags (F_COMPRESSED = LZNT1, read only)
enum : uint32_t { HF_LOCKED = 1, HF_ENCRYPTED = 2 };              // header attrFlags (0.5a)
enum : uint32_t { MF_PRESENT = 1, MF_ZSTD = 2, MF_ENC = 4 };      // header mapFlags (0.5b)
enum : uint32_t { ME_USED = 1, ME_ZERO = 2, ME_EXCL = 4 };        // chunk map entry flags (0.5b)
enum : uint32_t { CA_LZNT1 = 0, CA_ZSTD = 1 };
enum : uint32_t { SO_UNKNOWN = 0, SO_SCHEDULED = 1, SO_MANUAL = 2, SO_PREINSTALL = 3 };   // header origin
static const uint32_t GFS_EXEMPT_DAYS = 7;   // manual + pre-install snapshots skip the one-per-day GFS rule this long

#pragma pack(push, 1)
struct SkHeader {                 // 4096 bytes on disk
    char     magic[8];
    uint32_t version;
    uint32_t headerSize;
    uint64_t volumeBytes;
    uint32_t bytesPerSector;
    uint32_t bytesPerCluster;
    uint32_t chunkSize;
    uint32_t reserved0;
    uint64_t totalChunks;
    uint64_t storedChunks;
    uint64_t volumeSerial;        // NTFS serial: used to find the right volume in WinPE
    uint64_t createdFileTime;
    uint64_t storedBytes;
    uint32_t complete;            // 1 when the image finished writing
    wchar_t  sourceLetter[8];
    wchar_t  sourceLabel[64];
    wchar_t  description[128];    // shown as the snapshot label
    // ---- 0.5a fields (all zero in 0.4 images, which therefore read as unlocked + unencrypted)
    uint32_t attrFlags;           // HF_LOCKED | HF_ENCRYPTED
    uint32_t encAlg;              // 1 = AES-256-GCM per stored chunk
    uint8_t  noncePrefix[4];      // chunk nonce = prefix(4) | chunk index (8, little endian)
    uint8_t  mkId[8];             // which master key (from the PC's auth file) wraps this snapshot's data key
    uint8_t  dkByMk[60];          // data key wrapped by the master key: nonce | ct | tag
    uint8_t  pwSalt[16];          // master key wrapped by the restore-password key (PBKDF2-SHA256)
    uint32_t pwIters;
    uint8_t  mkByPw[60];
    uint8_t  rkId[8];             // master key wrapped by the per-PC recovery key (DPAPI-protected on the PC)
    uint8_t  mkByRk[60];
    // ---- 0.5b fields (all zero in 0.4 / 0.5a images)
    uint32_t compAlg;             // CA_LZNT1 (old) or CA_ZSTD
    int32_t  compLevel;           // zstd level used
    uint8_t  snapId[16];          // random id of this snapshot
    uint8_t  parentId[16];        // all zero = full snapshot; else the snapshot this one is based on (incremental)
    uint64_t parentTime;          // createdFileTime of the parent (display)
    uint32_t chainDepth;          // 0 = full, 1 = based on a full, ...
    uint32_t mapFlags;            // MF_PRESENT | MF_ZSTD | MF_ENC
    uint64_t mapOffset;           // file offset of the chunk map (after the last record)
    uint64_t mapStored;           // bytes of the map on disk (incl. the 16-byte GCM tag when encrypted)
    uint64_t mapRaw;              // decoded size = totalChunks * sizeof(MapEnt)
    uint64_t usedChunks;          // chunks in use in this snapshot's volume state
    uint64_t inheritedChunks;     // of those: unchanged since the parent, so read from the parent chain
    uint64_t excludedChunks;      // chunks zeroed by the exclude list (Skip mode)
    // ---- 0.5b follow-up: who made the snapshot (0 in older images = unknown, normal retention)
    uint32_t origin;              // SO_SCHEDULED | SO_MANUAL | SO_PREINSTALL
    uint32_t usnFlags;            // 1 = usnJournalId / usnNext are valid (NTFS change journal read just before the snapshot)
    uint64_t usnJournalId;
    uint64_t usnNext;             // the journal's NextUsn just before the shadow copy: every later change has a higher USN
    // ---- sec fix 5 (audit H2): seal = SkSeal (256 bytes, see SEC_seal.cpp); all zero in images made before it
    uint8_t  seal[256];
    uint8_t  pad[4096 - 484 - 228 - 104 - 24 - 256];
};
struct SkRecord {
    uint64_t index;
    uint32_t flags;
    uint32_t storedSize;
    uint32_t rawSize;
    uint32_t crc;                 // CRC32 of raw data (0 when encrypted: GCM authenticates instead)
};
struct MapEnt {                   // one per chunk of the volume: the content fingerprint used for incremental + verify
    uint64_t hash;                // XXH64 of the raw chunk
    uint32_t crc;                 // CRC32 of the raw chunk
    uint32_t flags;               // ME_USED | ME_ZERO | ME_EXCL
};
#pragma pack(pop)
static_assert(sizeof(SkHeader) == 4096, "header size");
static_assert(sizeof(MapEnt) == 16, "map entry size");
static bool knownVersion(uint32_t v) { return v == SK_VERSION || v == SK_VERSION_ENC || v == SK_VERSION3; }
static bool isZero(const uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) if (p[i]) return false; return true; }
static bool isIncremental(const SkHeader& H) { return H.version == SK_VERSION3 && !isZero(H.parentId, 16); }
static const wchar_t* originName(uint32_t o) { return o == SO_SCHEDULED ? L"scheduled" : o == SO_MANUAL ? L"manual" : o == SO_PREINSTALL ? L"pre-install" : L"unknown"; }


// 0.5c audit log: every ExitProcess() path (die, missing store, bad snapshot number ...) still writes its audit line
static void auditAtExit(UINT code);
#define ExitProcess(c) (auditAtExit((UINT)(c)), ::ExitProcess(c))
static std::wstring g_auditObj, g_auditAction;
static bool auditWrite(const std::wstring& action, const std::wstring& result, const std::wstring& detail);
static void tgNotify(const std::wstring& text);   // 0.5c Telegram alert (no-op when not set up)   // snapshot file chosen by pickImage (shown in the audit line)
// settings-type commands of later 0.5c features that are audited (except their "status" / "list")
// ---- sec fix 19 (audit M8): test / override hooks (SK_LAN_DIR, SK_LAN_VIA, SK_WINGET, SK_CLOUD_TIMEOUT ..., SK_TEST_* ...) work only in
// TEST builds. A release build ignores them, so nothing planted in a user's environment can redirect SnapKit.
#if SK_BUILD_IS_TEST
static DWORD skHookVar(const wchar_t* n, wchar_t* b, DWORD cap) {
    return GetEnvironmentVariableW(n, b, cap);
}
#else
static DWORD skHookNone(wchar_t* b, DWORD cap) { if (b && cap) b[0] = 0; return 0; }
#define skHookVar(n, b, cap) skHookNone((b), (cap))   // release: the hook name is not even in the program
#endif
#if SK_BUILD_IS_TEST
static std::wstring skHookEnv(const wchar_t* n) { wchar_t b[MAX_PATH * 2] = {0}; DWORD k = skHookVar(n, b, MAX_PATH * 2); return (k && k < MAX_PATH * 2) ? std::wstring(b) : L""; }
#else
#define skHookEnv(n) std::wstring()
#endif
static const wchar_t* const SK_AUDIT_EXTRA[] = { L"watch", L"boot-key", L"rescue", L"shield", L"telegram" };
// ---------------------------------------------------------------- ntdll helpers
typedef LONG (NTAPI *PFN_RtlGetCompressionWorkSpaceSize)(USHORT, PULONG, PULONG);
typedef LONG (NTAPI *PFN_RtlCompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
typedef LONG (NTAPI *PFN_RtlDecompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
typedef ULONG (NTAPI *PFN_RtlComputeCrc32)(ULONG, const void*, ULONG);

static PFN_RtlGetCompressionWorkSpaceSize pWs;
static PFN_RtlCompressBuffer  pCompress;
static PFN_RtlDecompressBuffer pDecompress;
static PFN_RtlComputeCrc32    pCrc;
static const USHORT FMT_LZNT1 = 0x0002;
static const LONG STATUS_BUFFER_ALL_ZEROS_ = 0x00000117;

static bool loadNtdll() {
    HMODULE h = GetModuleHandleW(L"ntdll.dll");
    if (!h) return false;
    pWs = (PFN_RtlGetCompressionWorkSpaceSize)GetProcAddress(h, "RtlGetCompressionWorkSpaceSize");
    pCompress = (PFN_RtlCompressBuffer)GetProcAddress(h, "RtlCompressBuffer");
    pDecompress = (PFN_RtlDecompressBuffer)GetProcAddress(h, "RtlDecompressBuffer");
    pCrc = (PFN_RtlComputeCrc32)GetProcAddress(h, "RtlComputeCrc32");
    return pWs && pCompress && pDecompress && pCrc;
}

// ---------------------------------------------------------------- output (console: UTF-16, pipe/file: UTF-8)
static std::string toUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0); WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring fromUtf8(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
static void outW(DWORD which, const wchar_t* s) {
    HANDLE h = GetStdHandle(which); DWORD m = 0, w = 0;
    if (!h || h == INVALID_HANDLE_VALUE) return;
    if (GetConsoleMode(h, &m)) WriteConsoleW(h, s, (DWORD)wcslen(s), &w, nullptr);
    else { std::string u = toUtf8(s); WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); }
}
static void pr(const wchar_t* fmt, ...) {
    wchar_t buf[8192]; va_list ap; va_start(ap, fmt); vswprintf(buf, 8192, fmt, ap); va_end(ap);
    buf[8191] = 0; outW(STD_OUTPUT_HANDLE, buf);
}
static void epr(const wchar_t* fmt, ...) {
    wchar_t buf[8192]; va_list ap; va_start(ap, fmt); vswprintf(buf, 8192, fmt, ap); va_end(ap);
    buf[8191] = 0; outW(STD_ERROR_HANDLE, buf);
}

// ---------------------------------------------------------------- global options (0.5a + 0.5b)
struct Options {
    std::wstring password, newPassword;
    bool havePassword = false, haveNew = false, noRecovery = false, tsv = false, encrypt = false, noEncrypt = false, novss = false;
    // 0.5b
    std::wstring level;            // fast | balanced | max (empty = settings)
    bool full = false, noExclude = false, noKeep = false, background = false, notify = false, logToFile = false;
    bool dryRun = false, keepOld = false, legacyLznt1 = false, scheduled = false, quiet = false, apply = false, keepMode = false;
    bool initStores = false, skipUnchanged = false;   // skipUnchanged: --skip-if-unchanged (daily task)
    std::wstring forDrive, user, tag;   // tag: manual | pre-install | scheduled (create)
    bool csv = false;              // 0.5c: --csv (audit export, diff)
    bool deep = false;             // 0.5c: --deep (diff compares content too)
    std::wstring outFile;          // 0.5c: --out <file> (diff)
    std::wstring signal;           // 0.5c: --signal <event> (create: set once the shadow copy exists; install watcher)
    std::wstring entry, osEntry, key;   // 0.5c: --entry {guid}, --os {guid}, --key F11 (boot-key / rescue)
    std::wstring chat, pin;        // 0.5c: --chat <id>, --pin <PIN> (telegram set)
    std::wstring lang;             // 0.5c: --lang en|ar (report)
    int menuSeconds = -1;          // 0.5c: --menu N (boot-key)
    bool preview = false;          // 0.5c: --preview (restore-deleted)
    std::wstring changedTo;        // 0.5c: --changed-to <folder> (restore-deleted)
    std::wstring drivers;          // 0.6: --drivers <folder> (hwfix: DISM /Add-Driver)
    bool clearMounts = false, undo = false;   // 0.6: --clear-mounts, --undo (hwfix)
    std::wstring dsTo;             // 0.6: --to <X:|folder> (datashift target, default this Windows)
    std::vector<std::wstring> users;   // 0.6: every --user value (datashift: old=new, may repeat)
    bool listApps = false, winget = false, replaceAppdata = false, noAppdata = false;   // 0.6: datashift options
    int maxWait = 0;               // 0.6: --max-wait N (cloud upload: give up after N s paused on battery / metered; continues next time)
    int threads = -1;
};
static Options g_opt;
static int g_lastErr = 0;          // set to 20 when a snapshot could not be unlocked

// ---------------------------------------------------------------- small utils
static void skVssEmergency();   // vss fix: die()/dieHr() abort + delete a live VSS set before the exit
static void skDieNote(const wchar_t* what, unsigned long err, bool isHr);   // vss writers fix: keep the real reason (last-snapshot.txt)
static void die(const wchar_t* what, DWORD err = GetLastError()) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    epr(L"ERROR: %ls (code %lu) %ls\n", what, err, msg ? msg : L"");
    if (msg) LocalFree(msg);
    skDieNote(what, err, false); skVssEmergency(); ExitProcess(2);
}
static void dieHr(const wchar_t* what, HRESULT hr) {
    epr(L"ERROR: %ls (HRESULT 0x%08lX)\n", what, (unsigned long)hr);
    skDieNote(what, (unsigned long)hr, true); skVssEmergency(); ExitProcess(3);
}
static void* bigAlloc(size_t n) {
    void* p = VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) die(L"out of memory");
    return p;
}
static std::wstring gb(uint64_t b) {
    wchar_t buf[32]; swprintf(buf, 32, L"%.2f GB", b / 1073741824.0); return buf;
}
static std::wstring fmtTime(uint64_t ft) {
    FILETIME f; f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32);
    FILETIME lf; SYSTEMTIME st; FileTimeToLocalFileTime(&f, &lf); FileTimeToSystemTime(&lf, &st);
    wchar_t buf[40]; swprintf(buf, 40, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    return buf;
}
static bool readAll(HANDLE h, void* p, DWORD n) {
    DWORD got = 0;
    return ReadFile(h, p, n, &got, nullptr) && got == n;
}
static bool writeAll(HANDLE h, const void* p, DWORD n) {
    DWORD put = 0;
    return WriteFile(h, p, n, &put, nullptr) && put == n;
}
static bool seekTo(HANDLE h, uint64_t off) {
    LARGE_INTEGER li; li.QuadPart = (LONGLONG)off;
    return SetFilePointerEx(h, li, nullptr, FILE_BEGIN) != 0;
}
static bool isWow64() {
    typedef BOOL (WINAPI *F)(HANDLE, PBOOL);
    F f = (F)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    BOOL w = FALSE;
    if (f) f(GetCurrentProcess(), &w);
    return w != FALSE;
}

// "C", "C:", "C:\" -> L"C:"
static std::wstring normLetter(const std::wstring& s) {
    if (s.empty()) return s;
    wchar_t c = (wchar_t)towupper(s[0]);
    return std::wstring(1, c) + L":";
}
// path usable by CreateFile for a raw volume: "\\.\C:" or "\\?\Volume{...}" (no trailing slash)
static std::wstring rawVolumePath(const std::wstring& v) {
    if (v.rfind(L"\\\\?\\Volume", 0) == 0) {
        std::wstring r = v; if (!r.empty() && r.back() == L'\\') r.pop_back(); return r;
    }
    return L"\\\\.\\" + normLetter(v);
}

// ---------------------------------------------------------------- volume enumeration
struct VolInfo {
    std::wstring guidPath;   // \\?\Volume{...}\  (trailing slash)
    std::wstring letter;     // C:  (may be empty)
    std::wstring label, fs;
    uint64_t size = 0, freeBytes = 0;
    DWORD serial32 = 0;
};
static std::vector<VolInfo> enumVolumes() {
    std::vector<VolInfo> out;
    wchar_t name[MAX_PATH];
    HANDLE f = FindFirstVolumeW(name, MAX_PATH);
    if (f == INVALID_HANDLE_VALUE) return out;
    do {
        VolInfo v; v.guidPath = name;
        wchar_t lab[MAX_PATH] = {0}, fs[MAX_PATH] = {0};
        DWORD ser = 0;
        if (GetVolumeInformationW(name, lab, MAX_PATH, &ser, nullptr, nullptr, fs, MAX_PATH)) {
            v.label = lab; v.fs = fs; v.serial32 = ser;
        }
        ULARGE_INTEGER fr, tot, tf;
        if (GetDiskFreeSpaceExW(name, &fr, &tot, &tf)) { v.size = tot.QuadPart; v.freeBytes = fr.QuadPart; }
        wchar_t paths[1024]; DWORD len = 0;
        if (GetVolumePathNamesForVolumeNameW(name, paths, 1024, &len) && paths[0] && paths[1] == L':')
            v.letter = std::wstring(paths, 2);
        out.push_back(v);
    } while (FindNextVolumeW(f, name, MAX_PATH));
    FindVolumeClose(f);
    return out;
}
static std::wstring spPreferredStore(const std::vector<std::wstring>& guids);   // extra stores fix (store-part code)
static void spKeepHidden(const std::wstring& guid);
static std::wstring findStoreRoot() {           // returns "\\?\Volume{...}\" of SNAPSTORE (the hidden boot/store partition)
    // extra stores fix (2026-12-24): a PC can have TWO SNAPSTORE partitions (an earlier install's store left behind before
    // the reuse fix). The first one Windows listed used to win; now the one the SnapKit Restore boot entry uses wins.
    std::vector<std::wstring> all;
    for (auto& v : enumVolumes())
        if (_wcsicmp(v.label.c_str(), STORE_LABEL) == 0) all.push_back(v.guidPath);
    if (all.size() <= 1) return all.empty() ? L"" : all[0];
    return spPreferredStore(all);
}
static bool fileExists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
static std::wstring pdDir();
static bool readBytes(const std::wstring& path, std::vector<uint8_t>& out, size_t maxLen = 1 << 20);
static bool writeBytes(const std::wstring& path, const void* p, size_t n);
static void secStoreMkdir(const std::wstring& dir);                         // sec fix 1 (SEC_acl.cpp)
static int secStoreAcl(const std::wstring& dir, bool full, bool quiet);
static bool secMkdir(const std::wstring& dir);

// ---------------------------------------------------------------- 0.5b: small config files in %ProgramData%\SnapKit (UTF-8)
static std::wstring trim(std::wstring s) {
    while (!s.empty() && (s.back() == L' ' || s.back() == L'\t' || s.back() == L'\r' || s.back() == L'\n')) s.pop_back();
    size_t i = 0; while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) ++i;
    return s.substr(i);
}
static std::wstring lower(std::wstring s) { for (auto& c : s) c = (wchar_t)towlower(c); return s; }
static std::vector<std::wstring> readLines(const std::wstring& path) {
    std::vector<uint8_t> b; std::vector<std::wstring> out;
    if (!readBytes(path, b, 4u << 20)) return out;
    std::string s(b.begin(), b.end());
    if (s.size() >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) s.erase(0, 3);
    size_t st = 0;
    while (st < s.size()) {
        size_t e = s.find('\n', st); if (e == std::string::npos) e = s.size();
        std::wstring l = trim(fromUtf8(s.substr(st, e - st)));
        if (!l.empty()) out.push_back(l);
        st = e + 1;
    }
    return out;
}
static bool writeLines(const std::wstring& path, const std::vector<std::wstring>& lines) {
    std::string s;
    for (auto& l : lines) { s += toUtf8(l); s += "\r\n"; }
    return writeBytes(path, s.data(), s.size());
}
static std::map<std::wstring, std::wstring> loadSettings() {
    std::map<std::wstring, std::wstring> m;
    for (auto& l : readLines(pdDir() + L"\\settings.ini")) {
        if (l[0] == L'#' || l[0] == L';') continue;
        size_t e = l.find(L'='); if (e == std::wstring::npos) continue;
        m[lower(trim(l.substr(0, e)))] = trim(l.substr(e + 1));
    }
    return m;
}
static std::wstring setting(const std::wstring& key, const std::wstring& def) {
    auto m = loadSettings(); auto it = m.find(key);
    return it == m.end() || it->second.empty() ? def : it->second;
}
static bool saveSetting(const std::wstring& key, const std::wstring& value) {
    auto m = loadSettings(); m[lower(key)] = value;
    std::vector<std::wstring> lines{L"# SnapKit settings - Developed by Anis Ansari - anis.ansari1991@gmail.com"};
    for (auto& kv : m) lines.push_back(kv.first + L"=" + kv.second);
    CreateDirectoryW(pdDir().c_str(), nullptr);
    return writeLines(pdDir() + L"\\settings.ini", lines);
}

// ---------------------------------------------------------------- 0.5b: NAS (SMB share) stores
// Credentials live only in %ProgramData%\SnapKit\nas.dat, encrypted with DPAPI (local machine scope).
struct NasEntry { std::wstring unc, user, pass; };
static bool isUnc(const std::wstring& p) { return p.size() > 2 && p[0] == L'\\' && p[1] == L'\\' && p[2] != L'?' && p[2] != L'.'; }
static std::wstring shareRoot(const std::wstring& unc) {          // \\server\share\a\b -> \\server\share
    size_t a = unc.find(L'\\', 2); if (a == std::wstring::npos) return unc;
    size_t b = unc.find(L'\\', a + 1); return b == std::wstring::npos ? unc : unc.substr(0, b);
}
static std::vector<NasEntry> loadNas() {
    std::vector<NasEntry> out; std::vector<uint8_t> blob, plain;
    if (!readBytes(pdDir() + L"\\nas.dat", blob) || !skc::dpapiUnprotect(blob, plain)) return out;
    std::string s(plain.begin(), plain.end()); SecureZeroMemory(plain.data(), plain.size());
    size_t st = 0;
    while (st < s.size()) {
        size_t e = s.find('\n', st); if (e == std::string::npos) e = s.size();
        std::string l = s.substr(st, e - st); st = e + 1;
        size_t t1 = l.find('\t'), t2 = t1 == std::string::npos ? t1 : l.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;
        out.push_back({fromUtf8(l.substr(0, t1)), fromUtf8(l.substr(t1 + 1, t2 - t1 - 1)), fromUtf8(l.substr(t2 + 1))});
    }
    SecureZeroMemory(&s[0], s.size());
    return out;
}
static bool saveNas(const std::vector<NasEntry>& v) {
    if (v.empty()) { std::wstring f = pdDir() + L"\\nas.dat"; return DeleteFileW(f.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND; }   // DPAPI refuses an empty blob
    std::string s;
    for (auto& e : v) s += toUtf8(e.unc) + "\t" + toUtf8(e.user) + "\t" + toUtf8(e.pass) + "\n";
    std::vector<uint8_t> plain(s.begin(), s.end()), blob;
    SecureZeroMemory(&s[0], s.size());
    bool ok = skc::dpapiProtect(plain, blob);
    SecureZeroMemory(plain.data(), plain.size());
    if (!ok) return false;
    CreateDirectoryW(pdDir().c_str(), nullptr);
    return writeBytes(pdDir() + L"\\nas.dat", blob.data(), blob.size());
}
static DWORD nasConnect(const NasEntry& e) {
    std::wstring root = shareRoot(e.unc);
    NETRESOURCEW nr{}; nr.dwType = RESOURCETYPE_DISK; nr.lpRemoteName = &root[0];
    DWORD rc = WNetAddConnection2W(&nr, e.pass.empty() ? nullptr : e.pass.c_str(), e.user.empty() ? nullptr : e.user.c_str(), CONNECT_TEMPORARY);
    if (rc == ERROR_SESSION_CREDENTIAL_CONFLICT || rc == ERROR_ALREADY_ASSIGNED) rc = 0;   // already connected in this session
    return rc;
}
static std::map<std::wstring, bool> g_nasState;
// a UNC path: connect its share once per process with the saved credentials (if any)
static bool nasReady(const std::wstring& path) {
    if (!isUnc(path)) return true;
    std::wstring key = lower(shareRoot(path));
    auto it = g_nasState.find(key);
    if (it != g_nasState.end()) return it->second;
    bool ok = false;
    for (auto& e : loadNas()) if (lower(shareRoot(e.unc)) == key) { ok = nasConnect(e) == 0; break; }
    if (!ok) ok = fileExists(shareRoot(path) + L"\\");                // open share / current user's access
    g_nasState[key] = ok;
    return ok;
}
static std::wstring nasStoreDir(const std::wstring& unc) {
    std::wstring u = unc; while (!u.empty() && u.back() == L'\\') u.pop_back();
    if (u.size() >= 8 && _wcsicmp(u.c_str() + u.size() - 8, L"\\snapkit") == 0) return u;
    return u + L"\\" + STORE_DIR;
}

// every snapshot store on this PC: the SNAPSTORE partition + every volume (internal HDD, USB HDD, pendrive) marked with
// store-init + every NAS share added with nas-add that is reachable now
static std::wstring readDefaultStore();
static std::map<std::wstring, std::wstring> loadStoreMap();
static std::wstring volumeOf(const std::wstring& path);
static bool skPeMode();
static std::vector<std::wstring> skPeStores(const std::vector<std::wstring>& in);
static std::vector<std::wstring> allStores() {
    std::vector<std::wstring> out;
    for (auto& v : enumVolumes()) {
        if (v.fs.empty()) continue;
        std::wstring d = v.guidPath + STORE_DIR;
        if (_wcsicmp(v.label.c_str(), STORE_LABEL) == 0 || fileExists(d + L"\\" + STORE_MARK)) out.push_back(d);
    }
    for (auto& n : loadNas()) {
        std::wstring d = nasStoreDir(n.unc);
        if (nasReady(d) && fileExists(d + L"\\" + STORE_MARK)) out.push_back(d);
    }
#if SKF_MOVE
    // store folders that are not at a drive root (after store-move to E:\folder, or a per-drive map to one): the default store and the map targets
    std::vector<std::wstring> extra; std::wstring def = readDefaultStore(); if (!def.empty()) extra.push_back(def);
    for (auto& kv : loadStoreMap()) extra.push_back(kv.second);
    auto key = [](const std::wstring& d) -> std::wstring {
        if (d.size() >= 3 && d[1] == L':' && d[2] == L'\\') { std::wstring v = volumeOf(d); if (!v.empty()) return lower(v + d.substr(3)); }
        return lower(d);
    };
    for (auto& d : extra) {
        if (isUnc(d) || !fileExists(d + L"\\" + STORE_MARK)) continue;
        bool dup = false; std::wstring k = key(d);
        for (auto& o : out) if (key(o) == k) { dup = true; break; }
        if (!dup) out.push_back(d);
    }
#endif
    if (skPeMode()) out = skPeStores(out);       // sec fix 3 (H3b): WinPE uses only stores registered to this PC
    return out;
}
static std::wstring configPath() {
    wchar_t pd[MAX_PATH] = {0};
    if (!GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH)) return L"";
    return std::wstring(pd) + L"\\SnapKit\\store.txt";
}
static std::wstring readDefaultStore() {
    auto l = readLines(configPath());
    return l.empty() ? L"" : l[0];
}
static bool writeDefaultStore(const std::wstring& dir) {
    CreateDirectoryW(pdDir().c_str(), nullptr);
    return writeLines(configPath(), {dir});
}
// 0.5b per-drive store map (cross-store on 2-disk PCs): %ProgramData%\SnapKit\stores.map, lines "C:=<store folder>"
static std::map<std::wstring, std::wstring> loadStoreMap() {
    std::map<std::wstring, std::wstring> m;
    for (auto& l : readLines(pdDir() + L"\\stores.map")) {
        size_t e = l.find(L'='); if (e == std::wstring::npos || e < 1) continue;
        m[std::wstring(1, (wchar_t)towupper(l[0])) + L":"] = trim(l.substr(e + 1));
    }
    return m;
}
static bool saveStoreMap(const std::map<std::wstring, std::wstring>& m) {
    std::vector<std::wstring> lines;
    for (auto& kv : m) lines.push_back(kv.first + L"=" + kv.second);
    CreateDirectoryW(pdDir().c_str(), nullptr);
    if (lines.empty()) { DeleteFileW((pdDir() + L"\\stores.map").c_str()); return true; }
    return writeLines(pdDir() + L"\\stores.map", lines);
}
// store used for writing a new snapshot of drive <letter>
static std::wstring resolveStoreDir(const std::wstring& opt, const std::wstring& letter = L"") {
    std::wstring root;
    if (opt.empty() || _wcsicmp(opt.c_str(), L"auto") == 0) {
        if (!letter.empty()) {
            auto m = loadStoreMap(); auto it = m.find(normLetter(letter));
            if (it != m.end() && nasReady(it->second) && fileExists(it->second)) root = it->second;
        }
        if (root.empty()) {
            std::wstring cfg = readDefaultStore();
            if (!cfg.empty() && nasReady(cfg) && fileExists(cfg)) root = cfg;
        }
        if (root.empty()) {
            std::wstring sr = findStoreRoot();
            if (!sr.empty()) { root = sr + STORE_DIR; spKeepHidden(sr); }
            else { auto st = allStores(); if (!st.empty()) root = st[0]; }
        }
        if (root.empty()) { epr(L"ERROR: no snapshot store found. Run SnapKitSetup, 'snapkit store-init <X:>', or pass --store <folder>.\n"); ExitProcess(4); }
    } else if (isUnc(opt)) {
        root = nasStoreDir(opt);
        if (!nasReady(root)) { epr(L"ERROR: the network store %ls cannot be reached (add it with 'snapkit nas-add').\n", opt.c_str()); ExitProcess(4); }
    } else {
        root = opt;
        if (root.size() <= 3 && root.size() >= 2 && root[1] == L':') root = normLetter(root) + L"\\" + STORE_DIR;   // "E:" -> E:\snapkit
    }
    secStoreMkdir(root);
    secStoreAcl(root, false, true);             // sec fix 1 (C2): every store SYSTEM + Administrators only, shield or not
    return root;
}
// stores used for reading (list / verify / restore / delete): all of them when auto
static std::vector<std::wstring> readStores(const std::wstring& opt) {
    if (opt.empty() || _wcsicmp(opt.c_str(), L"auto") == 0) {
        auto st = allStores();
        if (st.empty()) { epr(L"ERROR: no snapshot store found (no SNAPSTORE partition and no drive with a SnapKit store). Connect the USB/second disk that holds the snapshots.\n"); ExitProcess(4); }
        return st;
    }
    return { resolveStoreDir(opt) };
}
// volume GUID path ("\\?\Volume{..}\") of any path
static std::wstring volumeOf(const std::wstring& path) {
    wchar_t vp[MAX_PATH] = {0}, vn[MAX_PATH] = {0};
    if (isUnc(path)) return L"";
    if (!GetVolumePathNameW(path.c_str(), vp, MAX_PATH)) return L"";
    if (wcsncmp(vp, L"\\\\?\\Volume", 10) == 0) return vp;
    if (!GetVolumeNameForVolumeMountPointW(vp, vn, MAX_PATH)) return L"";
    return vn;
}
static std::wstring fsOf(const std::wstring& path) {
    std::wstring v = volumeOf(path); wchar_t fs[64] = {0};
    if (v.empty() || !GetVolumeInformationW(v.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs, 64)) return L"";
    return fs;
}
static uint64_t freeBytesOf(const std::wstring& dir) { ULARGE_INTEGER fr{}; return GetDiskFreeSpaceExW(dir.c_str(), &fr, nullptr, nullptr) ? fr.QuadPart : 0ull; }
static uint64_t totalBytesOf(const std::wstring& dir) { ULARGE_INTEGER fr{}, tot{}; return GetDiskFreeSpaceExW(dir.c_str(), &fr, &tot, nullptr) ? tot.QuadPart : 0ull; }

// ---------------------------------------------------------------- sec fix 6 (audit 2026-12-15 H6): .ski parser bounds
// Every .ski header / record field that a reader uses as a size, count, offset or loop bound is checked here, in one
// place, before it is used: chunk size (power of two, 64 KiB .. 64 MiB), sector + cluster size (power of two, cluster
// <= chunk), total chunks (= ceil(volume / chunk), below 2^28 so the chunk map fits a DWORD and a 32-bit size_t),
// stored chunks (<= total, and each needs a record header inside the file), chunk map (raw size = total * 16 without
// overflow, offset + stored size inside the file, stored size <= zstd bound), terminated text fields, known flag bits,
// PBKDF2 iterations (a huge count would hang the engine) and every record (index < total, raw size = exactly the
// chunk's size, stored size <= chunk + 4 KiB, known flags, encrypted >= 16 bytes, zero chunk stores nothing).
// Order (openImg): magic/version -> sec fix 5 PC seal check of the fixed 4096-byte header (a changed sealed header
// stays exit 47) -> these checks -> only then anything variable-length (password key, record table, chunk map,
// records). A file that fails is refused with exit 49 ("damaged or crafted"), never a crash; wmain also catches
// std::bad_alloc. listImages() keeps such a file in the list (so 'snapkit delete' can still remove it) but shows it
// as incomplete with terminated text, so nothing else (parent lookup, restore menus, GUI, LAN, Telegram) picks it.
#include <new>
#include <stdexcept>
static const int      SK_RC_MALFORMED   = 49;
static const uint32_t SKB_CHUNK_MIN     = 64u << 10, SKB_CHUNK_MAX = 64u << 20;
static const uint64_t SKB_MAX_CHUNKS    = (1ull << 28) - 1;          // < 2^32 / 16
static const uint32_t SKB_PBKDF2_MIN    = 1000, SKB_PBKDF2_MAX = 10000000;
static const uint32_t SKB_STORED_EXTRA  = 4096 + 16;                 // = MAX_STORED_EXTRA (F_chain.cpp)
static bool skPow2(uint64_t v) { return v && !(v & (v - 1)); }
static bool skWzOk(const wchar_t* s, size_t n) { for (size_t i = 0; i < n; ++i) if (!s[i]) return true; return false; }
static uint64_t skFileSize(HANDLE h) { LARGE_INTEGER s; return GetFileSizeEx(h, &s) ? (uint64_t)s.QuadPart : 0; }
// structural check of a .ski header against the real file size; false = refused (why says which field)
static bool skHdrCheck(const SkHeader& H, uint64_t fileSize, std::wstring& why) {
    auto bad = [&](const wchar_t* w) { why = std::wstring(L"bad header field: ") + w; return false; };
    if (memcmp(H.magic, SK_MAGIC, 8) != 0 || !knownVersion(H.version)) return bad(L"magic / version");
    if (H.headerSize != sizeof(SkHeader) || fileSize < sizeof(SkHeader)) return bad(L"header size (file too short?)");
    if (!skPow2(H.chunkSize) || H.chunkSize < SKB_CHUNK_MIN || H.chunkSize > SKB_CHUNK_MAX) return bad(L"chunk size");
    if (!skPow2(H.bytesPerSector) || H.bytesPerSector < 512 || H.bytesPerSector > 65536) return bad(L"sector size");
    if (!skPow2(H.bytesPerCluster) || H.bytesPerCluster < H.bytesPerSector || H.bytesPerCluster > H.chunkSize) return bad(L"cluster size");
    if (H.volumeBytes == 0) return bad(L"volume size");
    uint64_t want = H.volumeBytes / H.chunkSize + ((H.volumeBytes % H.chunkSize) ? 1 : 0);
    if (H.totalChunks != want || H.totalChunks > SKB_MAX_CHUNKS) return bad(L"chunk count");
    if (H.storedChunks > H.totalChunks || H.storedChunks > (fileSize - sizeof(SkHeader)) / sizeof(SkRecord)) return bad(L"stored chunk count");
    if (!skWzOk(H.sourceLetter, 8) || !skWzOk(H.sourceLabel, 64) || !skWzOk(H.description, 128)) return bad(L"text not terminated");
    if (H.attrFlags & ~(uint32_t)(HF_LOCKED | HF_ENCRYPTED)) return bad(L"attribute flags");
    if (H.attrFlags & HF_ENCRYPTED) {
        if (H.encAlg != 1) return bad(L"encryption algorithm");
        if (H.pwIters && (H.pwIters < SKB_PBKDF2_MIN || H.pwIters > SKB_PBKDF2_MAX)) return bad(L"password key iterations");
    }
    if (H.version == SK_VERSION3) {
        if (H.compAlg > CA_ZSTD) return bad(L"compression");
        if (H.mapFlags & ~(uint32_t)(MF_PRESENT | MF_ZSTD | MF_ENC)) return bad(L"map flags");
        if (H.mapFlags & MF_PRESENT) {
            if (H.mapRaw != H.totalChunks * sizeof(MapEnt)) return bad(L"chunk map size");            // no overflow: total < 2^28
            if (H.mapOffset < sizeof(SkHeader) || H.mapOffset > fileSize || H.mapStored > fileSize - H.mapOffset) return bad(L"chunk map offset (past the end of the file)");
            uint64_t lim = (H.mapFlags & MF_ZSTD) ? (uint64_t)ZSTD_compressBound((size_t)H.mapRaw) : H.mapRaw;
            if (H.mapStored > lim + 16 || ((H.mapFlags & MF_ENC) && H.mapStored < 16)) return bad(L"chunk map stored size");
        }
        if (H.usedChunks > H.totalChunks || H.excludedChunks > H.totalChunks) return bad(L"used chunk count");
    }
    return true;
}
// the size a record of chunk idx must decode to (idx < totalChunks of a checked header)
static uint32_t skExpRaw(const SkHeader& H, uint64_t idx) {
    uint64_t at = idx * (uint64_t)H.chunkSize;
    return (uint32_t)std::min<uint64_t>(H.chunkSize, H.volumeBytes > at ? H.volumeBytes - at : 0);
}
// one record header (checked header H); nullptr = ok
static const wchar_t* skRecCheck(const SkHeader& H, const SkRecord& r) {
    if (r.index >= H.totalChunks) return L"record index past the end of the volume";
    if (r.flags & ~(uint32_t)(F_COMPRESSED | F_ZERO | F_ENC | F_ZSTD)) return L"record has unknown flags";
    if ((r.flags & F_COMPRESSED) && (r.flags & F_ZSTD)) return L"record claims two compressions";
    if (r.rawSize != skExpRaw(H, r.index)) return L"record raw size does not fit its chunk";
    if (r.storedSize > H.chunkSize + SKB_STORED_EXTRA) return L"record stored size too large";
    if ((r.flags & F_ZERO) && r.storedSize) return L"empty chunk record with data";
    if (!(r.flags & F_ZERO) && (r.flags & F_ENC) && r.storedSize < 16) return L"encrypted record shorter than its tag";
    if (!(r.flags & (F_ZERO | F_ENC | F_ZSTD | F_COMPRESSED)) && r.storedSize != r.rawSize) return L"plain record size mismatch";
    return nullptr;
}
// header of a .ski file read + checked; 0 = ok, 2 = cannot open/read, SK_RC_MALFORMED = refused
static int skReadHdr(const std::wstring& path, SkHeader& H, std::wstring& why) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"cannot open " + path; return 2; }
    bool rd = readAll(h, &H, sizeof(H)); uint64_t fs = skFileSize(h); CloseHandle(h);
    if (!rd) { memset(&H, 0, sizeof(H)); why = L"not a SnapKit snapshot (file too short): " + path; return SK_RC_MALFORMED; }
    if (!skHdrCheck(H, fs, why)) { why = L"snapshot file is damaged or crafted (" + why + L"): " + path; return SK_RC_MALFORMED; }
    return 0;
}
// listImages(): text fields always terminated (they are printed with %ls by list, GUI, LAN, Telegram, health report);
// a header that fails the check is listed as incomplete, so it is never used, only deletable
static void skListFix(HANDLE h, SkHeader& H) {
    std::wstring why;
    bool ok = skHdrCheck(H, skFileSize(h), why);
    H.sourceLetter[7] = 0; H.sourceLabel[63] = 0; H.description[127] = 0;
    if (!ok) H.complete = 0;
}
// ---------------------------------------------------------------- NTFS geometry + bitmap
static NTFS_VOLUME_DATA_BUFFER ntfsData(HANDLE h) {
    NTFS_VOLUME_DATA_BUFFER d; DWORD br = 0;
    if (!DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &d, sizeof(d), &br, nullptr))
        die(L"FSCTL_GET_NTFS_VOLUME_DATA failed - is the volume NTFS?");
    return d;
}
static std::vector<uint8_t> volumeBitmap(HANDLE h, uint64_t totalClusters) {
    std::vector<uint8_t> bits((size_t)((totalClusters + 7) / 8), 0);
    const DWORD bufSize = 8u << 20;
    std::vector<uint8_t> buf(bufSize);
    STARTING_LCN_INPUT_BUFFER in; in.StartingLcn.QuadPart = 0;
    for (;;) {
        DWORD br = 0;
        BOOL ok = DeviceIoControl(h, FSCTL_GET_VOLUME_BITMAP, &in, sizeof(in), buf.data(), bufSize, &br, nullptr);
        DWORD err = ok ? 0 : GetLastError();
        if (!ok && err != ERROR_MORE_DATA) die(L"FSCTL_GET_VOLUME_BITMAP failed", err);
        auto* vb = (VOLUME_BITMAP_BUFFER*)buf.data();
        uint64_t start = (uint64_t)vb->StartingLcn.QuadPart;
        uint64_t count = (br - offsetof(VOLUME_BITMAP_BUFFER, Buffer)) * 8ull;
        uint64_t avail = (uint64_t)vb->BitmapSize.QuadPart;
        if (count > avail) count = avail;
        // start is always a multiple of 8
        size_t byteOff = (size_t)(start / 8), nbytes = (size_t)((count + 7) / 8);
        if (byteOff + nbytes > bits.size()) nbytes = bits.size() - byteOff;
        memcpy(bits.data() + byteOff, vb->Buffer, nbytes);
        if (ok) break;
        in.StartingLcn.QuadPart = (LONGLONG)(start + count);
    }
    return bits;
}

static std::vector<uint8_t> tryVolumeBitmap(HANDLE h, uint64_t totalClusters) {
    std::vector<uint8_t> bits((size_t)((totalClusters + 7) / 8), 0);
    const DWORD bufSize = 8u << 20;
    std::vector<uint8_t> buf(bufSize);
    STARTING_LCN_INPUT_BUFFER in; in.StartingLcn.QuadPart = 0;
    for (;;) {
        DWORD br = 0;
        BOOL ok = DeviceIoControl(h, FSCTL_GET_VOLUME_BITMAP, &in, sizeof(in), buf.data(), bufSize, &br, nullptr);
        if (!ok && GetLastError() != ERROR_MORE_DATA) return std::vector<uint8_t>();
        auto* vb = (VOLUME_BITMAP_BUFFER*)buf.data();
        uint64_t start = (uint64_t)vb->StartingLcn.QuadPart;
        uint64_t count = (br - offsetof(VOLUME_BITMAP_BUFFER, Buffer)) * 8ull, avail = (uint64_t)vb->BitmapSize.QuadPart;
        if (count > avail) count = avail;
        size_t byteOff = (size_t)(start / 8), nbytes = (size_t)((count + 7) / 8);
        if (byteOff + nbytes > bits.size()) nbytes = bits.size() - byteOff;
        memcpy(bits.data() + byteOff, vb->Buffer, nbytes);
        if (ok) break;
        in.StartingLcn.QuadPart = (LONGLONG)(start + count);
    }
    return bits;
}


// ---------------------------------------------------------------- image list
struct ImgEntry { std::wstring path; SkHeader h; };
static std::vector<ImgEntry> listImages(const std::wstring& dir) {
    std::vector<ImgEntry> out;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((dir + L"\\*.ski").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return out;
    do {
        ImgEntry e; e.path = dir + L"\\" + fd.cFileName;
        HANDLE h = CreateFileW(e.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        bool ok = readAll(h, &e.h, sizeof(e.h)) && memcmp(e.h.magic, SK_MAGIC, 8) == 0;
        if (ok) skListFix(h, e.h);   // sec fix 6 (H6): text terminated, a damaged header is listed as incomplete
        CloseHandle(h);
        if (ok) out.push_back(e);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    std::sort(out.begin(), out.end(), [](const ImgEntry& a, const ImgEntry& b) { return a.h.createdFileTime < b.h.createdFileTime; });
    return out;
}
static std::vector<ImgEntry> listImages(const std::vector<std::wstring>& dirs) {
    std::vector<ImgEntry> out;
    for (auto& d : dirs) { auto v = listImages(d); out.insert(out.end(), v.begin(), v.end()); }
    std::sort(out.begin(), out.end(), [](const ImgEntry& a, const ImgEntry& b) { return a.h.createdFileTime < b.h.createdFileTime; });
    return out;
}

// ---------------------------------------------------------------- 0.5a: restore password, recovery key, encryption keys
// Files:
//   %ProgramData%\SnapKit\auth.dat      password verifier + master key (MK) wrapped by password key and by recovery key
//   <every store>\snapkit\auth.dat      copy of the same, so the WinPE restore menu can check the password
//   %ProgramData%\SnapKit\recovery.key  per-PC recovery key (RK), DPAPI local-machine protected (never in a store)
//   %ProgramData%\SnapKit\reset.req     pending reset request (single use)
// Encrypted snapshot: random data key (DK) -> wrapped by MK; MK -> wrapped by password key AND by RK (both in the header).
static const char*    AUTH_MAGIC   = "SKAUTH01";
static const uint32_t PBKDF2_ITERS = 600000;   // sec fix 16 (M5): OWASP 2023 (was 150000); each file keeps its own count
enum : uint32_t { AF_PASSWORD = 1 };
#pragma pack(push, 1)
struct SkAuth {
    char     magic[8];
    uint32_t version;
    uint32_t flags;
    uint8_t  installId[8];
    uint8_t  salt[16];
    uint32_t iters;
    uint8_t  verifier[32];        // SHA-256("SKVERIFY" | PBKDF2(password))
    uint8_t  mkId[8];
    uint8_t  mkByPw[60];
    uint8_t  rkId[8];
    uint8_t  mkByRk[60];
    uint8_t  reserved[512 - 8 - 4 - 4 - 8 - 16 - 4 - 32 - 8 - 60 - 8 - 60];
};
#pragma pack(pop)
static_assert(sizeof(SkAuth) == 512, "auth size");

static std::wstring pdDirRaw() {
    wchar_t pd[MAX_PATH] = {0};
    if (!GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH)) return L"";
    return std::wstring(pd) + L"\\SnapKit";
}
static bool readBytes(const std::wstring& path, std::vector<uint8_t>& out, size_t maxLen) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    if ((uint64_t)sz.QuadPart > maxLen) { CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    bool ok = out.empty() || readAll(h, out.data(), (DWORD)out.size());
    CloseHandle(h);
    return ok;
}
static bool loadAuthFrom(const std::wstring& path, SkAuth& a) {
    std::vector<uint8_t> b;
    if (!readBytes(path, b) || b.size() != sizeof(SkAuth)) return false;
    memcpy(&a, b.data(), sizeof(a));
    return memcmp(a.magic, AUTH_MAGIC, 8) == 0 && a.version == 1;
}
// ProgramData first (running Windows), then the copies in the stores (WinPE / Rescue USB)
static bool loadAuth(SkAuth& a);
static void saveAuth(const SkAuth& a);
static bool loadAuthLegacy(SkAuth& a) {
    std::wstring pd = pdDir();
    if (!pd.empty() && loadAuthFrom(pd + L"\\auth.dat", a)) return true;
    for (auto& d : allStores()) if (loadAuthFrom(d + L"\\auth.dat", a)) return true;
    return false;
}
static void saveAuthLegacy(const SkAuth& a) {
    std::wstring pd = pdDir();
    if (!pd.empty()) { CreateDirectoryW(pd.c_str(), nullptr); if (!writeBytes(pd + L"\\auth.dat", &a, sizeof(a))) die(L"write auth.dat"); }
    for (auto& d : allStores()) if (!writeBytes(d + L"\\auth.dat", &a, sizeof(a))) epr(L"WARNING: could not update %ls\\auth.dat\n", d.c_str());
}
static bool kekFor(const std::wstring& pw, const uint8_t salt[16], uint32_t iters, uint8_t kek[32]) {
    std::string u = toUtf8(pw);
    return skc::pbkdf2(u.data(), u.size(), salt, 16, iters, kek, 32);
}
static void verifierOf(const uint8_t kek[32], uint8_t out[32]) {
    uint8_t b[40]; memcpy(b, "SKVERIFY", 8); memcpy(b + 8, kek, 32); skc::sha256(b, 40, out);
}
static bool checkPw(const SkAuth& a, const std::wstring& pw, uint8_t kek[32]) {
    if (!(a.flags & AF_PASSWORD) || !a.iters || a.iters > 10000000u) return false;   // sec fix 16: a crafted count cannot hang the PC
    uint8_t v[32];
    if (!kekFor(pw, a.salt, a.iters, kek)) return false;
    verifierOf(kek, v);
    return skc::ctEqual(v, a.verifier, 32);
}
static void rkIdOf(const uint8_t rk[32], uint8_t id[8]) {
    uint8_t b[38], h[32]; memcpy(b, "SKRKID", 6); memcpy(b + 6, rk, 32); skc::sha256(b, 38, h); memcpy(id, h, 8);
}
static bool loadRk(uint8_t rk[32]) {
    std::wstring pd = pdDir(); std::vector<uint8_t> blob, plain;
    if (pd.empty() || !readBytes(pd + L"\\recovery.key", blob) || !skc::dpapiUnprotect(blob, plain) || plain.size() != 32) return false;
    memcpy(rk, plain.data(), 32); SecureZeroMemory(plain.data(), plain.size());
    return true;
}
static bool createRk(uint8_t rk[32]) {
    std::wstring pd = pdDir(); if (pd.empty()) return false;
    CreateDirectoryW(pd.c_str(), nullptr);
    std::vector<uint8_t> plain(32), blob;
    if (!skc::randomBytes(plain.data(), 32) || !skc::dpapiProtect(plain, blob)) return false;
    if (!writeBytes(pd + L"\\recovery.key", blob.data(), blob.size())) return false;
    memcpy(rk, plain.data(), 32); SecureZeroMemory(plain.data(), 32);
    return true;
}
// MK through the recovery key (no password needed: scheduled snapshots, reset)
static bool mkByRecovery(const SkAuth& a, uint8_t mk[32]) {
    uint8_t rk[32], id[8];
    if (isZero(a.mkId, 8) || !loadRk(rk)) return false;
    rkIdOf(rk, id);
    bool ok = memcmp(id, a.rkId, 8) == 0 && skc::unwrapKey(rk, a.mkByRk, "SKMK-RK", mk);
    SecureZeroMemory(rk, 32);
    return ok;
}

// ---------------------------------------------------------------- password input
static bool stdinIsConsole() { DWORD m = 0; return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &m) != 0; }
static bool readHidden(const wchar_t* prompt, std::wstring& out) {
    HANDLE hi = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0;
    if (!GetConsoleMode(hi, &mode)) return false;
    HANDLE ho = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    DWORD w = 0;
    if (ho != INVALID_HANDLE_VALUE) WriteConsoleW(ho, prompt, (DWORD)wcslen(prompt), &w, nullptr);
    SetConsoleMode(hi, (mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    wchar_t buf[256] = {0}; DWORD n = 0;
    BOOL ok = ReadConsoleW(hi, buf, 255, &n, nullptr);
    SetConsoleMode(hi, mode);
    if (ho != INVALID_HANDLE_VALUE) { WriteConsoleW(ho, L"\r\n", 2, &w, nullptr); CloseHandle(ho); }
    if (!ok) return false;
    out.assign(buf, n);
    while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n')) out.pop_back();
    SecureZeroMemory(buf, sizeof(buf));
    return true;
}
// "hex:<utf8 bytes as hex>" (used by the WinPE scripts so no cmd special character can break it) or plain text
static std::wstring decodePwText(const std::wstring& v) {
    if (v.size() >= 4 && _wcsnicmp(v.c_str(), L"hex:", 4) == 0) {
        std::vector<uint8_t> b;
        if (skc::hexDec(toUtf8(v.substr(4)), b)) return fromUtf8(std::string(b.begin(), b.end()));
    }
    return v;
}
static bool envPassword(const wchar_t* name, std::wstring& pw) {
    wchar_t buf[1024] = {0};
    DWORD n = GetEnvironmentVariableW(name, buf, 1024);
    if (!n || n >= 1024) return false;
    pw = decodePwText(buf);
    return true;
}
static bool getPassword(std::wstring& pw, const wchar_t* prompt, bool* interactive = nullptr) {
    if (interactive) *interactive = false;
    if (g_opt.havePassword) { pw = g_opt.password; return true; }
    if (envPassword(L"SK_PASSWORD", pw)) { g_opt.password = pw; g_opt.havePassword = true; return true; }
    if (stdinIsConsole() && readHidden(prompt, pw)) { if (interactive) *interactive = true; return true; }
    return false;
}
// 0 = allowed (no password set, or correct password), 20 = refused
static int requirePassword(const wchar_t* action) {
    SkAuth a;
    if (!loadAuth(a) || !(a.flags & AF_PASSWORD)) return 0;
    for (int tries = 0; tries < 3; ++tries) {
        std::wstring pw; bool inter = false;
        if (!getPassword(pw, L"SnapKit restore password: ", &inter)) {
            epr(L"ERROR: %ls needs the restore password (use --password, SK_PASSWORD, or run it in a console).\n", action);
            return 20;
        }
        uint8_t kek[32];
        if (checkPw(a, pw, kek)) { g_opt.password = pw; g_opt.havePassword = true; SecureZeroMemory(kek, 32); return 0; }
        epr(L"ERROR: wrong restore password.\n");
        g_opt.havePassword = false;
        if (!inter) return 20;
    }
    return 20;
}
static bool newPasswordInput(std::wstring& nw) {
    if (g_opt.haveNew) { nw = g_opt.newPassword; return true; }
    if (envPassword(L"SK_NEW_PASSWORD", nw)) return true;
    if (!stdinIsConsole()) return false;
    std::wstring a, b;
    if (!readHidden(L"New restore password: ", a) || !readHidden(L"Repeat the new password: ", b)) return false;
    if (a != b) { epr(L"ERROR: the two passwords are different.\n"); return false; }
    nw = a; return true;
}

// ---------------------------------------------------------------- header rewrite (label, lock, key slots)
static bool rewriteHeader(const std::wstring& path, const std::function<void(SkHeader&)>& f) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    if (attr & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    bool ok = false; SkHeader H;
    if (h != INVALID_HANDLE_VALUE) {
        if (readAll(h, &H, sizeof(H)) && memcmp(H.magic, SK_MAGIC, 8) == 0) {
            f(H);
            ok = seekTo(h, 0) && writeAll(h, &H, sizeof(H));
            FlushFileBuffers(h);
        }
        CloseHandle(h);
    } else H.attrFlags = (attr & FILE_ATTRIBUTE_READONLY) ? HF_LOCKED : 0;
    // a locked snapshot is also read-only on disk, so Explorer / del refuse it too
    DWORD na = GetFileAttributesW(path.c_str());
    if (na != INVALID_FILE_ATTRIBUTES) {
        bool locked = ok ? (H.attrFlags & HF_LOCKED) != 0 : (attr & FILE_ATTRIBUTE_READONLY) != 0;
        SetFileAttributesW(path.c_str(), locked ? (na | FILE_ATTRIBUTE_READONLY) : (na & ~FILE_ATTRIBUTE_READONLY));
    }
    return ok;
}
// copy the current password / recovery slots of the auth file into every encrypted snapshot that uses its master key
static void updateSnapshotSlots(const SkAuth& a) {
    int n = 0;
    for (auto& d : allStores()) for (auto& e : listImages(d)) {
        if (!(e.h.attrFlags & HF_ENCRYPTED) || memcmp(e.h.mkId, a.mkId, 8) != 0) continue;
        if (rewriteHeader(e.path, [&](SkHeader& H) {
                if (a.flags & AF_PASSWORD) { memcpy(H.pwSalt, a.salt, 16); H.pwIters = a.iters; memcpy(H.mkByPw, a.mkByPw, 60); }
                else { memset(H.pwSalt, 0, 16); H.pwIters = 0; memset(H.mkByPw, 0, 60); }
                if (!isZero(a.rkId, 8)) { memcpy(H.rkId, a.rkId, 8); memcpy(H.mkByRk, a.mkByRk, 60); }
            })) ++n;
    }
    if (n) pr(L"Updated the key slots of %d encrypted snapshot(s).\n", n);
}

// ---------------------------------------------------------------- unlock + chunk decode
static bool unlockImage(const SkHeader& H, uint8_t dk[32], std::wstring& why) {
    uint8_t mk[32]; bool have = false;
    if (!g_opt.noRecovery) {
        uint8_t rk[32], id[8];
        if (loadRk(rk)) {
            rkIdOf(rk, id);
            if (memcmp(id, H.rkId, 8) == 0 && skc::unwrapKey(rk, H.mkByRk, "SKMK-RK", mk)) have = true;
            SecureZeroMemory(rk, 32);
        }
    }
    if (!have) {
        std::wstring pw;
        if (!getPassword(pw, L"Password of the encrypted snapshot: ")) { why = L"this snapshot is encrypted - the restore password is needed (--password or SK_PASSWORD)"; return false; }
        uint8_t kek[32];
        if (H.pwIters && kekFor(pw, H.pwSalt, H.pwIters, kek) && skc::unwrapKey(kek, H.mkByPw, "SKMK-PW", mk)) have = true;
        else {
            SkAuth a;
            if (loadAuth(a) && memcmp(a.mkId, H.mkId, 8) == 0 && checkPw(a, pw, kek) && skc::unwrapKey(kek, a.mkByPw, "SKMK-PW", mk)) have = true;
        }
        SecureZeroMemory(kek, 32);
        if (!have) { why = L"wrong password for the encrypted snapshot"; g_opt.havePassword = false; return false; }
        g_opt.password = pw; g_opt.havePassword = true;
    }
    bool ok = skc::unwrapKey(mk, H.dkByMk, "SKDK", dk);
    SecureZeroMemory(mk, 32);
    if (!ok) why = L"the key block of this snapshot is damaged";
    return ok;
}

// ---------------------------------------------------------------- sec fix 1 (audit 2026-12-15 C1 + C2): protected folders + secrets bound to this PC
// %ProgramData%\SnapKit, %ProgramData%\SnapKitLicense and every snapshot store (hidden SNAPSTORE, second disk, USB, NAS
// folder) are owned by Administrators and carry a PROTECTED DACL: SYSTEM + Administrators full control, nobody else
// (no Users / Authenticated Users / Everyone). Nothing else needs them: the window app is requireAdministrator, every
// scheduled task runs as SYSTEM, and the boot restore screen / Rescue USB / hwfix run as SYSTEM in WinPE.
// - every engine start: quick check of the ProgramData folders (owner + DACL); wrong -> repaired (whole tree)
// - first start after an upgrade (no security.v1 marker) and "snapkit secure" (install + update): ProgramData + every
//   store + SNAPSTORE boot files, then old secrets re-wrapped
// - a folder pre-created by a normal user (squat): ownership taken, everything locked, every item that a non-admin
//   account owns is moved to a quarantine-<time> folder (SnapKit never reads it), links inside are removed (never followed)
// - config writes: random temp name created with CREATE_NEW next to the file, then renamed over it (no predictable .tmp)
// - secrets: "SKP2" DPAPI blobs with a per-PC entropy key (machine.key, admin-only folder); old blobs still open
#include <lm.h>
static std::wstring pdDirRaw();
static const wchar_t* SEC_ACE_SYBA = L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
static std::wstring g_secLog;                       // what the start check did (shown by "snapkit secure")
static bool secInPE() {
    HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0, KEY_READ, &k) == ERROR_SUCCESS) { RegCloseKey(k); return true; }
    return false;
}
static bool secSidIs(PSID s, WELL_KNOWN_SID_TYPE t) {
    BYTE b[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof(b);
    return s && IsValidSid(s) && CreateWellKnownSid(t, nullptr, b, &n) && EqualSid(s, (PSID)b);
}
static bool secIsAdmin() {                         // elevated administrator or SYSTEM
    static int c = -1; if (c >= 0) return c == 1;
    BYTE b[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof(b); BOOL m = FALSE;
    c = (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, b, &n) && CheckTokenMembership(nullptr, (PSID)b, &m) && m) ? 1 : 0;
    if (!c) { n = sizeof(b); m = FALSE; c = (CreateWellKnownSid(WinLocalSystemSid, nullptr, b, &n) && CheckTokenMembership(nullptr, (PSID)b, &m) && m) ? 1 : 0; }
    return c == 1;
}
// SeTakeOwnership + SeRestore (+ SeBackup) only while a folder is being repaired; afterwards each one is put back
// exactly as it was (other parts of SnapKit switch SeBackup / SeRestore on for their own work)
static void secPrivs(bool on) {
    static int depth = 0; static TOKEN_PRIVILEGES saved[3]; static bool have[3];
    if (on && depth++ > 0) return;
    if (!on && (depth == 0 || --depth > 0)) return;
    HANDLE t; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    const wchar_t* names[3] = {SE_TAKE_OWNERSHIP_NAME, SE_RESTORE_NAME, SE_BACKUP_NAME};
    for (int i = 0; i < 3; ++i) {
        if (on) {
            TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1; have[i] = false;
            if (!LookupPrivilegeValueW(nullptr, names[i], &tp.Privileges[0].Luid)) continue;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; DWORD len = sizeof(saved[i]);
            have[i] = AdjustTokenPrivileges(t, FALSE, &tp, sizeof(saved[i]), &saved[i], &len) && GetLastError() == ERROR_SUCCESS;
        } else if (have[i] && saved[i].PrivilegeCount) AdjustTokenPrivileges(t, FALSE, &saved[i], 0, nullptr, nullptr);
    }
    CloseHandle(t);
}
// owner that may own SnapKit files: SYSTEM, Administrators, TrustedInstaller, or an account in the local Administrators group
static bool secTrustedOwner(PSID o) {
    if (!o || !IsValidSid(o)) return false;
    if (secSidIs(o, WinLocalSystemSid) || secSidIs(o, WinBuiltinAdministratorsSid)) return true;
    PSID ti = nullptr;
    if (ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &ti)) { bool e = EqualSid(o, ti) != 0; LocalFree(ti); if (e) return true; }
    static std::vector<std::vector<BYTE>> admins; static bool loaded = false;
    if (!loaded) {
        loaded = true;
        BYTE ba[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof(ba); wchar_t name[256], dom[256]; DWORD nn = 256, dn = 256; SID_NAME_USE use;
        if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, ba, &n) && LookupAccountSidW(nullptr, ba, name, &nn, dom, &dn, &use)) {
            LOCALGROUP_MEMBERS_INFO_0* buf = nullptr; DWORD rd = 0, tot = 0;
            if (NetLocalGroupGetMembers(nullptr, name, 0, (LPBYTE*)&buf, MAX_PREFERRED_LENGTH, &rd, &tot, nullptr) == NERR_Success && buf) {
                for (DWORD i = 0; i < rd; ++i) if (buf[i].lgrmi0_sid && IsValidSid(buf[i].lgrmi0_sid)) {
                    DWORD l = GetLengthSid(buf[i].lgrmi0_sid); admins.emplace_back((BYTE*)buf[i].lgrmi0_sid, (BYTE*)buf[i].lgrmi0_sid + l);
                }
                NetApiBufferFree(buf);
            }
        }
    }
    for (auto& a : admins) if (EqualSid(o, (PSID)a.data())) return true;
    // an account that is an administrator through a group (for example a domain admin): ask Windows, nested groups included
    static std::map<std::wstring, bool> cache;
    LPWSTR ss = nullptr; if (!ConvertSidToStringSidW(o, &ss)) return false;
    std::wstring key = ss; LocalFree(ss);
    auto it = cache.find(key); if (it != cache.end()) return it->second;
    bool adm = false;
    wchar_t name[256], dom[256], ba[256], bd[256]; DWORD nn = 256, dn = 256, bn = 256, bdn = 256; SID_NAME_USE use, u2;
    BYTE bsid[SECURITY_MAX_SID_SIZE]; DWORD bs = sizeof(bsid);
    if (LookupAccountSidW(nullptr, o, name, &nn, dom, &dn, &use) && use == SidTypeUser &&
        CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, bsid, &bs) && LookupAccountSidW(nullptr, bsid, ba, &bn, bd, &bdn, &u2)) {
        std::wstring acct = std::wstring(dom) + L"\\" + name;
        LOCALGROUP_USERS_INFO_0* g = nullptr; DWORD rd = 0, tot = 0;
        if (NetUserGetLocalGroups(nullptr, acct.c_str(), 0, LG_INCLUDE_INDIRECT, (LPBYTE*)&g, MAX_PREFERRED_LENGTH, &rd, &tot) == NERR_Success && g) {
            for (DWORD i = 0; i < rd; ++i) if (g[i].lgrui0_name && _wcsicmp(g[i].lgrui0_name, ba) == 0) adm = true;
            NetApiBufferFree(g);
        }
    }
    cache[key] = adm;
    return adm;
}
static std::wstring secSidStr(PSID s) { LPWSTR p = nullptr; std::wstring r; if (s && ConvertSidToStringSidW(s, &p)) { r = p; LocalFree(p); } return r; }
// security descriptor of an open handle (owner + DACL)
static bool secGetSd(HANDLE h, std::vector<BYTE>& sd) {
    DWORD need = 0; sd.assign(512, 0);
    if (GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need)) return true;
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !need) return false;
    sd.assign(need, 0);
    return GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd.data(), (DWORD)sd.size(), &need) != 0;
}
static PSID secOwnerOf(std::vector<BYTE>& sd) { PSID o = nullptr; BOOL d = FALSE; return GetSecurityDescriptorOwner(sd.data(), &o, &d) ? o : nullptr; }
// protected, and every allow entry is SYSTEM / Administrators (or the NAS account that owns a network store)
static bool secDaclOk(std::vector<BYTE>& sd, PSID extra) {
    SECURITY_DESCRIPTOR_CONTROL c = 0; DWORD rev = 0;
    if (!GetSecurityDescriptorControl(sd.data(), &c, &rev) || !(c & SE_DACL_PROTECTED)) return false;
    BOOL present = FALSE, def = FALSE; PACL d = nullptr;
    if (!GetSecurityDescriptorDacl(sd.data(), &present, &d, &def) || !present || !d) return false;
    for (DWORD i = 0; i < d->AceCount; ++i) {
        ACE_HEADER* h = nullptr; if (!GetAce(d, i, (LPVOID*)&h)) return false;
        if (h->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (h->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        PSID s = (PSID)&((ACCESS_ALLOWED_ACE*)h)->SidStart;
        if (!(secSidIs(s, WinLocalSystemSid) || secSidIs(s, WinBuiltinAdministratorsSid) || (extra && EqualSid(s, extra)))) return false;
    }
    return true;
}
static HANDLE secOpen(const std::wstring& p, DWORD access) {   // never follows a link
    return CreateFileW(p.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}
// low-level set (no automatic propagation through the tree, so a planted junction is never followed)
static bool secSet(HANDLE h, const std::wstring& sddl, bool setOwner, bool prot) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION | (setOwner ? OWNER_SECURITY_INFORMATION : 0);
    BOOL ok = SetKernelObjectSecurity(h, si | (prot ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION), sd);
    if (!ok && GetLastError() == ERROR_INVALID_PARAMETER) ok = SetKernelObjectSecurity(h, si, sd);
    LocalFree(sd);
    return ok != 0;
}
struct SecStats { int items = 0, links = 0, untrusted = 0, quarantined = 0, failed = 0; };
static std::wstring secStamp() { SYSTEMTIME t; GetLocalTime(&t); wchar_t b[32]; swprintf(b, 32, L"%04u%02u%02u-%02u%02u%02u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond); return b; }
// lock every item under dir: owner Administrators (local disks), entries inherited from the locked parent only.
// Links (junction / symlink) planted inside are deleted, never followed. Items a non-admin owns go to quarantine (if given).
static void secLockTree(const std::wstring& dir, int depth, bool setOwner, const std::wstring& extraAce, const std::wstring& quarantine, SecStats& st) {
    if (depth > 16) return;
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    std::vector<WIN32_FIND_DATAW> items;
    do { if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) items.push_back(fd); } while (FindNextFileW(f, &fd));
    FindClose(f);
    for (auto& it : items) {
        std::wstring p = dir + L"\\" + it.cFileName;
        HANDLE h = secOpen(p, READ_CONTROL | WRITE_DAC | WRITE_OWNER | DELETE);
        if (h == INVALID_HANDLE_VALUE) { ++st.failed; continue; }
        ++st.items;
        BY_HANDLE_FILE_INFORMATION bi{}; GetFileInformationByHandle(h, &bi);
        bool isDir = (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if ((bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && (it.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT || it.dwReserved0 == IO_REPARSE_TAG_SYMLINK)) {
            FILE_DISPOSITION_INFO di{TRUE};                     // delete the link itself (the target is not touched)
            if (!SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof(di))) ++st.failed;
            CloseHandle(h); ++st.links; continue;
        }
        std::vector<BYTE> sd; bool trusted = secGetSd(h, sd) && secTrustedOwner(secOwnerOf(sd));
        std::wstring sddl = std::wstring(setOwner ? L"O:BA" : L"") + (isDir ? L"D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)" : L"D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)");
        if (!extraAce.empty()) sddl += isDir ? L"(A;OICIID;FA;;;" + extraAce + L")" : L"(A;ID;FA;;;" + extraAce + L")";
        if (!secSet(h, sddl, setOwner, false)) ++st.failed;
        CloseHandle(h);
        bool isLinkDir = (bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;   // other reparse kinds (dedup, cloud files): ACL only
        if (isDir && !isLinkDir) secLockTree(p, depth + 1, setOwner, extraAce, quarantine, st);
        if (!trusted) {
            ++st.untrusted;
            bool isQ = depth == 0 && _wcsnicmp(it.cFileName, L"quarantine-", 11) == 0;
            if (!quarantine.empty() && !isQ) {
                CreateDirectoryW(quarantine.c_str(), nullptr);        // inside the locked folder: inherits SYSTEM + Administrators only
                std::wstring to = quarantine + L"\\" + it.cFileName;
                for (int i = 2; fileExists(to) && i < 1000; ++i) to = quarantine + L"\\" + std::to_wstring(i) + L"-" + it.cFileName;
                if (MoveFileExW(p.c_str(), to.c_str(), 0)) ++st.quarantined; else ++st.failed;
            }
        }
    }
}
// the folder itself: owner Administrators + protected DACL. Refuses a folder that is a link.
static bool secLockRoot(const std::wstring& dir, bool setOwner, const std::wstring& extraAce) {
    HANDLE h = secOpen(dir, READ_CONTROL | WRITE_DAC | WRITE_OWNER);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION bi{}; GetFileInformationByHandle(h, &bi);
    if (!(bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) { CloseHandle(h); SetLastError(ERROR_REPARSE_TAG_MISMATCH); return false; }
    std::wstring sddl = std::wstring(setOwner ? L"O:BA" : L"") + L"D:P" + SEC_ACE_SYBA + (extraAce.empty() ? L"" : L"(A;OICI;FA;;;" + extraAce + L")");
    bool ok = secSet(h, sddl, setOwner, true);
    CloseHandle(h);
    return ok;
}
// second way for the folder itself (used only if the low-level set above did not leave it protected; by then the
// links inside were already removed, so the propagation this API does cannot be led out of the folder)
static bool secLockRootHigh(const std::wstring& dir) {
    HANDLE h = secOpen(dir, READ_CONTROL | WRITE_DAC | WRITE_OWNER);
    if (h == INVALID_HANDLE_VALUE) return false;
    PSECURITY_DESCRIPTOR sd = nullptr; bool ok = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW((std::wstring(L"O:BAD:P") + SEC_ACE_SYBA).c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        PSID o = nullptr; BOOL d = FALSE; PACL dacl = nullptr; BOOL pr_ = FALSE;
        GetSecurityDescriptorOwner(sd, &o, &d); GetSecurityDescriptorDacl(sd, &pr_, &dacl, &d);
        ok = SetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, o, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        LocalFree(sd);
    }
    CloseHandle(h);
    return ok;
}
// 0 = already protected, 1 = repaired now, -1 = cannot open, -2 = is a link, -3 = owner or DACL still wrong after repair
static int secCheckDir(const std::wstring& dir, bool* ownerOk = nullptr) {
    HANDLE h = secOpen(dir, READ_CONTROL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION bi{}; GetFileInformationByHandle(h, &bi);
    std::vector<BYTE> sd; bool got = secGetSd(h, sd); CloseHandle(h);
    if (bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) return -2;
    bool oo = got && secTrustedOwner(secOwnerOf(sd));
    if (ownerOk) *ownerOk = oo;
    return got && oo && secDaclOk(sd, nullptr) ? 0 : -3;
}
static void secLogLine(const std::wstring& l) {
    g_secLog += l + L"\n";
    std::wstring pd = pdDirRaw(); if (pd.empty()) return;
    HANDLE h = CreateFileW((pd + L"\\security.log").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    std::string s = toUtf8(secStamp() + L" " + l) + "\r\n"; DWORD w; WriteFile(h, s.data(), (DWORD)s.size(), &w, nullptr); CloseHandle(h);
}
// create a folder that is protected from the first moment (no window where it inherits ProgramData's "Users: create")
static bool secMkdir(const std::wstring& dir) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE};
    std::wstring sddl = std::wstring(L"D:P") + SEC_ACE_SYBA;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr)) return CreateDirectoryW(dir.c_str(), nullptr) != 0;
    BOOL ok = CreateDirectoryW(dir.c_str(), &sa); DWORD e = GetLastError();
    LocalFree(sa.lpSecurityDescriptor); SetLastError(e);
    return ok != 0;
}
// ProgramData folder (SnapKit or SnapKitLicense): create protected, or check and repair. full = repair the whole tree anyway.
static int secEnsureDir(const std::wstring& dir, bool quarantine, bool full) {
    if (secMkdir(dir)) return 0;
    if (GetLastError() != ERROR_ALREADY_EXISTS) return -1;
    bool ownerOk = true; int c = secCheckDir(dir, &ownerOk);
    if (c == 0 && !full) return 0;
    if (c == -2) {                                   // the folder itself was replaced by a link (pre-install squat): remove the link, start clean
        RemoveDirectoryW(dir.c_str());
        secLogLine(L"WARNING: " + dir + L" was a link made by someone else - removed, folder created again");
        return secMkdir(dir) ? 1 : -2;
    }
    secPrivs(true);
    bool ok = secLockRoot(dir, true, L"");
    SecStats st;
    if (ok) secLockTree(dir, 0, true, L"", quarantine ? dir + L"\\quarantine-" + secStamp() : L"", st);
    int after = secCheckDir(dir);
    if (after != 0 && after != -2) { secLockRootHigh(dir); after = secCheckDir(dir); }
    secPrivs(false);
    if (c != 0 || st.untrusted || st.links || st.failed)
        secLogLine(dir + L": " + (c == 0 ? L"re-checked" : ownerOk ? L"open permissions repaired" : L"owned by a non-admin account (squat) - ownership taken") +
                   L", " + std::to_wstring(st.items) + L" item(s) locked, " + std::to_wstring(st.quarantined) + L" moved to quarantine, " +
                   std::to_wstring(st.links) + L" link(s) removed" + (st.failed ? L", " + std::to_wstring(st.failed) + L" FAILED" : L""));
    return after == 0 ? 1 : -3;
}
static bool secStartDone = false;
static void secStartup(bool full);
static std::wstring pdDir() {
    std::wstring p = pdDirRaw();
    if (!secStartDone && !p.empty()) secStartup(false);
    return p;
}

// ---- secrets: per-PC entropy key (machine.key) for the "SKP2" DPAPI form (see sk_crypto.cpp)
static std::wstring secRandHex(int bytes) {
    std::vector<uint8_t> r(bytes); if (!skc::randomBytes(r.data(), r.size())) { LARGE_INTEGER q; QueryPerformanceCounter(&q); memcpy(r.data(), &q, std::min<size_t>(8, r.size())); }
    std::wstring s; wchar_t b[3]; for (auto c : r) { swprintf(b, 3, L"%02x", c); s += b; } return s;
}
// temp file next to the target: random name, CREATE_NEW (fails if anything already has that name), never a link
static HANDLE secCreateTemp(const std::wstring& path, std::wstring& tmp) {
    for (int i = 0; i < 8; ++i) {
        tmp = path + L"." + secRandHex(8) + L".sktmp";
        HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS) return h;
    }
    return INVALID_HANDLE_VALUE;
}
static bool writeBytes(const std::wstring& path, const void* p, size_t n) {
    std::wstring tmp; HANDLE h = secCreateTemp(path, tmp);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = writeAll(h, p, (DWORD)n); FlushFileBuffers(h); CloseHandle(h);
    if (ok) ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileW(tmp.c_str());
    return ok;
}
static bool secEntropy(std::vector<uint8_t>& out, bool create) {
    static std::vector<uint8_t> cache;
    if (cache.size() == 32) { out = cache; return true; }
    std::wstring pd = pdDirRaw(); if (pd.empty() || secInPE()) return false;
    std::wstring f = pd + L"\\machine.key";
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::vector<uint8_t> blob, plain;
        if (readBytes(f, blob, 4096)) {
            if (skc::dpapiUnprotectRaw(blob, plain) && plain.size() == 32) { cache = plain; out = plain; SecureZeroMemory(plain.data(), plain.size()); return true; }
            return false;                               // there but unreadable: never replace it (that would orphan every secret)
        }
        if (!create || fileExists(f)) return false;
        plain.assign(32, 0);
        if (!skc::randomBytes(plain.data(), 32) || !skc::dpapiProtectRaw(plain, blob)) return false;
        SecureZeroMemory(plain.data(), 32);
        std::wstring tmp; HANDLE h = secCreateTemp(f, tmp);
        if (h == INVALID_HANDLE_VALUE) return false;
        bool ok = writeAll(h, blob.data(), (DWORD)blob.size()); FlushFileBuffers(h); CloseHandle(h);
        if (!ok || !MoveFileExW(tmp.c_str(), f.c_str(), MOVEFILE_WRITE_THROUGH)) DeleteFileW(tmp.c_str());   // no replace: another SnapKit made it first -> read theirs
    }
    return false;
}
// re-wrap secrets written by SnapKit 0.3 - 0.7 (raw machine DPAPI) in the SKP2 form. Plain text never touches the disk.
static int secMigrateDir(const std::wstring& dir, int depth) {
    if (depth > 2) return 0;
    int n = 0; WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;
    std::vector<WIN32_FIND_DATAW> items;
    do { if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) items.push_back(fd); } while (FindNextFileW(f, &fd));
    FindClose(f);
    for (auto& it : items) {
        std::wstring p = dir + L"\\" + it.cFileName;
        if (it.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (it.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (_wcsnicmp(it.cFileName, L"quarantine-", 11) && _wcsicmp(it.cFileName, L"update")) n += secMigrateDir(p, depth + 1);
            continue;
        }
        if (depth == 0 && _wcsicmp(it.cFileName, L"machine.key") == 0) continue;
        if (it.nFileSizeHigh || it.nFileSizeLow < 24 || it.nFileSizeLow > (1u << 20)) continue;
        HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        std::vector<uint8_t> head(20); DWORD rd = 0; ReadFile(h, head.data(), 20, &rd, nullptr); CloseHandle(h);
        head.resize(rd); head.push_back(0);                    // dpapiIsRaw wants > 20 bytes
        if (rd != 20 || !skc::dpapiIsRaw(head)) continue;
        std::vector<uint8_t> blob, plain, nb;
        if (!readBytes(p, blob, 1u << 20) || !skc::dpapiUnprotectRaw(blob, plain)) continue;
        bool ok = skc::dpapiProtect(plain, nb) && skc::dpapiIsNew(nb) && writeBytes(p, nb.data(), nb.size());
        SecureZeroMemory(plain.data(), plain.size());
        if (ok) ++n;
    }
    return n;
}
static std::wstring secLanDir() { wchar_t b[MAX_PATH] = {0}; return skHookVar(L"SK_LAN_DIR", b, MAX_PATH) ? std::wstring(b) : L""; }
static int secMigrateSecrets() {
    std::wstring pd = pdDirRaw(); if (pd.empty() || secInPE() || !secIsAdmin()) return 0;
    std::vector<uint8_t> e; if (!secEntropy(e, true)) return 0;
    SecureZeroMemory(e.data(), e.size());
    int n = secMigrateDir(pd, 0);
    std::wstring ld = secLanDir(); if (!ld.empty() && _wcsicmp(ld.c_str(), pd.c_str())) n += secMigrateDir(ld, 1);
    if (n) secLogLine(std::to_wstring(n) + L" secret file(s) from an older SnapKit re-wrapped (DPAPI + per-PC key)");
    return n;
}

// ---- snapshot stores (C2): always protected, whatever the ransomware shield setting is
// 0 = protected, 1 = this file system keeps no permissions (FAT / exFAT), 2 = could not protect it
static std::wstring g_secWarned;
static int secStoreAcl(const std::wstring& dir, bool full, bool quiet) {
    if (!secIsAdmin() || dir.empty()) return 2;
    bool unc = isUnc(dir);
    std::wstring root = unc ? shareRoot(dir) + L"\\" : L"";
    if (!unc) { wchar_t vp[MAX_PATH] = {0}; if (GetVolumePathNameW(dir.c_str(), vp, MAX_PATH)) root = vp; }
    DWORD fl = 0; wchar_t fsn[64] = {0};
    if (!root.empty() && GetVolumeInformationW(root.c_str(), nullptr, 0, nullptr, nullptr, &fl, fsn, 64) && !(fl & FS_PERSISTENT_ACLS)) {
        if (!quiet && g_secWarned.find(L"|" + lower(dir)) == std::wstring::npos) {
            g_secWarned += L"|" + lower(dir);
            epr(L"WARNING: %ls is %ls, which cannot keep Windows permissions - any user of this PC can read snapshots there. Turn on encryption for it (snapkit store-encrypt on).\n", dir.c_str(), fsn);
        }
        return 1;
    }
    HANDLE h = secOpen(dir, READ_CONTROL);
    if (h == INVALID_HANDLE_VALUE) return 2;
    BY_HANDLE_FILE_INFORMATION bi{}; GetFileInformationByHandle(h, &bi);
    std::vector<BYTE> sd; bool got = secGetSd(h, sd); CloseHandle(h);
    if (bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { if (!quiet) epr(L"ERROR: store folder %ls is a link - refused.\n", dir.c_str()); return 2; }
    PSID owner = got ? secOwnerOf(sd) : nullptr;
    // NAS: the share account owns the folder and must keep access; SYSTEM / Administrators mean little on a NAS, so that
    // account gets the third entry and the owner is left alone. Local disks: owner Administrators.
    std::wstring extra = unc ? secSidStr(owner) : L"";
    std::vector<BYTE> own(owner ? GetLengthSid(owner) : 0); if (owner) memcpy(own.data(), owner, own.size());
    bool ok0 = got && (unc || secTrustedOwner(owner)) && secDaclOk(sd, unc && owner ? (PSID)own.data() : nullptr);
    if (ok0 && !full) return 0;
    if (unc) {
        if (extra.empty()) { if (!quiet) epr(L"WARNING: cannot read who owns %ls - permissions left as they are. Limit the NAS share to one account.\n", dir.c_str()); return 2; }
        HANDLE hw = secOpen(dir, READ_CONTROL | WRITE_DAC);
        std::vector<BYTE> old; bool haveOld = hw != INVALID_HANDLE_VALUE && secGetSd(hw, old);
        bool set = haveOld && secSet(hw, std::wstring(L"D:P") + SEC_ACE_SYBA + L"(A;OICI;FA;;;" + extra + L")", false, true);
        // probe: SnapKit (through the NAS account) must still be able to write; otherwise put the old permissions back
        bool probe = false;
        if (set) { std::wstring t; HANDLE ph = secCreateTemp(dir + L"\\probe", t); if (ph != INVALID_HANDLE_VALUE) { CloseHandle(ph); probe = DeleteFileW(t.c_str()) != 0; } }
        if (set && !probe) { SetKernelObjectSecurity(hw, DACL_SECURITY_INFORMATION, old.data()); set = false; }
        if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
        if (!set) { if (!quiet) epr(L"WARNING: the NAS does not accept SnapKit's permissions on %ls - limit the share itself to one account (the one SnapKit uses).\n", dir.c_str()); return 2; }
        SecStats st; secLockTree(dir, 0, false, extra, L"", st);
        return 0;
    }
    secPrivs(true);
    bool ok = secLockRoot(dir, true, L"");
    SecStats st; if (ok) secLockTree(dir, 0, true, L"", L"", st);
    if (ok) { HANDLE hc = secOpen(dir, READ_CONTROL); std::vector<BYTE> sd2; bool g2 = hc != INVALID_HANDLE_VALUE && secGetSd(hc, sd2); if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
              if (!(g2 && secTrustedOwner(secOwnerOf(sd2)) && secDaclOk(sd2, nullptr))) ok = secLockRootHigh(dir); }
    secPrivs(false);
    if (!ok) { if (!quiet) epr(L"WARNING: could not protect store %ls (error %lu).\n", dir.c_str(), GetLastError()); return 2; }
    if (!ok0 || st.untrusted || st.links)
        secLogLine(L"store " + dir + L": protected (SYSTEM + Administrators only), " + std::to_wstring(st.items) + L" item(s) locked" +
                   (st.untrusted ? L", " + std::to_wstring(st.untrusted) + L" item(s) made by a non-admin account" : L"") +
                   (st.links ? L", " + std::to_wstring(st.links) + L" link(s) removed" : L""));
    return 0;
}
// a store folder: created protected on local disks, then checked / repaired
static void secStoreMkdir(const std::wstring& dir) {
    if (!isUnc(dir)) { if (!secMkdir(dir) && GetLastError() != ERROR_ALREADY_EXISTS) CreateDirectoryW(dir.c_str(), nullptr); }
    else CreateDirectoryW(dir.c_str(), nullptr);
}
static std::wstring licDirPersistRaw() { std::wstring p = pdDirRaw(); return p.empty() ? L"" : p.substr(0, p.size() - 7) + L"SnapKitLicense"; }
static std::vector<std::wstring> allStores();
static std::wstring findStoreRoot();
static int authSyncAll(bool knownToo, bool quiet);   // sec fix 3 (SEC_boot.cpp)
static int secAllStores(bool quiet, int* failed) {
    int n = 0; if (failed) *failed = 0;
    for (auto& d : allStores()) { int r = secStoreAcl(d, true, quiet); if (r == 0) ++n; else if (r == 2 && failed) ++*failed; }
    std::wstring sr = findStoreRoot();               // hidden SNAPSTORE partition: the restore system (boot.wim) runs as SYSTEM, so lock it too
    if (!sr.empty()) for (const wchar_t* sub : {L"sources", L"boot"}) if (fileExists(sr + sub)) secStoreAcl(sr + sub, true, true);
    return n;
}
// every engine start (pdDir() first call). full: whole check (install / update / "snapkit secure")
static void secStartup(bool full) {
    secStartDone = true;
    std::wstring pd = pdDirRaw();
    if (pd.empty() || secInPE() || !secIsAdmin()) return;
    bool marker = fileExists(pd + L"\\security.v1");
    bool first = full || !marker;
    int r = secEnsureDir(pd, true, first);
    if (r < 0) {
        epr(L"ERROR: %ls cannot be protected (only SYSTEM + Administrators may open it). SnapKit stops so no secret is written there.\n", pd.c_str());
        ExitProcess(5);
    }
    std::wstring ld = licDirPersistRaw();
    if (!ld.empty() && fileExists(ld)) { secEnsureDir(ld, false, first); SetFileAttributesW(ld.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM); }
    secMigrateSecrets();
    if (first) {
        int failed = 0; secAllStores(!full, &failed);
        authSyncAll(true, true);                     // sec fix 3: register the stores SnapKit set up for the restore system
        if (!marker) { const char t[] = "SnapKit sec fix 1: folders protected, secrets re-wrapped\r\n"; writeBytes(pd + L"\\security.v1", t, sizeof(t) - 1); }
    }
}
// snapkit secure : protect / repair everything now (setup and updates run it; harmless to run any time)
static int cmdSecure() {
    if (!secIsAdmin()) { epr(L"ERROR: run as Administrator.\n"); return 5; }
    if (secInPE()) { pr(L"WinPE: nothing to do (stores are opened as SYSTEM).\n"); return 0; }
    std::wstring pd = pdDirRaw();
    int r = secEnsureDir(pd, true, true);
    pr(L"%ls: %ls\n", pd.c_str(), r >= 0 ? L"protected (SYSTEM + Administrators only)" : L"COULD NOT BE PROTECTED");
    std::wstring ld = licDirPersistRaw();
    if (fileExists(ld)) { int l = secEnsureDir(ld, false, true); SetFileAttributesW(ld.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM); pr(L"%ls: %ls\n", ld.c_str(), l >= 0 ? L"protected" : L"COULD NOT BE PROTECTED"); if (l < 0) r = l; }
    int m = secMigrateSecrets(); if (m) pr(L"%d older secret file(s) re-wrapped.\n", m);
    int failed = 0; int fs1 = 0;
    for (auto& d : allStores()) {
        int s = secStoreAcl(d, true, false);
        pr(L"store %ls: %ls\n", d.c_str(), s == 0 ? L"protected (SYSTEM + Administrators only)" : s == 1 ? L"FAT/exFAT - no permissions possible, use encryption" : L"COULD NOT BE PROTECTED");
        if (s == 2) ++failed;
        if (s == 1) ++fs1;
    }
    std::wstring sr = findStoreRoot();
    if (!sr.empty()) for (const wchar_t* sub : {L"sources", L"boot"}) if (fileExists(sr + sub)) secStoreAcl(sr + sub, true, true);
    const char t[] = "SnapKit sec fix 1: folders protected, secrets re-wrapped\r\n"; writeBytes(pd + L"\\security.v1", t, sizeof(t) - 1);
    authSyncAll(true, false);                        // sec fix 3: SnapKit's own stores registered for the restore system (store.sig)
    if (!g_secLog.empty()) pr(L"%ls", g_secLog.c_str());
    return (r < 0 || failed) ? 2 : 0;
}
// ---- sec fix 7 (security audit 2026-12-15, H5): SnapKit no longer makes Windows trust its code-signing certificate ----
// SnapKit up to 0.7 (setup step 4 / scripts\trust-cert.cmd) added the self-signed "SnapKit (Anis Ansari)" certificate to
// LocalMachine\Root and LocalMachine\TrustedPublisher on every PC. Whoever holds that PFX could then sign anything that
// every SnapKit PC trusts. Nothing in SnapKit needs Windows to trust it (updates are checked with the separate update
// manifest key, 0.7 F2), so setup, /update and uninstall now REMOVE it with "snapkit cert-clean".
// Only OUR certificate is removed: a store entry is deleted only when its stored certificate is byte-for-byte this
// certificate (SHA-1 thumbprint below; build.sh checks it equals cert/SnapKit.cer). Same-name or other certificates are
// never touched, and the Disallowed (untrusted) store is never touched.
// Stores: Root, AuthRoot, TrustedPublisher, CA, TrustedPeople of LocalMachine and of every loaded user profile
// (HKEY_USERS\<SID>, the current user included). Registry level, so the CurrentUser\Root delete prompt never appears.
static const wchar_t* SK_OLDCERT_THUMB = L"38F97E4A6F8A85AE8BE75DB3A1DC1654788D67DF";   // SHA-1 of cert/SnapKit.cer (DER)
static const unsigned char SK_OLDCERT_DER[] = {
    0x30,0x82,0x04,0x68,0x30,0x82,0x02,0xd0,0xa0,0x03,0x02,0x01,0x02,0x02,0x14,0x6d,0x6e,0x4e,0x35,0x08,0x9c,0xf5,0x83,0xdb,
    0x81,0x9c,0xa4,0x67,0xd3,0xe5,0x9c,0x33,0xe7,0x88,0x8b,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,
    0x05,0x00,0x30,0x43,0x31,0x1e,0x30,0x1c,0x06,0x03,0x55,0x04,0x03,0x0c,0x15,0x53,0x6e,0x61,0x70,0x4b,0x69,0x74,0x20,0x28,
    0x41,0x6e,0x69,0x73,0x20,0x41,0x6e,0x73,0x61,0x72,0x69,0x29,0x31,0x14,0x30,0x12,0x06,0x03,0x55,0x04,0x0a,0x0c,0x0b,0x41,
    0x6e,0x69,0x73,0x20,0x41,0x6e,0x73,0x61,0x72,0x69,0x31,0x0b,0x30,0x09,0x06,0x03,0x55,0x04,0x06,0x13,0x02,0x53,0x41,0x30,
    0x1e,0x17,0x0d,0x32,0x36,0x31,0x32,0x31,0x33,0x30,0x36,0x35,0x39,0x30,0x32,0x5a,0x17,0x0d,0x33,0x31,0x31,0x32,0x31,0x32,
    0x30,0x36,0x35,0x39,0x30,0x32,0x5a,0x30,0x43,0x31,0x1e,0x30,0x1c,0x06,0x03,0x55,0x04,0x03,0x0c,0x15,0x53,0x6e,0x61,0x70,
    0x4b,0x69,0x74,0x20,0x28,0x41,0x6e,0x69,0x73,0x20,0x41,0x6e,0x73,0x61,0x72,0x69,0x29,0x31,0x14,0x30,0x12,0x06,0x03,0x55,
    0x04,0x0a,0x0c,0x0b,0x41,0x6e,0x69,0x73,0x20,0x41,0x6e,0x73,0x61,0x72,0x69,0x31,0x0b,0x30,0x09,0x06,0x03,0x55,0x04,0x06,
    0x13,0x02,0x53,0x41,0x30,0x82,0x01,0xa2,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,0x03,
    0x82,0x01,0x8f,0x00,0x30,0x82,0x01,0x8a,0x02,0x82,0x01,0x81,0x00,0x9d,0x0d,0xe7,0x22,0x86,0x19,0x31,0x77,0x9c,0xb3,0x87,
    0xf7,0x87,0x2e,0x87,0x54,0x06,0xeb,0x09,0x9b,0x16,0x82,0x3a,0x60,0xad,0x4d,0xeb,0x22,0x48,0xbb,0x0f,0x83,0x16,0x0c,0xc3,
    0xa2,0x65,0x2e,0xcb,0x73,0x29,0x71,0xc5,0xdf,0x2d,0x96,0x9b,0x9e,0x93,0x14,0x20,0xaa,0xad,0xd7,0x34,0xa7,0x7e,0x26,0xb6,
    0xf1,0x22,0x3a,0x76,0x44,0x34,0xfd,0x43,0x62,0x63,0x38,0x8e,0xc6,0x21,0xdf,0xb2,0x86,0x5f,0x57,0x8d,0x9b,0x55,0x82,0xb9,
    0xf3,0xdf,0xc6,0x1e,0xbd,0x3c,0x22,0x07,0xa8,0x4c,0xb8,0x4e,0x76,0xc1,0x70,0x61,0x31,0x60,0x67,0x3e,0x6c,0xd7,0xa5,0x1d,
    0x6b,0xe6,0xd8,0xea,0xad,0xb7,0x1c,0xfb,0x3b,0xf4,0xb8,0x3e,0x77,0xa5,0xd4,0x43,0x9e,0x00,0xe2,0x46,0x26,0xd5,0x70,0x2a,
    0xd0,0x2f,0x3e,0xe8,0x35,0xe5,0x00,0x24,0x9e,0x63,0x96,0x84,0x3d,0xd6,0xd9,0x0c,0xf1,0x76,0x7d,0xdd,0x4a,0xe4,0xbb,0x61,
    0xb8,0xbb,0x19,0x77,0x36,0x79,0x2d,0x7d,0x66,0x03,0xfe,0xb3,0x75,0xe0,0xb4,0x37,0xbd,0x71,0xe9,0xb6,0xd1,0x08,0xce,0xbb,
    0x64,0x4d,0xc6,0x03,0xdb,0xf9,0xdd,0xb9,0xc2,0x3e,0x97,0xc2,0x39,0x43,0x3b,0x22,0x1e,0x53,0xc5,0xb7,0xc5,0x6f,0xa9,0xe2,
    0x63,0xba,0xe7,0x92,0xff,0x6a,0x08,0x8a,0x97,0xa1,0x6a,0xcc,0xf1,0x0e,0x98,0x58,0xc2,0xd7,0x11,0x26,0x0c,0x7a,0x0e,0xfe,
    0xd5,0x96,0xaf,0x9d,0x19,0xce,0x86,0x23,0xf1,0x7b,0xba,0x5d,0x7e,0x89,0x98,0x3f,0x8f,0x42,0xeb,0xa9,0x63,0x2a,0x5f,0xf8,
    0x45,0x5a,0xee,0x0b,0x77,0x59,0xe4,0xed,0x80,0xa7,0x9b,0x03,0xe9,0x80,0x80,0x01,0xe7,0x55,0xc7,0x17,0x84,0x68,0x41,0x46,
    0x54,0xd4,0x86,0x1b,0xb0,0xe2,0x53,0xd4,0x7a,0x95,0x54,0x14,0x5b,0x6a,0xda,0x75,0xb8,0xc6,0x49,0x69,0xc3,0x90,0xa5,0x6c,
    0x53,0x92,0x3d,0xb2,0xeb,0x32,0x28,0x7e,0x14,0x9a,0x7e,0x87,0x6a,0x7b,0xaa,0x42,0x27,0xb9,0x3c,0xee,0x5d,0x02,0x9c,0x31,
    0x93,0x71,0x25,0x4d,0x98,0x6a,0x8e,0x48,0x3c,0x95,0xfe,0x56,0x5a,0x71,0x39,0xfe,0x6a,0xba,0x5e,0x35,0xe8,0x0d,0xf9,0x0f,
    0x6e,0xe5,0x92,0x60,0x21,0x7b,0x92,0x42,0x83,0xff,0x1e,0x0c,0x2d,0xfb,0x8c,0x0d,0x17,0x56,0x93,0xf8,0x1a,0x9b,0xac,0x1f,
    0x1f,0xc7,0x8f,0x35,0x07,0xee,0xa5,0xa2,0xfd,0x95,0x40,0xe0,0xd5,0x02,0x03,0x01,0x00,0x01,0xa3,0x54,0x30,0x52,0x30,0x0c,
    0x06,0x03,0x55,0x1d,0x13,0x01,0x01,0xff,0x04,0x02,0x30,0x00,0x30,0x0e,0x06,0x03,0x55,0x1d,0x0f,0x01,0x01,0xff,0x04,0x04,
    0x03,0x02,0x07,0x80,0x30,0x13,0x06,0x03,0x55,0x1d,0x25,0x04,0x0c,0x30,0x0a,0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,0x03,
    0x03,0x30,0x1d,0x06,0x03,0x55,0x1d,0x0e,0x04,0x16,0x04,0x14,0xd7,0x18,0x55,0x56,0xda,0x18,0xaf,0xb4,0xf2,0x83,0xde,0xd3,
    0x2c,0x9a,0x03,0x09,0x9c,0xc8,0x6f,0x94,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x03,
    0x82,0x01,0x81,0x00,0x6f,0x5f,0xd9,0x07,0x5f,0x16,0x2d,0x84,0xb0,0x43,0x5b,0x21,0x47,0x35,0x9e,0x12,0x2d,0xdf,0x0b,0x70,
    0x53,0x28,0x76,0x8f,0x1d,0x81,0x54,0xdb,0x32,0x1a,0x52,0x46,0x9d,0x46,0x18,0xe9,0x67,0x12,0xcc,0x66,0x54,0x2a,0x70,0xac,
    0x8e,0xa1,0x7a,0x63,0x10,0xd4,0x4c,0x07,0x1e,0x17,0xa5,0x4c,0x5f,0xc3,0x46,0xdc,0x31,0x89,0xcd,0xf9,0x6e,0x02,0x25,0x9e,
    0x7d,0x88,0x11,0xff,0x75,0x48,0x72,0xad,0xf7,0xa6,0x3a,0x50,0xe6,0x66,0xc5,0xd4,0x10,0x25,0xfa,0x50,0xc0,0x90,0x26,0xf8,
    0xc0,0x55,0x74,0xb2,0x65,0x81,0x60,0xb1,0xb5,0xcb,0x8b,0xe1,0x99,0x0a,0xfe,0xb6,0x7c,0x87,0x87,0x29,0xf3,0xb8,0xa3,0x19,
    0x87,0xe6,0x35,0x65,0xe5,0x41,0x0e,0xe7,0x70,0x3a,0x2f,0x31,0xec,0x75,0x22,0x43,0xdc,0x52,0x16,0x8a,0x34,0xfc,0xfe,0xed,
    0xbc,0x36,0x12,0x2b,0x5e,0xdc,0x03,0x69,0x4d,0x3c,0x47,0xf5,0x60,0xfd,0x99,0xcf,0x2b,0x51,0x5a,0x73,0x9f,0x0a,0x80,0x61,
    0xee,0xf0,0x7c,0x72,0x84,0xee,0x76,0x7d,0xe9,0x7f,0xf5,0x26,0x7f,0x4f,0x07,0x0d,0xff,0x29,0x7e,0x30,0x25,0x8f,0xf2,0x57,
    0xe2,0x79,0x14,0x41,0xc5,0x8b,0x8f,0xe1,0x39,0x83,0xa5,0x85,0x93,0x8a,0x67,0x31,0x43,0x7e,0xe4,0x57,0x0d,0x37,0x31,0xc1,
    0x48,0xb9,0x4b,0x3d,0x85,0x82,0xec,0x85,0xa8,0x96,0x6c,0xae,0xa2,0xf9,0x26,0x75,0x58,0xd9,0xc0,0x0e,0x13,0x22,0xac,0x21,
    0xa5,0xf7,0x04,0x2c,0x04,0x49,0x5c,0x89,0xaf,0x32,0xad,0x24,0x72,0x70,0x64,0x3d,0x0f,0xf8,0x5d,0x1d,0x98,0x8c,0xd1,0x94,
    0xd7,0xc3,0xd9,0x67,0x27,0x35,0x18,0xa3,0xb5,0xc5,0x1f,0xb2,0x59,0xf8,0x73,0xe9,0x3b,0xe7,0x53,0x62,0x68,0x06,0x47,0x66,
    0x54,0x60,0x50,0xcc,0x36,0x27,0x90,0x72,0x63,0x5c,0xcd,0xf2,0x1a,0xb6,0x37,0x12,0xa0,0xec,0xc1,0xa4,0x2e,0x23,0xcc,0x5e,
    0x30,0xce,0xe8,0xa3,0xe5,0x42,0x38,0xa7,0x5c,0x54,0x83,0xa6,0x20,0x1d,0x29,0x6f,0x5c,0xb2,0x94,0x22,0x69,0x61,0x75,0x8e,
    0xd1,0x7c,0xf7,0xf9,0x86,0x76,0x56,0x7a,0x92,0x59,0xff,0x22,0xb0,0x8c,0x00,0xbf,0x51,0x1e,0x9d,0x7b,0x1b,0x27,0xdd,0x58,
    0xf7,0xb1,0x2e,0x02,0x50,0x15,0xa2,0x5d,0xf4,0xe9,0x9b,0xa7,0xae,0xed,0x44,0x23,0x8b,0x4e,0x5f,0x65,0xa8,0x8a,0x0c,0xeb,
    0x73,0x18,0x02,0x83,
};
static bool skBlobHasOldCert(const std::vector<BYTE>& b) {
    const size_t n = sizeof(SK_OLDCERT_DER);
    if (b.size() < n) return false;
    for (size_t i = 0; i + n <= b.size(); ++i)
        if (b[i] == SK_OLDCERT_DER[0] && memcmp(&b[i], SK_OLDCERT_DER, n) == 0) return true;
    return false;
}
static std::wstring skMySid() {
    HANDLE t = nullptr; std::wstring r;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return r;
    DWORD n = 0; GetTokenInformation(t, TokenUser, nullptr, 0, &n);
    std::vector<BYTE> b(n ? n : 1);
    LPWSTR s = nullptr;
    if (n && GetTokenInformation(t, TokenUser, b.data(), n, &n) && ConvertSidToStringSidW(((TOKEN_USER*)b.data())->User.Sid, &s)) { r = s; LocalFree(s); }
    CloseHandle(t);
    return r;
}
// remove=false: only count. Returns the number of copies found (and removed when remove=true); failed = copies that stayed.
static int skCertSweep(bool remove, int& failed, bool print) {
    struct Base { HKEY h; std::wstring path, label; };
    std::vector<Base> bases;
    bases.push_back({HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SystemCertificates", L"LocalMachine"});
    std::wstring me = skMySid();
    HKEY hu;
    if (RegOpenKeyExW(HKEY_USERS, nullptr, 0, KEY_ENUMERATE_SUB_KEYS, &hu) == ERROR_SUCCESS) {
        wchar_t nm[256];
        for (DWORD i = 0;; ++i) {
            DWORD nl = 256;
            if (RegEnumKeyExW(hu, i, nm, &nl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring s = nm;
            if (s.size() > 8 && _wcsicmp(s.c_str() + s.size() - 8, L"_Classes") == 0) continue;   // class hives hold no stores
            if (_wcsicmp(s.c_str(), L".DEFAULT") == 0) continue;                                // = S-1-5-18, listed itself
            bases.push_back({HKEY_USERS, s + L"\\Software\\Microsoft\\SystemCertificates",
                             (!me.empty() && _wcsicmp(s.c_str(), me.c_str()) == 0) ? L"CurrentUser (" + s + L")" : L"user " + s});
        }
        RegCloseKey(hu);
    }
    static const wchar_t* stores[] = { L"Root", L"AuthRoot", L"TrustedPublisher", L"CA", L"TrustedPeople" };   // never Disallowed
    int found = 0; failed = 0;
    for (auto& b : bases) for (auto* st : stores) {
        HKEY hc;
        std::wstring kp = b.path + L"\\" + st + L"\\Certificates";
        if (RegOpenKeyExW(b.h, kp.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hc) != ERROR_SUCCESS) continue;
        std::vector<std::wstring> hits;
        wchar_t sub[256];
        for (DWORD i = 0;; ++i) {
            DWORD sl = 256;
            if (RegEnumKeyExW(hc, i, sub, &sl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hk;
            if (RegOpenKeyExW(hc, sub, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) continue;
            DWORD ty = 0, n = 0;
            if (RegQueryValueExW(hk, L"Blob", nullptr, &ty, nullptr, &n) == ERROR_SUCCESS && ty == REG_BINARY && n >= sizeof(SK_OLDCERT_DER) && n < (1u << 20)) {
                std::vector<BYTE> blob(n);
                if (RegQueryValueExW(hk, L"Blob", nullptr, &ty, blob.data(), &n) == ERROR_SUCCESS) { blob.resize(n); if (skBlobHasOldCert(blob)) hits.push_back(sub); }
            }
            RegCloseKey(hk);
        }
        for (auto& h : hits) {
            ++found;
            bool gone = false;
            if (remove) {
                LONG e = RegDeleteKeyExW(hc, h.c_str(), KEY_WOW64_64KEY, 0);
                gone = e == ERROR_SUCCESS;
                if (!gone) ++failed;
                if (print) pr(gone ? L"  removed from %ls\\%ls\n" : L"  ! could not remove it from %ls\\%ls (error %ld)\n", b.label.c_str(), st, e);
            } else if (print) pr(L"  found in %ls\\%ls%ls\n", b.label.c_str(), st, g_opt.dryRun ? L" (dry run: would be removed)" : L"");
        }
        RegCloseKey(hc);
    }
    return found;
}
static int cmdCertClean() {
    if (secInPE()) { pr(L"Restore system: nothing to do.\n"); return 0; }
    if (!secIsAdmin()) { epr(L"ERROR: run as Administrator.\n"); return 5; }
    bool remove = !g_opt.dryRun;
    int failed = 0;
    pr(L"SnapKit certificate %ls (CN=SnapKit (Anis Ansari), self-signed)\n", SK_OLDCERT_THUMB);
    int n = skCertSweep(remove, failed, true);
    if (n == 0) pr(L"Windows does not trust it anywhere on this PC - nothing to remove. Other certificates were not touched.\n");
    else if (!remove) pr(L"%d cop%ls found. Nothing was changed (dry run).\n", n, n == 1 ? L"y" : L"ies");
    else if (failed == 0) pr(L"Removed %d cop%ls. SnapKit does not need Windows to trust it. Other certificates were not touched.\n", n, n == 1 ? L"y" : L"ies");
    else pr(L"%d of %d cop%ls could not be removed - run \"snapkit cert-clean\" again as Administrator.\n", failed, n, n == 1 ? L"y" : L"ies");
    return failed ? 2 : 0;
}
// ---- sec fix 8 (security audit 2026-12-15, H7 + M4): names from a snapshot and links in the destination ----
// A snapshot is data from outside: a crafted (or damaged) one can hold file names such as "..\..\Windows\x", "C:\x",
// "name:stream", "CON" or a newline, and the folder SnapKit writes into can hold a junction / symbolic link that a normal
// user planted (Documents\x -> C:\Windows\System32). SnapKit writes as administrator or SYSTEM, so every write of a file
// or folder that comes from a snapshot (single-file restore = extract, restore deleted files, data shift, cloud download)
// goes through SkSafeDir:
//   - every name is checked with skntfs::safeName (no separators, no ':', no "." / "..", no device names, no control
//     characters, no trailing dot / space, at most 255 characters); a bad name is REFUSED and reported, never written;
//   - the target folder the user chose must be a real folder (its final path = the path itself, no link in its path);
//   - below it, every folder is opened without following links (FILE_FLAG_OPEN_REPARSE_POINT) and a junction, symbolic
//     link or mount point in the way is refused; files are created with FILE_FLAG_OPEN_REPARSE_POINT too;
//   - after a folder or file is created, GetFinalPathNameByHandle must still be inside the target folder (a link swapped in
//     at the last moment): otherwise the new folder / file is removed again and the item refused;
//   - an existing file is only overwritten (extract) when it is a plain file with one name (no link, no hard link).
// Paths use the \\?\ form, so device names and long paths cannot be reinterpreted by Windows.
// Exit code SK_RC_UNSAFE (59): something was refused for one of these reasons; nothing was written outside the target.
static const int SK_RC_UNSAFE = 59;
static bool skSafeNameW(const std::wstring& n, std::wstring* why = nullptr) {
    const char* w = nullptr;
    bool ok = skntfs::safeName(std::u16string(n.begin(), n.end()), &w);
    if (!ok && why) *why = fromUtf8(w ? w : "unsafe name");
    return ok;
}
// relative path of safe names joined by '\' (or '/'); empty = the folder itself
static bool skSafeRel(const std::wstring& rel, std::wstring* why = nullptr) {
    size_t i = 0;
    while (i <= rel.size()) {
        size_t j = rel.find_first_of(L"\\/", i); if (j == std::wstring::npos) j = rel.size();
        if (j == i && rel.empty()) return true;
        if (!skSafeNameW(rel.substr(i, j - i), why)) return false;
        i = j + 1;
    }
    return true;
}
// a name as it may be shown on screen / in a report: control characters and separators become '?'
static std::wstring skShowName(const std::wstring& n) {
    std::wstring r = n;
    for (auto& c : r) if (c < 0x20 || c == L'\\' || c == L'/') c = L'?';
    return r;
}
static std::wstring skLongPath(const std::wstring& p0) {
    std::wstring p = p0; for (auto& c : p) if (c == L'/') c = L'\\';
    if (p.rfind(L"\\\\?\\", 0) == 0) return p;
    if (p.rfind(L"\\\\", 0) == 0) return L"\\\\?\\UNC\\" + p.substr(2);
    if (p.size() == 2 && p[1] == L':') p += L"\\";
    if (p.size() >= 3 && p[1] == L':') return L"\\\\?\\" + p;
    return p;
}
static bool skDeleteByHandle(HANDLE h) {
    FILE_DISPOSITION_INFO di; di.DeleteFile = TRUE;
    return SetFileInformationByHandle(h, FileDispositionInfo, &di, sizeof(di)) != 0;
}
static bool skNoCaseEq(const std::wstring& a, const std::wstring& b) {
    return a.size() == b.size() && CompareStringOrdinal(a.c_str(), (int)a.size(), b.c_str(), (int)b.size(), TRUE) == CSTR_EQUAL;
}
struct SkSafeDir {
    std::wstring root;            // full path of the target folder ("C:\" for a drive root, else no trailing '\')
    std::wstring fin;             // its final path (\\?\C:\x), no trailing '\'
    DWORD vflag = VOLUME_NAME_DOS;
    std::wstring why;             // reason of the last refusal / failure
    bool refused = false;         // the last failure was a security refusal (link in the way, outside, unsafe name)
    bool existed = false;         // create(): the file existed (and was not overwritten, or was overwritten)
    DWORD err = 0;                // create() / mkdirs(): Windows error of a plain failure

    std::wstring full(const std::wstring& rel) const { return rel.empty() ? root : (root.back() == L'\\' ? root + rel : root + L"\\" + rel); }
    std::wstring finalOf(HANDLE h) const {
        std::vector<wchar_t> b(32768);
        DWORD n = GetFinalPathNameByHandleW(h, b.data(), (DWORD)b.size(), FILE_NAME_NORMALIZED | vflag);
        if (!n || n >= b.size()) return L"";
        std::wstring s(b.data(), n);
        while (s.size() > 4 && s.back() == L'\\') s.pop_back();
        return s;
    }
    bool under(HANDLE h) const {
        std::wstring s = finalOf(h);
        return s.size() > fin.size() + 1 && s[fin.size()] == L'\\' && skNoCaseEq(s.substr(0, fin.size()), fin);
    }
    bool fail(bool security, const std::wstring& w, DWORD e = 0) { refused = security; why = w; err = e; return false; }
    // 1 = ok (folder / file is there and allowed), 0 = missing, -1 = refused / error (why set)
    int check(const std::wstring& abs, bool wantDir, bool belowRoot, HANDLE* keep = nullptr) {
        HANDLE h = CreateFileW(skLongPath(abs).c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return 0;
            fail(false, L"cannot open " + abs + L" (error " + std::to_wstring(e) + L")", e); return -1;
        }
        FILE_ATTRIBUTE_TAG_INFO ti{};
        BY_HANDLE_FILE_INFORMATION bi{};
        int r = 1;
        if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof(ti)) || !GetFileInformationByHandle(h, &bi)) { fail(false, L"cannot read " + abs); r = -1; }
        else if ((ti.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && (IsReparseTagNameSurrogate(ti.ReparseTag) || !wantDir)) {
            fail(true, abs + L" is a junction / link - SnapKit does not write through links"); r = -1;
        } else if (wantDir != ((ti.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
            fail(false, abs + (wantDir ? L" is a file, not a folder" : L" is a folder")); r = -1;
        } else if (belowRoot && !under(h)) {
            fail(true, abs + L" leads outside the target folder " + root); r = -1;
        } else if (!wantDir && bi.nNumberOfLinks > 1) {
            fail(true, abs + L" has more than one name (hard link) - not overwritten"); r = -1;
        }
        if (r == 1 && keep) *keep = h; else CloseHandle(h);
        return r;
    }
    // the target folder: create = make it (and its missing parents) when it does not exist yet
    bool open(const std::wstring& dir, bool create) {
        std::wstring d = dir; for (auto& c : d) if (c == L'/') c = L'\\';
        if (d.size() == 2 && d[1] == L':') d += L"\\";
        while (d.size() > 3 && d.back() == L'\\') d.pop_back();
        if (d.rfind(L"\\\\?\\", 0) == 0 && d.rfind(L"\\\\?\\UNC\\", 0) != 0) d = d.substr(4);
        std::vector<wchar_t> b(32768);
        DWORD n = GetFullPathNameW(d.c_str(), (DWORD)b.size(), b.data(), nullptr);
        if (!n || n >= b.size()) return fail(false, L"bad target folder " + dir);
        root.assign(b.data(), n);
        while (root.size() > 3 && root.back() == L'\\') root.pop_back();
        // every existing part of the path must be a real folder (no junction / symbolic link / mount point on the way)
        size_t start = root.rfind(L"\\\\", 0) == 0 ? root.find(L'\\', root.find(L'\\', 2) + 1) : 2;   // after "C:" or "\\server\share"
        if (start == std::wstring::npos) start = root.size();
        for (size_t i = start + 1; i <= root.size(); ++i) {
            if (i != root.size() && root[i] != L'\\') continue;
            std::wstring part = root.substr(0, i);
            if (part.size() <= 3) continue;
            int c = check(part, true, false);
            if (c < 0) return false;
            if (c == 0) {
                if (!create) return fail(false, L"target folder " + root + L" does not exist");
                if (!CreateDirectoryW(skLongPath(part).c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
                    return fail(false, L"cannot create " + part + L" (error " + std::to_wstring(GetLastError()) + L")", GetLastError());
                if (check(part, true, false) != 1) return false;
            }
        }
        HANDLE h = CreateFileW(skLongPath(root).c_str(), FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE) return fail(false, L"cannot open the target folder " + root + L" (error " + std::to_wstring(GetLastError()) + L")", GetLastError());
        vflag = VOLUME_NAME_DOS; fin = finalOf(h);
        if (fin.empty()) { vflag = VOLUME_NAME_GUID; fin = finalOf(h); }
        CloseHandle(h);
        if (fin.empty()) return fail(false, L"cannot resolve the target folder " + root);
        if (vflag == VOLUME_NAME_DOS) {                 // the folder itself must not be a link to somewhere else
            std::wstring lp = root;
            DWORD k = GetLongPathNameW(skLongPath(root).c_str(), b.data(), (DWORD)b.size());
            if (k && k < b.size()) lp.assign(b.data(), k);
            lp = skLongPath(lp); while (lp.size() > 4 && lp.back() == L'\\') lp.pop_back();
            if (!skNoCaseEq(lp, fin)) return fail(true, L"the target folder " + root + L" is a link to " + fin + L" - choose the real folder");
        }
        refused = false; why.clear();
        return true;
    }
    // folders below the target (rel = safe names joined by '\'); a link anywhere on the way is refused
    bool mkdirs(const std::wstring& rel) {
        if (rel.empty()) return true;
        std::wstring w;
        if (!skSafeRel(rel, &w)) return fail(true, L"unsafe name in " + skShowName(rel) + L" (" + w + L")");
        for (size_t i = 0; i <= rel.size(); ++i) {
            if (i != rel.size() && rel[i] != L'\\' && rel[i] != L'/') continue;
            std::wstring abs = full(rel.substr(0, i));
            int c = check(abs, true, true);
            if (c < 0) return false;
            if (c == 0) {
                if (!CreateDirectoryW(skLongPath(abs).c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
                    return fail(false, L"cannot create folder " + abs + L" (error " + std::to_wstring(GetLastError()) + L")", GetLastError());
                if (check(abs, true, true) != 1) { if (refused) RemoveDirectoryW(skLongPath(abs).c_str()); return false; }
            }
        }
        return true;
    }
    // a file below the target. overwrite = false: never touch an existing file (existed = true, INVALID_HANDLE_VALUE);
    // overwrite = true: a plain existing file is truncated and reused. The handle can write and set times / attributes.
    HANDLE create(const std::wstring& rel, bool overwrite, DWORD attrs = FILE_ATTRIBUTE_NORMAL) {
        existed = false; refused = false; err = 0; why.clear();
        std::wstring w;
        if (rel.empty() || !skSafeRel(rel, &w)) { fail(true, L"unsafe name in " + skShowName(rel) + L" (" + w + L")"); return INVALID_HANDLE_VALUE; }
        size_t sl = rel.find_last_of(L"\\/");
        if (sl != std::wstring::npos && !mkdirs(rel.substr(0, sl))) return INVALID_HANDLE_VALUE;
        std::wstring abs = full(rel), lp = skLongPath(abs);
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (overwrite) {
                HANDLE h = INVALID_HANDLE_VALUE;
                int c = check(abs, false, true, &h);
                if (c < 0) return INVALID_HANDLE_VALUE;
                if (c == 1) {
                    CloseHandle(h);
                    h = CreateFileW(lp.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
                    if (h == INVALID_HANDLE_VALUE) { DWORD e = GetLastError(); fail(false, L"cannot open " + abs + L" (error " + std::to_wstring(e) + L")", e); return INVALID_HANDLE_VALUE; }
                    BY_HANDLE_FILE_INFORMATION bi{};
                    if (!GetFileInformationByHandle(h, &bi) || (bi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
                        bi.nNumberOfLinks > 1 || !under(h)) {
                        CloseHandle(h); fail(true, abs + L" changed while SnapKit opened it (link / hard link) - not overwritten"); return INVALID_HANDLE_VALUE;
                    }
                    LARGE_INTEGER z{}; SetFilePointerEx(h, z, nullptr, FILE_BEGIN); SetEndOfFile(h);
                    existed = true;
                    return h;
                }
            }
            HANDLE h = CreateFileW(lp.c_str(), GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES, 0, nullptr, CREATE_NEW, attrs | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                DWORD e = GetLastError();
                if (e == ERROR_FILE_EXISTS || e == ERROR_ALREADY_EXISTS) {
                    if (overwrite && attempt == 0) continue;          // appeared just now: inspect it like an existing file
                    existed = true; err = e; why = abs + L" exists"; return INVALID_HANDLE_VALUE;
                }
                fail(false, L"cannot create " + abs + L" (error " + std::to_wstring(e) + L")", e); return INVALID_HANDLE_VALUE;
            }
            if (!under(h)) {                                   // a link was swapped in on the way: remove what was created
                skDeleteByHandle(h); CloseHandle(h);
                fail(true, abs + L" would have been written outside the target folder " + root + L" - removed again");
                return INVALID_HANDLE_VALUE;
            }
            return h;
        }
        fail(false, L"cannot create " + abs); return INVALID_HANDLE_VALUE;
    }
};
// a refused item: one line on the console (and the count for exit 59)
static uint64_t g_unsafeRefused = 0;
static void skRefuse(const std::wstring& shown, const std::wstring& why) {
    ++g_unsafeRefused;
    std::wstring sh = shown; for (auto& c : sh) if (c < 0x20) c = L'?';   // callers build "shown" from skShowName'd names
    epr(L"REFUSED %ls: %ls - nothing written there (snapshot may be crafted)\n", sh.c_str(), why.c_str());
}

// ---------------------------------------------------------------- sec fix 3 (audit 2026-12-15 H3): verified stores + boot command-prompt gate
// (b) WinPE used to take auth.dat from the FIRST volume with a snapkit\snapkit.store marker, so a USB stick with a marker and
//     an auth.dat without a password switched the restore password off. Now every registered store carries "store.sig":
//        "SKSTSIG1" | store id (16 random bytes, made once per store) | generation (u64) | SHA-256 of its auth.dat (zeros = none)
//        | HMAC-SHA256(PC key, everything before + serial number of the store's volume)                              = 96 bytes
//     PC key = HMAC-SHA256(machine.key, "SNAPKIT-PCKEY-1") (machine.key = sec fix 1 admin-only per-PC key). Setup writes it into
//     the restore image (System32\snapkit-pc.key), so the boot entry, the hotkey, the boot-fail rescue and the Rescue USB made
//     from this PC know it. In WinPE only stores whose store.sig checks count (snapshots, auth.dat, licence copy, exclude.txt);
//     the password comes from the verified store with the HIGHEST generation, so an old copy can never win. A store is
//     registered by store-init / nas-add / store-move, by setup, or by "snapkit store-register" - never just by being plugged in.
//     Restore image without a PC key (built by hand with build-winpe.cmd): removable drives are ignored and a copy WITH a
//     password wins over one without.
// (a) the boot screen / text menu command prompt: restore password, or - when none is set - a technician unlock code
//     (challenge signed by the vendor reset key, domain "SNAPKIT-PECMD-1"; tools/skreset unlock <request>).
// (c) text menu input: "snapkit menu-ask" reads every answer and prints only a checked token (restore-menu.cmd).
// Test simulation of WinPE on normal Windows: SK_TEST_PE=1 (+ SK_TEST_PE_KEY=<key file>); ignored inside real WinPE.
static const char* SIG_MAGIC = "SKSTSIG1";
static const char* PCKEY_MAGIC = "SKPCKEY1";
#pragma pack(push, 1)
struct SkStoreSig { char magic[8]; uint8_t id[16]; uint64_t gen; uint8_t authHash[32]; uint8_t mac[32]; };
#pragma pack(pop)
static_assert(sizeof(SkStoreSig) == 96, "store sig size");
static std::wstring skEnv(const wchar_t* n) { wchar_t b[MAX_PATH * 2] = {0}; DWORD k = GetEnvironmentVariableW(n, b, MAX_PATH * 2); return (k && k < MAX_PATH * 2) ? std::wstring(b) : L""; }
static bool skPeMode() { return secInPE() || skHookEnv(L"SK_TEST_PE") == L"1"; }
static std::wstring skExeDir() { wchar_t p[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, p, MAX_PATH); std::wstring s = p; size_t k = s.find_last_of(L'\\'); return k == std::wstring::npos ? L"." : s.substr(0, k); }
static std::wstring pcKeyImagePath() {           // where the key sits inside the restore image (next to snapkit.exe in System32)
    if (!secInPE()) { std::wstring t = skHookEnv(L"SK_TEST_PE_KEY"); if (!t.empty()) return t; }
    return skExeDir() + L"\\snapkit-pc.key";
}
static int g_pcKeyState = -1; static uint8_t g_pcKey[32];
static bool pcKey(uint8_t k[32]) {
    if (g_pcKeyState < 0) {
        g_pcKeyState = 0;
        if (skPeMode()) {
            std::vector<uint8_t> b;
            if (readBytes(pcKeyImagePath(), b, 4096) && b.size() == 40 && memcmp(b.data(), PCKEY_MAGIC, 8) == 0 && !isZero(b.data() + 8, 32)) { memcpy(g_pcKey, b.data() + 8, 32); g_pcKeyState = 1; }
            if (!b.empty()) SecureZeroMemory(b.data(), b.size());
        } else {
            std::vector<uint8_t> e;
            if (secEntropy(e, true) && e.size() == 32) { const char* d = "SNAPKIT-PCKEY-1"; skc::hmacSha256(e.data(), 32, d, strlen(d), g_pcKey); g_pcKeyState = 1; SecureZeroMemory(e.data(), e.size()); }
        }
    }
    if (g_pcKeyState == 1) memcpy(k, g_pcKey, 32);
    return g_pcKeyState == 1;
}
// the MAC also covers the serial number of the volume the store is on, so a copy of a genuine store.sig on another
// drive (a stick) does not check
static uint32_t storeVolSerial(const std::wstring& dir) {
    if (isUnc(dir)) return 0;
    std::wstring v = volumeOf(dir); DWORD sn = 0;
    if (v.empty() || !GetVolumeInformationW(v.c_str(), nullptr, 0, &sn, nullptr, nullptr, nullptr, 0)) return 0xFFFFFFFFu;
    return sn;
}
static void sigMac(const SkStoreSig& s, uint32_t serial, const uint8_t key[32], uint8_t out[32]) {
    uint8_t b[offsetof(SkStoreSig, mac) + 4]; memcpy(b, &s, offsetof(SkStoreSig, mac)); memcpy(b + offsetof(SkStoreSig, mac), &serial, 4);
    skc::hmacSha256(key, 32, b, sizeof(b), out);
}
static bool storeSigRead(const std::wstring& dir, SkStoreSig& s) {
    std::vector<uint8_t> b;
    if (!readBytes(dir + L"\\store.sig", b, 4096) || b.size() != sizeof(SkStoreSig)) return false;
    memcpy(&s, b.data(), sizeof(s));
    if (memcmp(s.magic, SIG_MAGIC, 8) != 0) return false;
    uint8_t k[32], m[32]; if (!pcKey(k)) return false;
    sigMac(s, storeVolSerial(dir), k, m); SecureZeroMemory(k, 32);
    return skc::ctEqual(m, s.mac, 32);
}
static bool storeVerified(const std::wstring& dir, SkStoreSig* out = nullptr) { SkStoreSig s; if (!storeSigRead(dir, s)) return false; if (out) *out = s; return true; }
static bool storeOnRemovable(const std::wstring& dir) {
    if (isUnc(dir)) return false;
    std::wstring v = volumeOf(dir); if (v.empty()) return false;
    return GetDriveTypeW(v.c_str()) == DRIVE_REMOVABLE;
}
// WinPE: only registered stores (called at the end of allStores())
static bool g_peNoted = false;
static std::vector<std::wstring> skPeStores(const std::vector<std::wstring>& in) {
    std::vector<std::wstring> out; uint8_t k[32]; bool key = pcKey(k); SecureZeroMemory(k, 32);
    int ignored = 0;
    for (auto& d : in) {
        bool ok = key ? storeVerified(d) : !storeOnRemovable(d);
        if (ok) out.push_back(d); else ++ignored;
    }
    if (!g_peNoted && (ignored || !key) && skEnv(L"SK_GUI") != L"1") {
        g_peNoted = true;
        if (!key) epr(L"NOTE: this restore system has no PC key (built by hand) - stores on removable drives are ignored.\n");
        if (ignored) epr(L"NOTE: %d store(s) ignored - not registered to this PC (a store is registered when SnapKit creates it, or with 'snapkit store-register').\n", ignored);
    }
    return out;
}
// ---- generation of the restore password file (%ProgramData%\SnapKit\auth.gen)
static uint64_t authGenRead() { std::vector<uint8_t> b; uint64_t g = 0; std::wstring pd = pdDirRaw(); if (!pd.empty() && readBytes(pd + L"\\auth.gen", b, 64) && b.size() == 8) memcpy(&g, b.data(), 8); return g; }
static void authGenWrite(uint64_t g) { std::wstring pd = pdDirRaw(); if (!pd.empty()) writeBytes(pd + L"\\auth.gen", &g, 8); }
static bool pdAuthBytes(std::vector<uint8_t>& b) {
    std::wstring pd = pdDirRaw(); b.clear();
    if (pd.empty() || skPeMode() || !readBytes(pd + L"\\auth.dat", b, 4096) || b.size() != sizeof(SkAuth)) { b.clear(); return false; }
    return memcmp(b.data(), AUTH_MAGIC, 8) == 0;
}
// write auth.dat (the PC's own copy) + store.sig into one store (Windows only, needs the PC key)
static bool storeSign(const std::wstring& dir, uint64_t gen, const std::vector<uint8_t>& auth) {
    uint8_t k[32]; if (skPeMode() || !pcKey(k)) return false;
    SkStoreSig s{}; SkStoreSig old;
    bool keepId = storeSigRead(dir, old);
    memcpy(s.magic, SIG_MAGIC, 8);
    if (keepId) memcpy(s.id, old.id, 16); else skc::randomBytes(s.id, 16);
    s.gen = gen;
    bool ok = true;
    if (!auth.empty()) { ok = writeBytes(dir + L"\\auth.dat", auth.data(), auth.size()); skc::sha256(auth.data(), auth.size(), s.authHash); }
    sigMac(s, storeVolSerial(dir), k, s.mac); SecureZeroMemory(k, 32);
    return ok && writeBytes(dir + L"\\store.sig", &s, sizeof(s));
}
static uint64_t maxVerifiedGen() { uint64_t m = 0; SkStoreSig s; for (auto& d : allStores()) if (storeVerified(d, &s) && s.gen > m) m = s.gen; return m; }
// the generation every store should carry now (never lower than what a registered store already has)
static uint64_t authGenCurrent() {
    uint64_t g = authGenRead(), m = maxVerifiedGen();
    if (m > g) { g = m + 1; authGenWrite(g); }
    return g;
}
static bool storeUpToDate(const std::wstring& dir, uint64_t gen, const std::vector<uint8_t>& auth) {
    SkStoreSig s; if (!storeVerified(dir, &s) || s.gen != gen) return false;
    uint8_t h[32] = {0}; if (!auth.empty()) skc::sha256(auth.data(), auth.size(), h);
    if (memcmp(h, s.authHash, 32) != 0) return false;
    if (auth.empty()) return true;
    std::vector<uint8_t> cur; return readBytes(dir + L"\\auth.dat", cur, 4096) && cur == auth;
}
// register one store (store-init, nas-add, store-move, store-register)
static bool authSyncDir(const std::wstring& dir) {
    if (skPeMode()) return false;
    std::vector<uint8_t> a; pdAuthBytes(a);
    uint64_t g = authGenCurrent();
    if (storeUpToDate(dir, g, a)) return true;
    return storeSign(dir, g, a);
}
// stores SnapKit itself set up: the default store, the per-drive map targets, NAS stores (nas.dat), a SNAPSTORE partition on a
// fixed disk. Used once after the upgrade to sec fix 3 (later stores are registered when they are created).
static std::wstring storeKey(const std::wstring& d) {
    std::wstring s = d; while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    if (s.size() >= 3 && s[1] == L':' && s[2] == L'\\') { std::wstring v = volumeOf(s.substr(0, 3)); if (!v.empty()) s = v + s.substr(3); }
    return lower(s);
}
static bool storeKnown(const std::wstring& d) {
    if (isUnc(d)) return true;                                       // only shares the admin added with nas-add are listed
    std::wstring k = storeKey(d);
    std::wstring def = readDefaultStore(); if (!def.empty() && storeKey(def) == k) return true;
    for (auto& kv : loadStoreMap()) if (storeKey(kv.second) == k) return true;
    std::wstring v = volumeOf(d);
    if (!v.empty() && GetDriveTypeW(v.c_str()) == DRIVE_FIXED) {
        wchar_t lab[MAX_PATH + 1] = {0};
        if (GetVolumeInformationW(v.c_str(), lab, MAX_PATH, nullptr, nullptr, nullptr, nullptr, 0) && _wcsicmp(lab, STORE_LABEL) == 0) return true;
    }
    return false;
}
// keep every registered store current; with knownToo also register the stores SnapKit set up itself (install / upgrade / secure)
static int authSyncAll(bool knownToo, bool quiet) {
    if (skPeMode()) return 0;
    uint8_t k[32]; if (!pcKey(k)) { if (!quiet) epr(L"WARNING: no PC key (machine.key unreadable) - stores could not be registered for the restore system.\n"); return 0; }
    SecureZeroMemory(k, 32);
    std::vector<uint8_t> a; pdAuthBytes(a);
    uint64_t g = authGenCurrent(); int n = 0;
    for (auto& d : allStores()) {
        bool reg = storeVerified(d);
        if (!reg && !(knownToo && storeKnown(d))) { if (!quiet) pr(L"store %ls: not registered for the restore system (run 'snapkit store-register %ls' if it is yours)\n", d.c_str(), d.c_str()); continue; }
        if (storeUpToDate(d, g, a) || storeSign(d, g, a)) { ++n; if (!quiet) pr(L"store %ls: registered for the restore system\n", d.c_str()); }
        else if (!quiet) epr(L"WARNING: store %ls could not be registered (error %lu)\n", d.c_str(), GetLastError());
    }
    return n;
}
// ---- restore password file: Windows = ProgramData copy; WinPE = the registered store with the highest generation
static bool loadAuth(SkAuth& a) {
    if (!skPeMode()) { std::wstring pd = pdDir(); if (!pd.empty() && loadAuthFrom(pd + L"\\auth.dat", a)) return true; }
    uint8_t k[32]; bool key = pcKey(k); SecureZeroMemory(k, 32);
    if (key) {
        struct C { std::wstring d; SkStoreSig s; }; std::vector<C> v;
        for (auto& d : allStores()) { SkStoreSig s; if (storeVerified(d, &s)) v.push_back({d, s}); }
        std::stable_sort(v.begin(), v.end(), [](const C& x, const C& y) { return x.s.gen > y.s.gen; });
        if (!v.empty()) {
            uint64_t top = v[0].s.gen;
            for (auto& c : v) {                                          // only the newest generation counts, never an older copy
                if (c.s.gen != top) break;
                if (isZero(c.s.authHash, 32)) return false;              // newest registered state: no password file
                std::vector<uint8_t> b; uint8_t h[32];
                if (!readBytes(c.d + L"\\auth.dat", b, 4096) || b.size() != sizeof(SkAuth)) continue;
                skc::sha256(b.data(), b.size(), h);
                if (memcmp(h, c.s.authHash, 32) != 0) continue;            // changed after it was registered: never used
                memcpy(&a, b.data(), sizeof(a));
                if (memcmp(a.magic, AUTH_MAGIC, 8) == 0 && a.version == 1) return true;
            }
            // the newest registered password file is missing or was changed: fail closed (a password nobody can type)
            if (!g_peNoted && skEnv(L"SK_GUI") != L"1") { g_peNoted = true; epr(L"WARNING: the restore password file of the snapshot store was changed or is missing - restore is locked here. Start Windows and run SnapKit there.\n"); }
            memset(&a, 0, sizeof(a)); memcpy(a.magic, AUTH_MAGIC, 8); a.version = 1; a.flags = AF_PASSWORD; a.iters = PBKDF2_ITERS;
            skc::randomBytes(a.salt, 16); skc::randomBytes(a.verifier, 32);
            return true;
        }
        if (skPeMode() || !v.empty()) return false;
    }
    if (!skPeMode()) return loadAuthLegacy(a);
    // WinPE without a PC key: allStores() already skips removable drives; a copy WITH a password wins
    bool have = false;
    for (auto& d : allStores()) { SkAuth t; if (loadAuthFrom(d + L"\\auth.dat", t)) { if (!have || ((t.flags & AF_PASSWORD) && !(a.flags & AF_PASSWORD))) a = t; have = true; } }
    return have;
}
static void saveAuth(const SkAuth& a) {
    saveAuthLegacy(a);
    if (skPeMode()) return;
    uint64_t g = std::max(authGenRead(), maxVerifiedGen()) + 1; authGenWrite(g);
    std::vector<uint8_t> b((const uint8_t*)&a, (const uint8_t*)&a + sizeof(a));
    for (auto& d : allStores()) if (storeVerified(d)) storeSign(d, g, b);   // registered stores only (a stick plugged in now is not)
}

// ---- console / piped line input (text menu). Never the C runtime's buffered stdin: one byte at a time from a pipe, so
// the next program in the menu gets the next line.
static bool readLineIn(const wchar_t* prompt, std::wstring& out, bool hidden) {
    out.clear();
    HANDLE hi = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0;
    HANDLE ho = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    DWORD w = 0;
    if (ho != INVALID_HANDLE_VALUE) { if (prompt && *prompt) WriteConsoleW(ho, prompt, (DWORD)wcslen(prompt), &w, nullptr); }
    else if (prompt && *prompt) fwprintf(stderr, L"%ls", prompt);
    bool ok = false;
    if (hi != INVALID_HANDLE_VALUE && GetConsoleMode(hi, &mode)) {
        DWORD m2 = (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~(DWORD)(hidden ? ENABLE_ECHO_INPUT : 0);
        if (!hidden) m2 |= ENABLE_ECHO_INPUT;
        SetConsoleMode(hi, m2);
        wchar_t buf[512] = {0}; DWORD n = 0;
        ok = ReadConsoleW(hi, buf, 511, &n, nullptr) && n > 0;
        SetConsoleMode(hi, mode);
        if (ok) out.assign(buf, n);
        SecureZeroMemory(buf, sizeof(buf));
        if (hidden && ho != INVALID_HANDLE_VALUE) WriteConsoleW(ho, L"\r\n", 2, &w, nullptr);
    } else if (hi != INVALID_HANDLE_VALUE) {
        std::string s; char c; DWORD n = 0; bool any = false;
        while (s.size() < 2048 && ReadFile(hi, &c, 1, &n, nullptr) && n == 1) { any = true; if (c == '\n') break; s += c; }
        ok = any;
        out = fromUtf8(s);
        if (!s.empty()) SecureZeroMemory(&s[0], s.size());
    }
    if (ho != INVALID_HANDLE_VALUE) CloseHandle(ho);
    while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n')) out.pop_back();
    return ok;
}
static std::wstring trimW(const std::wstring& s) { size_t a = s.find_first_not_of(L" \t"), b = s.find_last_not_of(L" \t"); return a == std::wstring::npos ? L"" : s.substr(a, b - a + 1); }
// snapkit menu-ask <choice|mode|yn|confirm|drive|folder|pause> : one answer -> one checked token on stdout
//   choice : R C D N H, a snapshot number (1-6 digits), EMPTY, BAD     mode : F (Enter) A D X, BAD
//   yn     : Y or N (anything else = N)        confirm : YES or NO (only the word YES, in capitals)   erase : ERASE or NO
//   number : digits (a snapshot or disk number), EMPTY, BAD
//   drive  : auto (Enter) or X:, BAD           folder  : EMPTY or a plain path X:\letters digits space _ - . \  , BAD
//   pause  : waits for Enter.   End of input (Ctrl+Z / closed pipe): EOF
static int cmdMenuAsk(const std::vector<std::wstring>& a) {
    std::wstring kind = a.empty() ? L"choice" : lower(a[0]), in;
    const wchar_t* prompt = kind == L"choice" ? L"Choice: " : kind == L"mode" ? L"Mode: " : kind == L"yn" ? L"(Y/N): " :
                            kind == L"confirm" ? L"Type YES to continue: " : kind == L"pause" ? L"Press Enter to continue . . . " : L": ";
    if (a.size() > 1 && !a[1].empty()) prompt = a[1].c_str();
    if (!readLineIn(prompt, in, false)) { pr(L"EOF\n"); return 0; }
    std::wstring t = trimW(in), u = t; for (auto& c : u) c = (wchar_t)towupper(c);
    auto allDigits = [](const std::wstring& s) { if (s.empty() || s.size() > 6) return false; for (wchar_t c : s) if (c < L'0' || c > L'9') return false; return true; };
    if (kind == L"pause") { pr(L"OK\n"); return 0; }
    if (kind == L"choice") {
        if (u.empty()) pr(L"EMPTY\n");
        else if (u.size() == 1 && wcschr(L"RCDNH", u[0])) pr(L"%lc\n", u[0]);
        else if (allDigits(u) && _wtoi(u.c_str()) > 0) pr(L"%d\n", _wtoi(u.c_str()));
        else pr(L"BAD\n");
        return 0;
    }
    if (kind == L"mode") { if (u.empty()) pr(L"F\n"); else if (u.size() == 1 && wcschr(L"FADX", u[0])) pr(L"%lc\n", u[0]); else pr(L"BAD\n"); return 0; }
    if (kind == L"yn") { pr(u == L"Y" || u == L"YES" ? L"Y\n" : L"N\n"); return 0; }
    if (kind == L"confirm") { pr(t == L"YES" ? L"YES\n" : L"NO\n"); return 0; }
    if (kind == L"erase") { pr(t == L"ERASE" ? L"ERASE\n" : L"NO\n"); return 0; }
    if (kind == L"number") { if (u.empty()) pr(L"EMPTY\n"); else if (allDigits(u)) pr(L"%d\n", _wtoi(u.c_str())); else pr(L"BAD\n"); return 0; }
    if (kind == L"drive") {
        if (u.empty() || u == L"AUTO") pr(L"auto\n");
        else if ((u.size() == 1 || (u.size() == 2 && u[1] == L':')) && u[0] >= L'A' && u[0] <= L'Z') pr(L"%lc:\n", u[0]);
        else pr(L"BAD\n");
        return 0;
    }
    if (kind == L"folder") {
        if (t.empty()) { pr(L"EMPTY\n"); return 0; }
        bool ok = t.size() >= 3 && t.size() <= 200 && iswalpha(t[0]) && t[0] < 128 && t[1] == L':' && t[2] == L'\\' && t.find(L"..") == std::wstring::npos;
        for (size_t i = 3; ok && i < t.size(); ++i) { wchar_t c = t[i]; if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L' ' || c == L'_' || c == L'-' || c == L'.' || c == L'\\')) ok = false; }
        if (ok) pr(L"%ls\n", t.c_str()); else pr(L"BAD\n");
        return 0;
    }
    epr(L"usage: snapkit menu-ask choice|mode|number|yn|confirm|erase|drive|folder|pause [prompt]\n");
    return 1;
}

// ---- technician unlock for the command prompt of the restore system
static const char* PECMD_DOMAIN = "SNAPKIT-PECMD-1";
static std::wstring unlockReqPath() { std::wstring pd = pdDirRaw(); if (pd.empty()) pd = L"X:\\ProgramData\\SnapKit"; CreateDirectoryW(pd.substr(0, pd.find_last_of(L'\\')).c_str(), nullptr); CreateDirectoryW(pd.c_str(), nullptr); return pd + L"\\pecmd.req"; }
// the pending request (reused until it is answered, so the code on the screen stays the same)
static bool unlockRequest(uint8_t req[19], bool create) {
    std::vector<uint8_t> b; std::wstring f = unlockReqPath();
    if (readBytes(f, b, 64) && b.size() == 19 && b[0] == 2) { uint8_t h[32]; skc::sha256(b.data(), 17, h); if (h[0] == b[17] && h[1] == b[18]) { memcpy(req, b.data(), 19); return true; } }
    if (!create) return false;
    req[0] = 2; memset(req + 1, 0, 8);
    SkAuth au; SkStoreSig s;
    if (loadAuth(au)) memcpy(req + 1, au.installId, 8);
    else for (auto& d : allStores()) if (storeVerified(d, &s)) { memcpy(req + 1, s.id, 8); break; }
    if (!skc::randomBytes(req + 9, 8)) return false;
    uint8_t h[32]; skc::sha256(req, 17, h); req[17] = h[0]; req[18] = h[1];
    return writeBytes(f, req, 19);
}
static bool unlockCheck(const std::wstring& code) {
    uint8_t req[19]; if (!unlockRequest(req, false)) return false;
    std::string c; for (wchar_t w : code) { if (w > 127) return false; c += (char)w; }
    std::vector<uint8_t> sig, pub;
    if (!skc::base32Dec(c, sig)) return false;
    if (sig.size() != 64 || !skc::hexDec(SK_RESET_PUBKEY_HEX, pub) || pub.size() != 64) return false;
    uint8_t h[32]; skc::Sha256 s; s.update(PECMD_DOMAIN, strlen(PECMD_DOMAIN)); s.update(req, 19); s.final(h);
    if (!skc::ecdsaVerify(pub.data(), h, sig.data())) return false;
    DeleteFileW(unlockReqPath().c_str());                               // single use
    return true;
}
static std::wstring unlockCodeText(const uint8_t req[19]) { return fromUtf8(skc::group(skc::base32Enc(req, 19))); }
// snapkit boot-unlock request | apply <code> | gate | status
//   gate (text menu, option C): restore password set -> asks it; none set -> shows the request code and asks the unlock code.
//   exit 0 = the command prompt may open, 20 = wrong password, 31 = no valid unlock code, 22 = no request
static int cmdBootUnlock(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"gate" : lower(a[0]);
    SkAuth au; bool pwSet = loadAuth(au) && (au.flags & AF_PASSWORD);
    if (sub == L"status") { pr(pwSet ? L"Command prompt: restore password\n" : L"Command prompt: technician unlock code\n"); return 0; }
    if (sub == L"request") {
        uint8_t req[19]; if (!unlockRequest(req, true)) { epr(L"ERROR: could not make a request code.\n"); return 22; }
        pr(L"Request code: %ls\n", unlockCodeText(req).c_str());
        return 0;
    }
    if (sub == L"apply") {
        if (a.size() < 2) { epr(L"usage: snapkit boot-unlock apply <unlock code>\n"); return 1; }
        uint8_t req[19]; if (!unlockRequest(req, false)) { epr(L"ERROR: no pending request. Run 'snapkit boot-unlock request' first.\n"); return 22; }
        if (!unlockCheck(a[1])) { epr(L"Unlock code not valid for this request code.\n"); Sleep(1500); return 31; }
        pr(L"Unlocked.\n"); return 0;
    }
    if (sub == L"gate") {
        auto say = [&](const std::wstring& s) { pr(L"%ls", s.c_str()); };   // stdout = the menu's console
        int rc = 31;
        if (pwSet) {
            rc = 20;
            for (int t = 0; t < 3 && rc; ++t) {
                std::wstring pw; uint8_t kek[32];
                if (!readLineIn(L"SnapKit restore password: ", pw, true)) break;
                if (checkPw(au, pw, kek)) rc = 0; else say(L"Wrong password.\r\n");
                SecureZeroMemory(kek, 32); if (!pw.empty()) SecureZeroMemory(&pw[0], pw.size() * sizeof(wchar_t));
            }
        } else {
            uint8_t req[19];
            if (!unlockRequest(req, true)) rc = 22;
            else {
                say(L"\r\n  The command prompt is only for technicians and is locked on this PC.\r\n"
                    L"  Send this request code to Anis Ansari (anis.ansari1991@gmail.com) or your administrator:\r\n\r\n      " + unlockCodeText(req) + L"\r\n\r\n");
                for (int t = 0; t < 3 && rc; ++t) {
                    std::wstring code;
                    if (!readLineIn(L"  Unlock code (Enter = back): ", code, false) || trimW(code).empty()) break;
                    if (unlockCheck(code)) rc = 0; else { say(L"  This unlock code is not valid.\r\n"); Sleep(1500); }
                }
            }
        }
        return rc;
    }
    epr(L"usage: snapkit boot-unlock request | apply <code> | gate | status\n");
    return 1;
}
// snapkit pc-key export <file> (setup: into the restore image) | status
// snapkit store-register <X:|folder>   (admin; asks the restore password when one is set)
static int cmdPcKey(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    if (sub == L"export") {
        if (a.size() < 2) { epr(L"usage: snapkit pc-key export <file>\n"); return 1; }
        if (skPeMode() || !secIsAdmin()) { epr(L"ERROR: run as Administrator on the installed Windows.\n"); return 5; }
        uint8_t k[32]; if (!pcKey(k)) { epr(L"ERROR: the PC key is not available (machine.key).\n"); return 5; }
        uint8_t b[40]; memcpy(b, PCKEY_MAGIC, 8); memcpy(b + 8, k, 32); SecureZeroMemory(k, 32);
        bool ok = writeBytes(a[1], b, 40); SecureZeroMemory(b, 40);
        if (!ok) { epr(L"ERROR: cannot write %ls (error %lu)\n", a[1].c_str(), GetLastError()); return 4; }
        pr(L"PC key written for the restore system.\n");
        return 0;
    }
    if (sub == L"status") {
        uint8_t k[32]; bool key = pcKey(k); SecureZeroMemory(k, 32);
        pr(L"Mode: %ls\nPC key: %ls\n", skPeMode() ? L"restore system (WinPE)" : L"Windows", key ? L"present" : L"MISSING");
        if (!skPeMode()) for (auto& d : allStores()) { SkStoreSig s; bool v = storeVerified(d, &s); pr(L"  %ls  %ls\n", d.c_str(), v ? (L"registered (generation " + std::to_wstring(s.gen) + L")").c_str() : L"NOT registered"); }
        else for (auto& d : allStores()) pr(L"  %ls  registered\n", d.c_str());
        return key ? 0 : 1;
    }
    epr(L"usage: snapkit pc-key export <file> | status\n");
    return 1;
}
static int cmdStoreRegister(const std::wstring& where) {
    if (skPeMode() || !secIsAdmin()) { epr(L"ERROR: run as Administrator on the installed Windows.\n"); return 5; }
    if (int rc = requirePassword(L"registering a store")) return rc;
    std::wstring dir = where;
    if (dir.size() <= 3 && dir.size() >= 2 && dir[1] == L':') dir = normLetter(dir) + L"\\" + STORE_DIR;
    else if (isUnc(dir)) dir = nasStoreDir(dir);
    if (!fileExists(dir + L"\\" + STORE_MARK)) { epr(L"ERROR: %ls is not a SnapKit store.\n", dir.c_str()); return 4; }
    secStoreAcl(dir, true, true);
    if (!authSyncDir(dir)) { epr(L"ERROR: could not register %ls (error %lu)\n", dir.c_str(), GetLastError()); return 4; }
    pr(L"Store %ls registered: the restore system of this PC uses it.\n", dir.c_str());
    return 0;
}
// ---------------------------------------------------------------- VSS
// vss fix (2026-12-16): a snapshot set that fails is ALWAYS aborted.
// Before: a failure after StartSnapshotSet left the set "in progress" (no AbortBackup, IVssBackupComponents kept until
// the process ended), so later snapshots on the PC - ours and other VSS tools' - failed with
// VSS_E_SNAPSHOT_SET_IN_PROGRESS (0x80042316). Microsoft Learn, IVssBackupComponents::AbortBackup: "This method must be
// called if a backup operation terminates after the creation of a shadow copy set with StartSnapshotSet and before
// DoSnapshotSet returns."
// Now:
//  - VssSetGuard (RAII) owns the IVssBackupComponents while a set is built. Every exit before commit() - error, early
//    return, simulated test failure - calls AbortBackup, deletes snapshots already made (DeleteSnapshots on the set,
//    force) and releases the object. IVssAsync objects are released by AsyncRef; a failed Wait cancels the operation.
//  - A committed set (snapshot made, being read) stays in a live list. die()/dieHr() and Ctrl+C / console close call
//    skVssEmergency(), which aborts + deletes + releases every live set before the process exits (ExitProcess runs no
//    destructors). vssFinish() (success: BackupComplete) and vssDiscard() (failure: abort + delete) take it off the list.
//  - 0x80042316 at Start/Add/Prepare/Do (another program's set still running): wait 10 s and retry once.
//  - vssCreate() no longer exits the process on a VSS error: it returns false (cmdCreate -> code 3), so "create C: D:"
//    goes on with the next drive.
// Test hook (CI only; read only by an elevated administrator / SYSTEM process, not inside WinPE, like the other SK_* test
// hooks): SK_TEST_VSS_FAIL=<step>[:<n>]  step = start | add | prepare | do | after | inprogress | image
//   start/add/prepare/do = fail right after that VSS call succeeded (the set is really started on the VSS service),
//   after = after the snapshot exists, inprogress = report 0x80042316 after StartSnapshotSet (exercises the retry),
//   image = die() in cmdCreate right after the shadow device is opened (exercises skVssEmergency).
//   :n = only the n-th snapshot set this process builds (1 = first), otherwise every set.
// vss writers fix (2026-12-23, real Win10 32-bit 1809 VM, TEST build 31d439c): the first snapshot after setup failed with
// "GatherWriterMetadata (HRESULT 0x80042318)" = VSS_E_WRITER_INFRASTRUCTURE (the VSS writers did not answer; common right
// after heavy DISM work, on a fresh VM, or when one writer is broken), and setup then blamed "store too small".
// Now (every snapshot path: setup's first snapshot, window app, daily task, pre-install, clone - all use vssBuildSetRetry):
//  - a writer-class error (0x80042318 writer infrastructure, 0x80042319 writer not responding, 0x80042409 writer status
//    not available, 0x800423F0-F7 writer errors, 0x80042313/14 flush/hold timeouts, 0x80042302 at GatherWriterMetadata /
//    PrepareForBackup) -> the VSS service is started if it is stopped, then up to 3 tries WITH writers (waits 15 s, 30 s);
//  - still failing -> one snapshot set WITHOUT writers (VSS_CTX_FILE_SHARE_BACKUP: non-persistent, auto-release, no writer
//    is asked; GatherWriterMetadata / PrepareForBackup / BackupComplete are not called). The snapshot is crash-consistent (like a power cut:
//    Windows itself and normal files are fine; an open database may replay its own log on restore). EN + AR note, one line
//    in snapshot.log, and the result file says "ok-nowriters".
// Test hooks (CI only, admin, not in WinPE): SK_TEST_VSS_WRITERS=<n|all> = GatherWriterMetadata reports 0x80042318 on the
// first n tries with writers of this process (all = always); SK_TEST_VSS_WAIT_MS=<ms> = shorter waits between tries.
static void appendLog(const std::wstring& file, const std::wstring& line);
static std::wstring nowText();
static const HRESULT SK_VSS_E_SET_IN_PROGRESS = (HRESULT)0x80042316L;
static std::wstring hexHr(HRESULT hr) { wchar_t b[16]; swprintf(b, 16, L"0x%08lX", (unsigned long)hr); return b; }
struct Shadow {
    IVssBackupComponents* bc = nullptr;
    std::wstring device;
    VSS_ID setId = GUID_NULL;
    int state = 0;                    // 0 = nothing, 1 = set started (in progress), 2 = snapshots made
    bool noWriters = false;           // vss writers fix: made without writers (no BackupComplete)
};
static bool g_vssLastNoWriters = false;   // the last successful set of this process was made without writers
static HRESULT g_vssWriterHr = S_OK;      // writers did not answer AND the set without writers failed too: the writers' error
typedef HRESULT (STDAPICALLTYPE *PFN_CreateVBC)(IVssBackupComponents**);
typedef void (APIENTRY *PFN_FreeProps)(VSS_SNAPSHOT_PROP*);
static PFN_FreeProps pFreeProps;

// ---- live list (sets this process holds), used by skVssEmergency on any exit path
struct VssLive { IVssBackupComponents* bc; VSS_ID set; int state; };
static SRWLOCK g_vssLock = SRWLOCK_INIT;
static std::vector<VssLive> g_vssLive;
static void vssDiscardRaw(IVssBackupComponents* bc, const VSS_ID& set, int state) {
    if (!bc) return;
    if (state >= 1) bc->AbortBackup();                    // ignored by VSS when nothing is under way
    if (state >= 2 && set != GUID_NULL) {                 // snapshots already made: delete them now (non-persistent anyway)
        LONG del = 0; VSS_ID bad = GUID_NULL;
        bc->DeleteSnapshots(set, VSS_OBJECT_SNAPSHOT_SET, TRUE, &del, &bad);
    }
    bc->Release();
}
static void vssLiveSet(IVssBackupComponents* bc, const VSS_ID& set, int state) {
    AcquireSRWLockExclusive(&g_vssLock);
    bool found = false;
    for (auto& l : g_vssLive) if (l.bc == bc) { l.set = set; l.state = state; found = true; }
    if (!found) g_vssLive.push_back({bc, set, state});
    ReleaseSRWLockExclusive(&g_vssLock);
}
static bool vssLiveTake(IVssBackupComponents* bc) {       // true = it was on the list (now removed)
    AcquireSRWLockExclusive(&g_vssLock);
    bool had = false;
    for (size_t i = 0; i < g_vssLive.size(); ++i) if (g_vssLive[i].bc == bc) { g_vssLive.erase(g_vssLive.begin() + i); had = true; break; }
    ReleaseSRWLockExclusive(&g_vssLock);
    return had;
}
static void skVssEmergency() {
    std::vector<VssLive> v;
    AcquireSRWLockExclusive(&g_vssLock); v.swap(g_vssLive); ReleaseSRWLockExclusive(&g_vssLock);
    for (auto& l : v) {
        vssDiscardRaw(l.bc, l.set, l.state);
        fwprintf(stderr, L"(VSS snapshot set %ls on exit)\n", l.state >= 2 ? L"aborted and deleted" : L"aborted");
    }
}
static BOOL WINAPI vssCtrlHandler(DWORD) { skVssEmergency(); return FALSE; }   // FALSE: the normal Ctrl+C / close exit follows

// ---- test hook (see the header)
static int g_vssSetNo = 0;                                // snapshot sets built (attempts) by this process
static bool vssTestFail(const wchar_t* step) {
    static int init = 0; static std::wstring what; static int nth = 0;
    if (!init) {
        init = 1;
        wchar_t b[64] = {0};
        if (skHookVar(L"SK_TEST_VSS_FAIL", b, 64) && b[0] && secIsAdmin() && !secInPE()) {
            what = b; size_t k = what.find(L':');
            if (k != std::wstring::npos) { nth = _wtoi(what.c_str() + k + 1); what.resize(k); }
            for (auto& c : what) c = towlower(c);
        }
    }
    if (what.empty() || what != step) return false;
    if (nth > 0 && g_vssSetNo != nth) return false;
    epr(L"(test) SK_TEST_VSS_FAIL: simulated VSS failure at '%ls' (set %d)\n", step, g_vssSetNo);
    return true;
}

static int g_vssWriterTries = 0;                          // tries WITH writers made by this process (test hook counter)
static bool vssTestWriters() {                            // SK_TEST_VSS_WRITERS=<n|all>
    static int init = 0; static int n = 0;
    if (!init) {
        init = 1; wchar_t b[32] = {0};
        if (skHookVar(L"SK_TEST_VSS_WRITERS", b, 32) && b[0] && secIsAdmin() && !secInPE()) n = _wcsicmp(b, L"all") == 0 ? 1000000 : _wtoi(b);
    }
    if (n <= 0 || g_vssWriterTries > n) return false;
    epr(L"(test) SK_TEST_VSS_WRITERS: simulated 0x80042318 at GatherWriterMetadata (try %d)\n", g_vssWriterTries);
    return true;
}
static DWORD vssWaitMs(DWORD normal) {
    wchar_t b[32] = {0};
    if (skHookVar(L"SK_TEST_VSS_WAIT_MS", b, 32) && b[0] && secIsAdmin() && !secInPE()) return (DWORD)_wtoi(b);
    return normal;
}
// errors that mean "the VSS writers did not answer" (a snapshot without writers can still be made)
static bool vssWriterError(HRESULT hr, const wchar_t* step) {
    unsigned long u = (unsigned long)hr;
    if (u == 0x80042318UL || u == 0x80042319UL || u == 0x80042409UL || u == 0x80042313UL || u == 0x80042314UL) return true;
    if (u >= 0x800423F0UL && u <= 0x800423F7UL) return true;
    if (u == 0x80042302UL && step && (wcscmp(step, L"GatherWriterMetadata") == 0 || wcscmp(step, L"PrepareForBackup") == 0)) return true;
    return false;
}
// the Volume Shadow Copy service: start it when it is stopped (some cleaned-up / fresh PCs set it to manual and it hangs)
static void vssServiceEnsure() {
    SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT); if (!m) return;
    SC_HANDLE sv = OpenServiceW(m, L"VSS", SERVICE_QUERY_STATUS | SERVICE_START);
    if (sv) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(sv, &st) && st.dwCurrentState == SERVICE_STOPPED) {
            pr(L"VSS: the Volume Shadow Copy service was stopped - starting it.\n");
            StartServiceW(sv, 0, nullptr);
            for (int i = 0; i < 30 && QueryServiceStatus(sv, &st) && st.dwCurrentState != SERVICE_RUNNING; ++i) Sleep(1000);
        }
        CloseServiceHandle(sv);
    }
    CloseServiceHandle(m);
}

struct AsyncRef {                                         // releases an IVssAsync on every path
    IVssAsync* a = nullptr;
    ~AsyncRef() { if (a) a->Release(); }
    HRESULT wait() {
        if (!a) return S_OK;
        HRESULT w = a->Wait(), st = S_OK;
        if (FAILED(w)) a->Cancel(); else a->QueryStatus(&st, nullptr);
        a->Release(); a = nullptr;
        return FAILED(w) ? w : st;
    }
};
class VssSetGuard {                                       // RAII: no exit before commit() leaves a set in progress
public:
    IVssBackupComponents* bc = nullptr;
    VSS_ID set = GUID_NULL;
    int state = 0;
    ~VssSetGuard() { discard(); }
    void started(const VSS_ID& s) { set = s; state = 1; vssLiveSet(bc, set, state); }
    void made() { state = 2; vssLiveSet(bc, set, state); }
    void discard() {
        if (!bc) return;
        vssLiveTake(bc);
        vssDiscardRaw(bc, set, state);
        bc = nullptr; state = 0;
    }
    void commit(Shadow& s) {                              // the caller owns it now (stays on the live list until finish/discard)
        s.bc = bc; s.setId = set; s.state = state;
        if (bc) vssLiveSet(bc, set, state);
        bc = nullptr;
    }
};

static bool vssCom() {
    static bool comReady = false;
    if (comReady) return true;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) { epr(L"ERROR: CoInitializeEx (HRESULT 0x%08lX)\n", (unsigned long)hr); return false; }
    comReady = true;
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                         RPC_C_IMP_LEVEL_IDENTIFY, nullptr, EOAC_DYNAMIC_CLOAKING, nullptr);
    static bool ctrl = false;
    if (!ctrl) { SetConsoleCtrlHandler(vssCtrlHandler, TRUE); ctrl = true; }
    return true;
}
// one VSS snapshot set for one or more drive letters; devices[i] = shadow device of letters[i].
// Returns S_OK, or the failing HRESULT with step = the VSS call that failed. Nothing is left behind on failure.
static HRESULT vssBuildSet(const std::vector<std::wstring>& letters, Shadow& out, std::vector<std::wstring>& devices, const wchar_t*& step, bool noWriters = false) {
    step = L"CreateVssBackupComponents";
    wchar_t vsys[MAX_PATH]; GetSystemDirectoryW(vsys, MAX_PATH);
    HMODULE hv = LoadLibraryW((std::wstring(vsys) + L"\\vssapi.dll").c_str());   // sec fix 18 (M7): System32 only, never a vssapi.dll next to the exe
    PFN_CreateVBC pCreate = hv ? (PFN_CreateVBC)GetProcAddress(hv, "CreateVssBackupComponentsInternal") : nullptr;
    pFreeProps = hv ? (PFN_FreeProps)GetProcAddress(hv, "VssFreeSnapshotPropertiesInternal") : nullptr;
    if (!pCreate) return REGDB_E_CLASSNOTREG;
    step = L"CoInitializeEx";
    if (!vssCom()) return E_FAIL;
    ++g_vssSetNo;
    VssSetGuard g; AsyncRef a; HRESULT hr;
    step = L"CreateVssBackupComponents";
    if (FAILED(hr = pCreate(&g.bc))) { g.bc = nullptr; return hr; }
    step = L"InitializeForBackup";      if (FAILED(hr = g.bc->InitializeForBackup())) return hr;
    if (noWriters) {                    // vss writers fix: no writer is asked (non-persistent, auto-release)
        step = L"SetContext";           if (FAILED(hr = g.bc->SetContext(VSS_CTX_FILE_SHARE_BACKUP))) return hr;
        g.bc->SetBackupState(false, false, VSS_BT_COPY, false);   // only about writers: its result does not matter here
    } else {
        step = L"SetBackupState";       if (FAILED(hr = g.bc->SetBackupState(false, false, VSS_BT_COPY, false))) return hr;
        ++g_vssWriterTries;
        step = L"GatherWriterMetadata";
        if (vssTestWriters()) return (HRESULT)0x80042318L;
        if (FAILED(hr = g.bc->GatherWriterMetadata(&a.a)) || FAILED(hr = a.wait())) return hr;
    }
    VSS_ID setId = GUID_NULL; std::vector<VSS_ID> ids(letters.size(), GUID_NULL);
    step = L"StartSnapshotSet";         if (FAILED(hr = g.bc->StartSnapshotSet(&setId))) return hr;
    g.started(setId);                   // from here every exit aborts the set
    if (vssTestFail(L"start")) return E_FAIL;
    if (vssTestFail(L"inprogress")) return SK_VSS_E_SET_IN_PROGRESS;
    step = L"AddToSnapshotSet";
    for (size_t i = 0; i < letters.size(); ++i) {
        std::wstring root = letters[i] + L"\\";
        if (FAILED(hr = g.bc->AddToSnapshotSet((VSS_PWSZ)root.c_str(), GUID_NULL, &ids[i]))) return hr;
    }
    if (vssTestFail(L"add")) return E_FAIL;
    // without writers there is no writer metadata, so PrepareForBackup is not called: on a real runner it returned
    // VSS_E_BAD_STATE (0x80042301) in the VSS_CTX_FILE_SHARE_BACKUP context (CI run 51299470989); the set goes straight to DoSnapshotSet
    if (!noWriters) { step = L"PrepareForBackup"; if (FAILED(hr = g.bc->PrepareForBackup(&a.a)) || FAILED(hr = a.wait())) return hr; }
    if (vssTestFail(L"prepare")) return E_FAIL;
    pr(L"Creating VSS snapshot of"); for (auto& l : letters) pr(L" %ls", l.c_str()); pr(L" ...\n");
    step = L"DoSnapshotSet";
    hr = g.bc->DoSnapshotSet(&a.a);
    if (SUCCEEDED(hr)) g.made();        // the snapshot may exist even when the wait below fails: delete it then too
    if (FAILED(hr) || FAILED(hr = a.wait())) return hr;
    if (vssTestFail(L"do")) return E_FAIL;
    step = L"GetSnapshotProperties";
    devices.clear();
    for (auto& id : ids) {
        VSS_SNAPSHOT_PROP p;
        if (FAILED(hr = g.bc->GetSnapshotProperties(id, &p))) return hr;
        devices.push_back(p.m_pwszSnapshotDeviceObject);
        if (pFreeProps) pFreeProps(&p); else CoTaskMemFree(p.m_pwszSnapshotDeviceObject);
    }
    if (vssTestFail(L"after")) return E_FAIL;
    g.commit(out);
    out.noWriters = noWriters;
    return S_OK;
}
// with one retry when another snapshot set is still in progress (0x80042316)
static HRESULT vssBuildSetBusy(const std::vector<std::wstring>& letters, Shadow& out, std::vector<std::wstring>& devices, const wchar_t*& step, bool noWriters) {
    HRESULT hr = vssBuildSet(letters, out, devices, step, noWriters);
    if (hr == SK_VSS_E_SET_IN_PROGRESS) {
        pr(L"VSS: another snapshot is still being made on this PC (0x80042316). Waiting 10 seconds, then trying once more...\n");
        appendLog(L"snapshot.log", nowText() + L"  VSS busy (0x80042316) at " + step + L", retried once after 10 s");
        Sleep(vssWaitMs(10000));
        hr = vssBuildSet(letters, out, devices, step, noWriters);
    }
    return hr;
}
// vss writers fix: writers not answering -> start VSS, up to 3 tries with writers, then one set without writers
static HRESULT vssBuildSetRetry(const std::vector<std::wstring>& letters, Shadow& out, std::vector<std::wstring>& devices, const wchar_t*& step) {
    g_vssLastNoWriters = false; g_vssWriterHr = S_OK;
    HRESULT hr = vssBuildSetBusy(letters, out, devices, step, false);
    static const DWORD waits[] = { 15000, 30000 };
    for (int t = 0; t < 2 && FAILED(hr) && vssWriterError(hr, step); ++t) {
        DWORD w = vssWaitMs(waits[t]);
        pr(L"VSS: the Windows VSS writers did not answer (%ls, HRESULT 0x%08lX). Waiting %lu seconds, then trying again (try %d of 3)...\n",
           step, (unsigned long)hr, (unsigned long)(w / 1000), t + 2);
        appendLog(L"snapshot.log", nowText() + L"  VSS writers did not answer (" + step + L", " + hexHr(hr) + L"), try " + std::to_wstring(t + 2) + L" of 3");
        vssServiceEnsure();
        Sleep(w);
        hr = vssBuildSetBusy(letters, out, devices, step, false);
    }
    if (FAILED(hr) && vssWriterError(hr, step)) {
        std::wstring firstStep = step; HRESULT whr = hr;
        pr(L"VSS: the writers still do not answer (%ls, HRESULT 0x%08lX) - taking the snapshot WITHOUT the VSS writers.\n", firstStep.c_str(), (unsigned long)whr);
        hr = vssBuildSetBusy(letters, out, devices, step, true);
        if (SUCCEEDED(hr)) {
            g_vssLastNoWriters = true;
            pr(L"NOTE: snapshot made without the Windows VSS writers (they did not answer: %ls 0x%08lX). It is crash-consistent - like a\n"
               L"      power cut: Windows and normal files are fine; an open database may check itself after a restore.\n", firstStep.c_str(), (unsigned long)whr);
            pr(L"%ls\n", L"ملاحظة: أُخذت اللقطة بدون برامج النسخ في ويندوز (VSS writers) لأنها لم تستجب. اللقطة سليمة كما لو انقطع التيار: ويندوز والملفات العادية سليمة؛ وقد تفحص قاعدة بيانات مفتوحة نفسها بعد الاستعادة.");
            appendLog(L"snapshot.log", nowText() + L"  VSS writers did not answer after 3 tries (" + firstStep + L", " + hexHr(whr) + L") - snapshot set made WITHOUT writers (crash-consistent)");
        } else {
            appendLog(L"snapshot.log", nowText() + L"  snapshot without writers failed too (" + step + L", " + hexHr(hr) + L")");
            g_vssWriterHr = whr;
        }
    }
    return hr;
}
// ---- vss writers fix: the result of the last "create" run, with the REAL reason of a failure ----------------------------
// Before: install.cmd / SnapKitSetup said "most likely the store is too small" for ANY failed first snapshot. Now every
// create run writes %ProgramData%\SnapKit\last-snapshot.txt (result, kind, code, drive, time, detail); "snapkit
// snapshot-why [--tsv]" prints it (EN; plus the Arabic line in a console window or with --ar). "store too small" is said
// only when writing to the store really failed for lack of space (ERROR_DISK_FULL / ERROR_HANDLE_DISK_FULL).
// kinds: ok | ok-nowriters | vss-writers | vss-busy | vss-space | vss-missing | vss | store-full | licence | drive | password | error
struct SnapWhy { std::wstring kind, detail, drive; unsigned long code = 0; };
static SnapWhy g_snapWhy;
static bool g_inCreate = false, g_anyNoWriters = false;
static std::wstring g_snapStoreDir;
static void snapWhySet(const wchar_t* kind, unsigned long code, const std::wstring& detail, const std::wstring& drive = L"") {
    if (!g_snapWhy.kind.empty()) return;                  // the first failure of the run counts ("create C: D:")
    g_snapWhy.kind = kind; g_snapWhy.code = code; g_snapWhy.detail = detail; g_snapWhy.drive = drive;
}
static uint64_t snapFreeMB(const std::wstring& path) {
    ULARGE_INTEGER fr{}; if (path.empty() || !GetDiskFreeSpaceExW((path.back() == L'\\' ? path : path + L"\\").c_str(), &fr, nullptr, nullptr)) return 0;
    return fr.QuadPart >> 20;
}
static void snapWhyVss(HRESULT hr, const wchar_t* step, const std::wstring& letter) {
    unsigned long u = (unsigned long)hr; std::wstring d = std::wstring(step) + L", HRESULT " + hexHr(hr);
    if (g_vssWriterHr != S_OK) snapWhySet(L"vss-writers", (unsigned long)g_vssWriterHr, L"writers: " + hexHr(g_vssWriterHr) + L" (3 tries); without writers: " + d, letter);
    else if (hr == REGDB_E_CLASSNOTREG || wcscmp(step, L"CreateVssBackupComponents") == 0) snapWhySet(L"vss-missing", u, d, letter);
    else if (hr == SK_VSS_E_SET_IN_PROGRESS) snapWhySet(L"vss-busy", u, d, letter);
    else if (u == 0x8004231FUL || u == 0x80042317UL || u == 0x8004231DUL)   // insufficient storage / max shadow copies / diff area
        snapWhySet(L"vss-space", u, d + L", free on " + letter + L" " + std::to_wstring(snapFreeMB(letter) / 1024) + L" GB", letter);
    else if (vssWriterError(hr, step)) snapWhySet(L"vss-writers", u, d, letter);
    else snapWhySet(L"vss", u, d, letter);
}
static void snapWhySave(bool ok) {
    if (ok) { g_snapWhy = SnapWhy(); g_snapWhy.kind = g_anyNoWriters ? L"ok-nowriters" : L"ok"; }
    else if (g_snapWhy.kind.empty()) g_snapWhy.kind = L"error";
    std::wstring t = L"SKWHY1\r\nresult=" + std::wstring(ok ? L"ok" : L"fail") + L"\r\nkind=" + g_snapWhy.kind + L"\r\ncode=" + hexHr((HRESULT)g_snapWhy.code) +
                     L"\r\ndrive=" + g_snapWhy.drive + L"\r\ntime=" + nowText() + L"\r\ndetail=" + g_snapWhy.detail + L"\r\n";
    for (auto& c : t) if (c == L'\t') c = L' ';
    std::string u = toUtf8(t);
    std::wstring pd = pdDir(); if (pd.empty()) return;
    CreateDirectoryW(pd.c_str(), nullptr);
    writeBytes(pd + L"\\last-snapshot.txt", u.data(), u.size());
    if (!ok) appendLog(L"snapshot.log", nowText() + L"  snapshot FAILED: " + g_snapWhy.kind + L" - " + g_snapWhy.detail);
}
// die() / dieHr() during a create run: keep the reason before the process ends
static void skDieNote(const wchar_t* what, unsigned long err, bool isHr) {
    if (!g_inCreate) return;
    std::wstring w = what ? what : L"";
    if (!isHr && (err == ERROR_DISK_FULL || err == ERROR_HANDLE_DISK_FULL))
        snapWhySet(L"store-full", err, w + L" - " + std::to_wstring(snapFreeMB(g_snapStoreDir)) + L" MB free on the store " + g_snapStoreDir);
    else {
        wchar_t* m = nullptr;
        if (!isHr) FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err, 0, (LPWSTR)&m, 0, nullptr);
        std::wstring mt = m ? m : L""; if (m) LocalFree(m);
        while (!mt.empty() && (mt.back() == L'\n' || mt.back() == L'\r' || mt.back() == L' ')) mt.pop_back();
        snapWhySet(L"error", err, w + (isHr ? L" (HRESULT " + hexHr((HRESULT)err) + L")" : L" (code " + std::to_wstring(err) + L") " + mt));
    }
    snapWhySave(false);
}
struct WhyText { const wchar_t* kind; const wchar_t* en; const wchar_t* ar; };
static const WhyText WHY_TEXT[] = {
    {L"ok", L"The last snapshot was made.", L"تم أخذ آخر لقطة بنجاح."},
    {L"ok-nowriters", L"The last snapshot was made without the Windows VSS writers (they did not answer). It is crash-consistent: Windows and normal files are fine.",
                      L"أُخذت آخر لقطة بدون برامج النسخ في ويندوز (VSS writers) لأنها لم تستجب. اللقطة سليمة كما لو انقطع التيار: ويندوز والملفات العادية سليمة."},
    {L"vss-writers", L"Windows' shadow copy (VSS) did not work: its writers did not answer, and a snapshot without them failed too. Restart the PC, then press \"Take snapshot now\".",
                     L"لم تعمل النسخ الظلية في ويندوز (VSS): لم تستجب برامج النسخ، وفشلت اللقطة بدونها أيضاً. أعد تشغيل الجهاز ثم اضغط \"التقاط لقطة الآن\"."},
    {L"vss-busy", L"Another program was making a Windows shadow copy at the same time. Press \"Take snapshot now\" again in a few minutes.",
                  L"كان برنامج آخر يأخذ نسخة ظلية في ويندوز في الوقت نفسه. اضغط \"التقاط لقطة الآن\" مرة أخرى بعد بضع دقائق."},
    {L"vss-space", L"Windows needs more free space on the protected drive for the shadow copy. Free up some space on it, then press \"Take snapshot now\".",
                   L"يحتاج ويندوز إلى مساحة فارغة أكبر على القرص المحمي لأخذ النسخة الظلية. وفّر بعض المساحة عليه ثم اضغط \"التقاط لقطة الآن\"."},
    {L"vss-missing", L"Windows' shadow copy (VSS) is not available here (run as administrator; on 64-bit Windows the 64-bit engine is used).",
                     L"النسخ الظلية في ويندوز (VSS) غير متاحة هنا (شغّل البرنامج كمسؤول؛ ويندوز 64 بت يستخدم المحرك 64 بت)."},
    {L"vss", L"Windows' shadow copy (VSS) failed. Restart the PC, then press \"Take snapshot now\". If it fails again, send C:\\ProgramData\\SnapKit\\snapshot.log.",
             L"فشلت النسخ الظلية في ويندوز (VSS). أعد تشغيل الجهاز ثم اضغط \"التقاط لقطة الآن\". إذا فشلت مرة أخرى فأرسل الملف C:\\ProgramData\\SnapKit\\snapshot.log."},
    {L"store-full", L"The snapshot store is full. Delete old snapshots, or reinstall SnapKit with a bigger store.",
                    L"مساحة تخزين اللقطات ممتلئة. احذف اللقطات القديمة أو أعد تثبيت SnapKit بمساحة تخزين أكبر."},
    {L"licence", L"SnapKit is not activated on this PC (see Activate SnapKit for the reason).", L"SnapKit غير مُفعّل على هذا الجهاز (انظر شاشة تفعيل SnapKit لمعرفة السبب)."},
    {L"drive", L"The drive or the snapshot store could not be used (see the details).", L"تعذّر استخدام القرص أو مساحة تخزين اللقطات (انظر التفاصيل)."},
    {L"password", L"Encrypted snapshots need the restore password.", L"تحتاج اللقطات المشفّرة إلى كلمة مرور الاستعادة."},
    {L"error", L"The snapshot stopped with an error (see the details).", L"توقفت اللقطة بسبب خطأ (انظر التفاصيل)."},
};
static const WhyText& whyText(const std::wstring& kind) {
    for (auto& w : WHY_TEXT) if (kind == w.kind) return w;
    return WHY_TEXT[sizeof(WHY_TEXT) / sizeof(WHY_TEXT[0]) - 1];
}
// snapkit snapshot-why [--tsv] [--ar]   (free command: also after the trial)
static int cmdSnapshotWhy(const std::vector<std::wstring>& a) {
    bool ar = false; for (auto& x : a) if (_wcsicmp(x.c_str(), L"--ar") == 0) ar = true;
    { DWORD m = 0; if (GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &m)) ar = true; }
    std::vector<uint8_t> b; std::wstring pd = pdDir();
    std::map<std::wstring, std::wstring> kv;
    if (!pd.empty() && readBytes(pd + L"\\last-snapshot.txt", b, 1 << 16)) {
        std::wstring t = fromUtf8(std::string(b.begin(), b.end())); size_t p = 0;
        while (p < t.size()) { size_t e = t.find(L'\n', p); if (e == std::wstring::npos) e = t.size(); std::wstring l = t.substr(p, e - p); if (!l.empty() && l.back() == L'\r') l.pop_back();
            size_t q = l.find(L'='); if (q != std::wstring::npos) kv[l.substr(0, q)] = l.substr(q + 1); p = e + 1; }
    }
    if (kv[L"result"].empty()) {
        if (g_opt.tsv) pr(L"none\t\t\t\t\t\n"); else pr(L"No snapshot was attempted yet on this PC.\n");
        return 0;
    }
    if (g_opt.tsv) { pr(L"%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", kv[L"result"].c_str(), kv[L"kind"].c_str(), kv[L"code"].c_str(), kv[L"drive"].c_str(), kv[L"time"].c_str(), kv[L"detail"].c_str()); return 0; }
    const WhyText& w = whyText(kv[L"kind"]);
    pr(L"%ls snapshot (%ls%ls%ls): %ls\n", kv[L"result"] == L"ok" ? L"Last" : L"Failed", kv[L"time"].c_str(), kv[L"drive"].empty() ? L"" : L", ", kv[L"drive"].c_str(), w.en);
    if (!kv[L"detail"].empty()) pr(L"  Details: %ls\n", kv[L"detail"].c_str());
    if (ar) pr(L"%ls\n", w.ar);
    return 0;
}

// snapshot of one drive. false = failed (message printed, nothing left behind)
static bool vssCreate(const std::wstring& letter, Shadow& s) {
    std::vector<std::wstring> devs; const wchar_t* step = L"";
    HRESULT hr = vssBuildSetRetry({letter}, s, devs, step);
    if (FAILED(hr)) {
        snapWhyVss(hr, step, letter);   // vss writers fix: the real reason for setup / the window app
        if (hr == REGDB_E_CLASSNOTREG && wcscmp(step, L"CreateVssBackupComponents") == 0 && !s.bc) epr(L"ERROR: VSS is not available on this system.\n");
        else if (wcscmp(step, L"CreateVssBackupComponents") == 0) epr(L"ERROR: CreateVssBackupComponents (run as Administrator, use the build matching Windows bitness) (HRESULT 0x%08lX)\n", (unsigned long)hr);
        else epr(L"ERROR: %ls (HRESULT 0x%08lX)%ls\n", step, (unsigned long)hr, hr == SK_VSS_E_SET_IN_PROGRESS ? L" - another program is making a VSS snapshot; try again later" : L"");
        return false;
    }
    s.device = devs.empty() ? L"" : devs[0];
    return true;
}
// success: tell VSS the backup is complete, then release (the non-persistent snapshot is deleted here)
static void vssFinish(Shadow& s) {
    if (!s.bc) return;
    vssLiveTake(s.bc);
    AsyncRef a;
    // vss writers fix: a set made without writers has nothing to complete; a writer complaint here never fails the snapshot
    if (!s.noWriters && SUCCEEDED(s.bc->BackupComplete(&a.a))) { HRESULT hr = a.wait(); if (FAILED(hr)) epr(L"note: VSS BackupComplete (HRESULT 0x%08lX) - the snapshot itself is fine\n", (unsigned long)hr); }
    s.bc->Release();
    s.bc = nullptr; s.state = 0;
}
// failure after the snapshot was made: abort + delete the set + release
static void vssDiscard(Shadow& s) {
    if (!s.bc) return;
    vssLiveTake(s.bc);
    vssDiscardRaw(s.bc, s.setId, s.state);
    s.bc = nullptr; s.state = 0;
}

// ---------------------------------------------------------------- sec fix 5 (audit 2026-12-15 H2): sealed snapshot images
// Before: nothing protected the .ski header, the record headers or the chunk map. Someone who could write to a store (a USB
// disk taken to another PC) could clear the "encrypted" flags, put in plain chunks of their own with matching CRC/XXH64 values
// and SnapKit restored them onto C: as SYSTEM. Now every new image carries a SEAL in its header (in the old pad, so SnapKit
// 0.3-0.7 and an old restore image still read new snapshots):
//   SkSeal = "SKSEAL01" | ver 1 | offset + count of the RECORD TABLE | SHA-256 of that table | SHA-256 of the chunk map as stored
//            | PC id + HMAC by this PC's seal key | HMAC by the snapshot's data key (encrypted images only)
//   RECORD TABLE (after the chunk map, 48 bytes per stored record, in file order): chunk index | file offset | digest
//            digest = SHA-256("SKREC1" | 24-byte record header | x),  x = SHA-256(stored bytes) for plain records,
//            the 16-byte GCM tag for encrypted records (the tag already authenticates the bytes under the data key), nothing for
//            zero records.
//   Both HMACs cover SHA-256("SNAPKIT-SEAL-1" | the 4096-byte header) with the fields that SnapKit legitimately changes later
//   blanked: the label, the "locked" bit, the password / recovery key slots (password change + reset re-write them; they are
//   AES-GCM key wraps that check themselves), and the PC ids + all HMACs. Everything else - sizes, offsets, flags incl.
//   "encrypted", ids, parent, map flags, the wrapped data key, table + map hashes - is covered.
// Keys:
//   PC seal key = HMAC(PC key, "SNAPKIT-SEAL-PC-1"), PC id = HMAC(PC key, "SNAPKIT-SEAL-PCID-1")[0..8). PC key = sec fix 3 key
//     (from the admin-only machine.key; inside this PC's restore image as System32\snapkit-pc.key) -> Windows AND WinPE check.
//   DK seal key = HMAC(data key, "SNAPKIT-SEAL-DK-1"). Encrypted snapshots are therefore checked on ANY PC that can open them
//     (password, or this PC's recovery key) - a disk moved to a new PC, a new licence, a password reset: all still restore.
// Trust levels (openImg): OK = our PC MAC right, or the DK MAC right after unlocking. BAD = a MAC with our PC id or the DK MAC is
// wrong, or a table / map / record does not match its hash -> refused (exit 47), never overridable. OLD (no seal: made before
// this fix) and OTHER PC (plain snapshot sealed by another PC) -> refused (exit 46) unless the user confirms: once with
// --trust-unverified / SK_TRUST_UNVERIFIED=1 (boot screen, text menu), or for good with "snapkit trust" (window app button),
// which re-checks every chunk and then seals the snapshot (and its parents) for this PC. Unsealed images are never the parent
// of a new incremental snapshot.
#pragma pack(push, 1)
struct SkSeal {
    char     magic[8];          // "SKSEAL01"
    uint32_t ver;               // 1
    uint32_t res0;
    uint64_t tabOffset;         // record table: file offset
    uint64_t tabCount;          // = storedChunks
    uint8_t  tabHash[32];       // SHA-256 of the table bytes
    uint8_t  mapHash[32];       // SHA-256 of the chunk map bytes as stored (zero when the image has no map)
    uint8_t  pcId[8];           // which PC's seal key made macPc (zero = none)
    uint8_t  macPc[32];
    uint8_t  macDk[32];         // encrypted images: HMAC with the data-key seal key (zero = none)
    uint8_t  pcId2[8];          // the PC that sealed it before ("snapkit trust" on a 2nd PC keeps the 1st PC's seal here)
    uint8_t  macPc2[32];
    uint8_t  reserved[48];
};
struct SealEnt { uint64_t index; uint64_t offset; uint8_t dig[32]; };
#pragma pack(pop)
static_assert(sizeof(SkSeal) == 256, "seal size");
static_assert(sizeof(SealEnt) == 48, "seal table entry size");
static const char* SEAL_MAGIC = "SKSEAL01";
enum SealState { SS_LEGACY = 0, SS_OK = 1, SS_FOREIGN = 2, SS_BAD = 3 };
enum AuthMode { AM_STRICT = 0, AM_LENIENT = 1, AM_OWN = 2 };   // OWN = sealed + checked only, even with --trust-unverified
static const int SK_RC_UNSEALED = 46, SK_RC_TAMPERED = 47;
static SkSeal sealGet(const SkHeader& H) { SkSeal s; memcpy(&s, H.seal, sizeof(s)); return s; }
static void sealPut(SkHeader& H, const SkSeal& s) { memcpy(H.seal, &s, sizeof(s)); }
static bool sealPresent(const SkHeader& H) { return memcmp(H.seal, SEAL_MAGIC, 8) == 0; }
static const wchar_t* sealWord(int s) { return s == SS_OK ? L"ok" : s == SS_FOREIGN ? L"other" : s == SS_BAD ? L"bad" : L"old"; }
static bool g_trustUnverified = false;
static bool sealTrustOverride() {
    if (g_trustUnverified) return true;
    wchar_t b[8] = {0}; return GetEnvironmentVariableW(L"SK_TRUST_UNVERIFIED", b, 8) && b[0] == L'1' && b[1] == 0;
}
// the PC seal key + id (cached). Test builds: SK_TEST_SEAL_PC_KEY=<40-byte PC key file> plays "another PC".
static int g_sealKeyState = -1; static uint8_t g_sealKey[32], g_sealId[8];
static bool sealPcKey(uint8_t k[32], uint8_t id[8]) {
    if (g_sealKeyState < 0) {
        g_sealKeyState = 0;
        uint8_t pk[32]; bool have = false;
#if SK_BUILD_IS_TEST
        std::wstring t = skEnv(L"SK_TEST_SEAL_PC_KEY");
        if (!t.empty()) {
            std::vector<uint8_t> b;
            if (readBytes(t, b, 4096) && b.size() == 40 && memcmp(b.data(), PCKEY_MAGIC, 8) == 0) { memcpy(pk, b.data() + 8, 32); have = true; }
        } else
#endif
        have = pcKey(pk);
        if (have) {
            uint8_t h[32]; const char* a = "SNAPKIT-SEAL-PC-1"; const char* b = "SNAPKIT-SEAL-PCID-1";
            skc::hmacSha256(pk, 32, a, strlen(a), g_sealKey);
            skc::hmacSha256(pk, 32, b, strlen(b), h); memcpy(g_sealId, h, 8);
            g_sealKeyState = 1;
        }
        SecureZeroMemory(pk, 32);
    }
    if (g_sealKeyState == 1) { memcpy(k, g_sealKey, 32); memcpy(id, g_sealId, 8); }
    return g_sealKeyState == 1;
}
static void sealDkKey(const uint8_t dk[32], uint8_t k[32]) { const char* a = "SNAPKIT-SEAL-DK-1"; skc::hmacSha256(dk, 32, a, strlen(a), k); }
// digest of the header with the fields SnapKit changes later blanked (see the top of this part)
static void sealCore(const SkHeader& H, uint8_t d[32]) {
    std::unique_ptr<SkHeader> c(new SkHeader(H));
    c->attrFlags &= ~HF_LOCKED;
    memset(c->description, 0, sizeof(c->description));
    memset(c->pwSalt, 0, sizeof(c->pwSalt)); c->pwIters = 0; memset(c->mkByPw, 0, sizeof(c->mkByPw));
    memset(c->rkId, 0, sizeof(c->rkId)); memset(c->mkByRk, 0, sizeof(c->mkByRk));
    SkSeal s = sealGet(*c); memset(s.pcId, 0, 8); memset(s.macPc, 0, 32); memset(s.macDk, 0, 32); memset(s.pcId2, 0, 8); memset(s.macPc2, 0, 32); sealPut(*c, s);
    skc::Sha256 h; h.update("SNAPKIT-SEAL-1", 14); h.update(c.get(), sizeof(SkHeader)); h.final(d);
}
// header-only check with this PC's key: OK, BAD (our id, wrong MAC / unknown seal version), FOREIGN (other / no PC MAC), LEGACY
static int sealCheckPc(const SkHeader& H) {
    if (!sealPresent(H)) return SS_LEGACY;
    SkSeal s = sealGet(H);
    if (s.ver != 1) return SS_BAD;
    uint8_t k[32], id[8];
    if (!sealPcKey(k, id)) return SS_FOREIGN;
    const uint8_t* mac = (!isZero(s.pcId, 8) && memcmp(id, s.pcId, 8) == 0) ? s.macPc : (!isZero(s.pcId2, 8) && memcmp(id, s.pcId2, 8) == 0) ? s.macPc2 : nullptr;
    if (!mac) { SecureZeroMemory(k, 32); return SS_FOREIGN; }
    uint8_t d[32], m[32]; sealCore(H, d); skc::hmacSha256(k, 32, d, 32, m); SecureZeroMemory(k, 32);
    return skc::ctEqual(m, mac, 32) ? SS_OK : SS_BAD;
}
// with the data-key seal key (after unlocking): OK / BAD, FOREIGN when the seal has no DK MAC
static int sealCheckDk(const SkHeader& H, const uint8_t kdk[32]) {
    if (!sealPresent(H)) return SS_LEGACY;
    SkSeal s = sealGet(H);
    if (isZero(s.macDk, 32)) return SS_FOREIGN;
    uint8_t d[32], m[32]; sealCore(H, d); skc::hmacSha256(kdk, 32, d, 32, m);
    return skc::ctEqual(m, s.macDk, 32) ? SS_OK : SS_BAD;
}
// write the seal into H (table / map fields must be set by the caller): PC MAC when this PC has a key, DK MAC when kdk is given.
// false = no MAC could be made at all (no PC key, plain image)
// keepOther: the PC MAC already there (another PC's) moves to the second slot, so that PC still accepts the snapshot
static bool sealMacs(SkHeader& H, const uint8_t* kdk, bool withPc = true, bool keepOther = false) {
    SkSeal s = sealGet(H);
    uint8_t oldId[8], oldMac[32]; memcpy(oldId, s.pcId, 8); memcpy(oldMac, s.macPc, 32);
    memcpy(s.magic, SEAL_MAGIC, 8); s.ver = 1; s.res0 = 0;
    memset(s.pcId, 0, 8); memset(s.macPc, 0, 32); memset(s.macDk, 0, 32); memset(s.pcId2, 0, 8); memset(s.macPc2, 0, 32); memset(s.reserved, 0, sizeof(s.reserved));
    sealPut(H, s);
    uint8_t d[32]; sealCore(H, d);
    bool any = false; uint8_t k[32], id[8];
    if (withPc && sealPcKey(k, id)) { memcpy(s.pcId, id, 8); skc::hmacSha256(k, 32, d, 32, s.macPc); SecureZeroMemory(k, 32); any = true; }
    if (kdk) { skc::hmacSha256(kdk, 32, d, 32, s.macDk); any = true; }
    if (keepOther && !isZero(oldId, 8) && memcmp(oldId, s.pcId, 8) != 0) { memcpy(s.pcId2, oldId, 8); memcpy(s.macPc2, oldMac, 32); }
    sealPut(H, s);
    return any;
}
// one record's digest (payload = the stored bytes as on disk; plainHash = SHA-256 of them when already computed)
static void recDigest(const SkRecord& r, const uint8_t* payload, const uint8_t* plainHash, uint8_t out[32]) {
    skc::Sha256 h; h.update("SKREC1", 6); h.update(&r, sizeof(r));
    if (!(r.flags & F_ZERO) && r.storedSize) {
        if (r.flags & F_ENC) { if (r.storedSize >= 16) h.update(payload + r.storedSize - 16, 16); }
        else { uint8_t ph[32]; if (plainHash) memcpy(ph, plainHash, 32); else skc::sha256(payload, r.storedSize, ph); h.update(ph, 32); }
    }
    h.final(out);
}
// write the record table at the current file position; hash = SHA-256 of what was written
static bool sealWriteTable(HANDLE h, const std::vector<SealEnt>& t, uint8_t hash[32]) {
    skc::Sha256 s; const uint8_t* p = (const uint8_t*)t.data(); size_t left = t.size() * sizeof(SealEnt);
    while (left) {
        DWORD n = (DWORD)std::min<size_t>(left, 4u << 20);
        s.update(p, n);
        if (!writeAll(h, p, n)) return false;
        p += n; left -= n;
    }
    s.final(hash);
    return true;
}
// read + check the record table of a sealed image (H must already be trusted or at least structurally used as given)
static bool sealLoadTable(HANDLE h, const SkHeader& H, uint64_t fileSize, std::vector<SealEnt>& t, std::wstring& err) {
    SkSeal s = sealGet(H);
    if (s.tabCount != H.storedChunks || s.tabCount > H.totalChunks || s.tabOffset < sizeof(SkHeader) || s.tabOffset > fileSize ||
        s.tabCount > (s.tabOffset - sizeof(SkHeader)) / sizeof(SkRecord) ||
        s.tabCount > (fileSize - s.tabOffset) / sizeof(SealEnt)) { err = L"the record table of the seal does not fit the file"; return false; }
    if (s.tabCount > (uint64_t)SIZE_MAX / sizeof(SealEnt) / 2) { err = L"the record table of the seal is too large"; return false; }   // sec fix 6: 32-bit size_t
    t.resize((size_t)s.tabCount);
    // sec fix 6 (H6): read + hash in pieces (a table above 4 GB would overflow one DWORD ReadFile)
    skc::Sha256 th; uint8_t* tp = (uint8_t*)t.data(); size_t tleft = t.size() * sizeof(SealEnt);
    if (tleft && !seekTo(h, s.tabOffset)) { err = L"cannot read the record table"; return false; }
    while (tleft) {
        DWORD n = (DWORD)std::min<size_t>(tleft, 4u << 20);
        if (!readAll(h, tp, n)) { err = L"cannot read the record table"; return false; }
        th.update(tp, n); tp += n; tleft -= n;
    }
    uint8_t d[32]; th.final(d);
    if (!skc::ctEqual(d, s.tabHash, 32)) { err = L"the record table does not match the seal"; return false; }
    uint64_t limit = (H.mapFlags & MF_PRESENT) ? H.mapOffset : s.tabOffset;
    if ((H.mapFlags & MF_PRESENT) && (H.mapOffset > s.tabOffset || H.mapStored > s.tabOffset - H.mapOffset)) { err = L"the chunk map does not fit the seal"; return false; }
    uint64_t prev = 0;
    for (auto& e : t) {
        if (e.index >= H.totalChunks || e.offset < sizeof(SkHeader) || e.offset < prev || e.offset > limit || limit - e.offset < sizeof(SkRecord)) {
            err = L"the record table has a bad entry"; return false;
        }
        prev = e.offset + sizeof(SkRecord);
    }
    return true;
}
// ---------------------------------------------------------------- 0.5b compression levels (zstd)
static int levelValue(const std::wstring& name) {
    std::wstring n = lower(name);
    if (n == L"fast") return 1;
    if (n == L"balanced" || n.empty()) return 7;
    if (n == L"max") return 12;               // 12, not 19: 19 is ~5x slower for ~2% smaller images (CI measured), and the PC must stay light
    int v = _wtoi(n.c_str());
    return (v >= 1 && v <= 22) ? v : 7;
}
static std::wstring levelName(int lv) {
    if (lv <= 1) return L"fast";
    if (lv == 12) return L"max";
    if (lv == 7) return L"balanced";
    return std::to_wstring(lv);
}
static ZSTD_DCtx* g_dctx = nullptr;
static ZSTD_DCtx* dctx() { if (!g_dctx) g_dctx = ZSTD_createDCtx(); return g_dctx; }
static uint64_t xxh64(const void* p, size_t n) { return (uint64_t)XXH64(p, n, 0); }

static void chunkNonce(const SkHeader& H, uint64_t idx, uint8_t n[12]) {
    memcpy(n, H.noncePrefix, 4);
    for (int i = 0; i < 8; ++i) n[4 + i] = (uint8_t)(idx >> (8 * i));
}
static void chunkAad(const SkRecord& r, uint8_t aad[16]) {
    for (int i = 0; i < 8; ++i) aad[i] = (uint8_t)(r.index >> (8 * i));
    for (int i = 0; i < 4; ++i) { aad[8 + i] = (uint8_t)(r.flags >> (8 * i)); aad[12 + i] = (uint8_t)(r.rawSize >> (8 * i)); }
}
static const uint32_t MAX_STORED_EXTRA = 4096 + 16;
static const uint64_t MAP_NONCE_INDEX = 0xFFFFFFFFFFFFFFFFull;      // never a chunk index
// payload = the stored bytes of one record (decrypted in place); raw gets rawSize bytes. nullptr = ok, else the error
static const wchar_t* decodeChunk(const SkHeader& H, skc::Gcm* gcm, const SkRecord& r, uint8_t* payload, uint8_t* raw) {
    if (r.rawSize > H.chunkSize || r.storedSize > H.chunkSize + MAX_STORED_EXTRA) return L"record size out of bounds";   // sec fix 6: raw / payload buffers are chunk-sized
    if (r.flags & F_ZERO) { memset(raw, 0, r.rawSize); return nullptr; }
    uint32_t len = r.storedSize;
    if (r.flags & F_ENC) {
        if (!gcm || len < 16) return L"encrypted chunk but no key";
        len -= 16;
        uint8_t n[12], aad[16]; chunkNonce(H, r.index, n); chunkAad(r, aad);
        if (!gcm->decrypt(n, aad, 16, payload, len, payload + len)) return L"authentication failed (wrong key or damaged data)";
    }
    if (r.flags & F_ZSTD) {
        size_t got = ZSTD_decompressDCtx(dctx(), raw, r.rawSize, payload, len);
        if (ZSTD_isError(got) || got != r.rawSize) return L"decompress failed (zstd)";
    } else if (r.flags & F_COMPRESSED) {
        ULONG got = 0;
        if (pDecompress(FMT_LZNT1, raw, r.rawSize, payload, len, &got) < 0 || got != r.rawSize) return L"decompress failed";
    } else {
        if (len != r.rawSize) return L"bad stored size";
        memcpy(raw, payload, len);
    }
    if (!(r.flags & F_ENC) && pCrc(0, raw, r.rawSize) != r.crc) return L"CRC mismatch";
    return nullptr;
}

// ---------------------------------------------------------------- 0.5b image files + parent chains
static std::wstring dirOf(const std::wstring& p) { size_t i = p.find_last_of(L'\\'); return i == std::wstring::npos ? L"." : p.substr(0, i); }
static std::wstring nameOf(const std::wstring& p) { size_t i = p.find_last_of(L'\\'); return i == std::wstring::npos ? p : p.substr(i + 1); }
struct Img {
    std::wstring path; SkHeader H{}; HANDLE h = INVALID_HANDLE_VALUE;
    std::unique_ptr<skc::Gcm> gcm; bool enc = false;
    std::vector<std::pair<uint64_t, uint64_t>> recs;      // (chunk index, file offset of the record)
    int seal = SS_LEGACY;                                  // sec fix 5: SS_OK / SS_LEGACY / SS_FOREIGN (SS_BAD never opens)
    std::vector<uint8_t> dig;                              // sec fix 5: 32-byte digest per record (sealed images), parallel to recs
    uint8_t kdk[32] = {0}; bool haveKdk = false;           // sec fix 5: data-key seal key (encrypted image, unlocked)
    uint64_t recEnd = sizeof(SkHeader);                    // file offset after the last record
    void close() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); h = INVALID_HANDLE_VALUE; }
    bool trusted() const { return seal == SS_OK; }
    ~Img() { close(); SecureZeroMemory(kdk, 32); }
};
static std::set<std::wstring> g_unsealedNoted;
static bool sealRefuse(Img& im, std::wstring& err, const std::wstring& why) {     // sec fix 5: changed outside SnapKit
    err = L"snapshot " + nameOf(im.path) + L" was CHANGED outside SnapKit (" + why + L") - it is not used. Take a new snapshot; keep this disk away from untrusted PCs.";
    g_lastErr = SK_RC_TAMPERED; return false;
}
static bool openImg(const std::wstring& path, Img& im, std::wstring& err, bool unlock = true, bool scan = true, int mode = AM_STRICT) {
    im.path = path;
    im.h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (im.h == INVALID_HANDLE_VALUE) { err = L"cannot open the snapshot file " + path; return false; }
    if (!readAll(im.h, &im.H, sizeof(im.H)) || memcmp(im.H.magic, SK_MAGIC, 8) || !knownVersion(im.H.version)) { err = L"not a SnapKit image: " + path; g_lastErr = SK_RC_MALFORMED; return false; }
    if (!im.H.complete) { err = L"image is incomplete: " + path; return false; }
    // sec fix 5 (H2): the seal is checked before any other header field is trusted
    im.seal = sealCheckPc(im.H);
    if (im.seal == SS_BAD) return sealRefuse(im, err, L"the seal of this PC does not match");
    // sec fix 6 (H6): every size / count / offset field is checked before anything variable-length is read or allocated
    // (password key, record table, chunk map, records); the seal check above used only the fixed 4096-byte header
    {   std::wstring why;
        if (!skHdrCheck(im.H, skFileSize(im.h), why)) {
            err = L"snapshot " + nameOf(path) + L" is damaged or crafted (" + why + L") - it is not used.";
            g_lastErr = SK_RC_MALFORMED; return false;
        }
    }
    im.enc = (im.H.attrFlags & HF_ENCRYPTED) != 0;
    if (im.enc && unlock) {
        uint8_t dk[32];
        if (!unlockImage(im.H, dk, err)) { g_lastErr = 20; return false; }
        im.gcm.reset(new skc::Gcm());
        bool ok = im.gcm->setKey(dk);
        sealDkKey(dk, im.kdk); im.haveKdk = true; SecureZeroMemory(dk, 32);
        if (!ok) { err = L"AES-GCM key setup failed"; return false; }
        int ds = sealCheckDk(im.H, im.kdk);
        if (ds == SS_BAD) return sealRefuse(im, err, L"the seal of the encryption key does not match");
        if (ds == SS_OK) im.seal = SS_OK;              // checked with the data key: trusted on any PC that can open it
    }
    if (im.seal != SS_OK) {
        bool allow = mode == AM_LENIENT || (mode == AM_STRICT && sealTrustOverride());
        if (!allow) {
            g_lastErr = SK_RC_UNSEALED;
            err = L"snapshot " + nameOf(path) + (im.seal == SS_FOREIGN
                ? L" was sealed on ANOTHER PC, so SnapKit cannot prove nobody changed it."
                : L" has no seal (made by an older SnapKit), so SnapKit cannot prove nobody changed it.") +
                L" If this disk was always in safe hands: 'snapkit trust <#>' (window app: Trust), or --trust-unverified for one restore.";
            return false;
        }
        if (mode == AM_STRICT && g_unsealedNoted.insert(lower(path)).second)
            epr(L"WARNING: %ls is not sealed by this PC (%ls) - used because you confirmed it.\n", nameOf(path).c_str(),
                im.seal == SS_FOREIGN ? L"sealed on another PC" : L"older format");
    }
    if (scan && sealPresent(im.H)) {     // sec fix 5: records come from the sealed table, never from a walk over unchecked headers
        LARGE_INTEGER fsz; GetFileSizeEx(im.h, &fsz);
        std::vector<SealEnt> t; std::wstring why;
        if (!sealLoadTable(im.h, im.H, (uint64_t)fsz.QuadPart, t, why)) return sealRefuse(im, err, why);
        im.recs.reserve(t.size()); im.dig.resize(t.size() * 32);
        for (size_t k = 0; k < t.size(); ++k) { im.recs.push_back({t[k].index, t[k].offset}); memcpy(&im.dig[k * 32], t[k].dig, 32); }
        im.recEnd = sealGet(im.H).tabOffset;
    } else if (scan) {
        uint64_t off = sizeof(SkHeader);
        LARGE_INTEGER fsz; GetFileSizeEx(im.h, &fsz);
        im.recs.reserve((size_t)im.H.storedChunks);
        for (uint64_t i = 0; i < im.H.storedChunks; ++i) {
            SkRecord r;
            if (!seekTo(im.h, off) || !readAll(im.h, &r, sizeof(r))) { err = L"truncated image: " + path; g_lastErr = SK_RC_MALFORMED; return false; }
            if (const wchar_t* e = skRecCheck(im.H, r)) { err = L"snapshot " + nameOf(path) + L" is damaged or crafted (" + e + L")"; g_lastErr = SK_RC_MALFORMED; return false; }   // sec fix 6
            im.recs.push_back({r.index, off});
            off += sizeof(r) + r.storedSize;
            if (off > (uint64_t)fsz.QuadPart) { err = L"truncated image: " + path; g_lastErr = SK_RC_MALFORMED; return false; }
        }
        im.recEnd = off;
    }
    return true;
}
static bool loadMap(Img& im, std::vector<MapEnt>& map, std::wstring& err) {
    if (!(im.H.mapFlags & MF_PRESENT) || im.H.mapRaw != im.H.totalChunks * sizeof(MapEnt)) { err = L"snapshot has no chunk map"; return false; }
    {   // sec fix 6 (H6): map inside the file, and its sizes fit one ReadFile (DWORD) and this build's size_t
        LARGE_INTEGER fsz; GetFileSizeEx(im.h, &fsz);
        if (im.H.mapOffset > (uint64_t)fsz.QuadPart || im.H.mapStored > (uint64_t)fsz.QuadPart - im.H.mapOffset ||
            im.H.mapStored > 0xFFFFFFF0ull || im.H.mapRaw > 0xFFFFFFF0ull || im.H.mapStored > (uint64_t)SIZE_MAX / 2 || im.H.mapRaw > (uint64_t)SIZE_MAX / 2) {
            err = L"snapshot " + nameOf(im.path) + L" is damaged or crafted (chunk map past the end of the file or too large)"; g_lastErr = SK_RC_MALFORMED; return false;
        }
    }
    if (sealPresent(im.H)) {             // sec fix 5: map must lie inside the file, before the record table
        LARGE_INTEGER fsz; GetFileSizeEx(im.h, &fsz); SkSeal sl = sealGet(im.H);
        if (im.H.mapOffset > sl.tabOffset || im.H.mapStored > sl.tabOffset - im.H.mapOffset || sl.tabOffset > (uint64_t)fsz.QuadPart)
            return sealRefuse(im, err, L"the chunk map does not fit the seal");
    }
    std::vector<uint8_t> st((size_t)im.H.mapStored);
    if (!seekTo(im.h, im.H.mapOffset) || (im.H.mapStored && !readAll(im.h, st.data(), (DWORD)st.size()))) { err = L"cannot read the chunk map"; return false; }
    if (sealPresent(im.H)) {
        uint8_t d[32]; skc::sha256(st.data(), st.size(), d);
        if (!skc::ctEqual(d, sealGet(im.H).mapHash, 32)) return sealRefuse(im, err, L"the chunk map does not match the seal");
    }
    if (im.H.mapFlags & MF_ENC) {
        if (!im.gcm || st.size() < 16) { err = L"chunk map is encrypted but no key"; return false; }
        uint8_t n[12]; chunkNonce(im.H, MAP_NONCE_INDEX, n);
        size_t len = st.size() - 16;
        if (!im.gcm->decrypt(n, im.H.snapId, 16, st.data(), len, st.data() + len)) { err = L"chunk map authentication failed"; return false; }
        st.resize(len);
    }
    map.assign((size_t)im.H.totalChunks, MapEnt{0, 0, 0});
    if (im.H.mapFlags & MF_ZSTD) {
        size_t got = ZSTD_decompressDCtx(dctx(), map.data(), (size_t)im.H.mapRaw, st.data(), st.size());
        if (ZSTD_isError(got) || got != im.H.mapRaw) { err = L"chunk map is damaged"; return false; }
    } else {
        if (st.size() != im.H.mapRaw) { err = L"chunk map has a bad size"; return false; }
        memcpy(map.data(), st.data(), st.size());
    }
    return true;
}
static const wchar_t* g_recBad = nullptr;    // sec fix 6: why readRec refused the last record (nullptr = read error)
static bool readRec(Img& im, uint64_t off, SkRecord& r, std::vector<uint8_t>& payload) {
    g_recBad = nullptr;
    if (!seekTo(im.h, off) || !readAll(im.h, &r, sizeof(r))) return false;
    if ((g_recBad = skRecCheck(im.H, r))) { g_lastErr = SK_RC_MALFORMED; return false; }   // sec fix 6 (H6): sizes before any read / decode
    if (payload.size() < r.storedSize) payload.resize(im.H.chunkSize + MAX_STORED_EXTRA);
    return (r.flags & F_ZERO) || r.storedSize == 0 || readAll(im.h, payload.data(), r.storedSize);
}
// sec fix 5: record k of a sealed image must match its digest in the sealed table (before it is decrypted / decoded)
static const wchar_t* recVerify(const Img& im, size_t k, const SkRecord& r, const uint8_t* payload) {
    if (im.dig.empty()) return nullptr;
    if (k >= im.recs.size()) return L"record not in the sealed table";
    uint8_t d[32]; recDigest(r, payload, nullptr, d);
    if (!skc::ctEqual(d, &im.dig[k * 32], 32)) { g_lastErr = SK_RC_TAMPERED; return L"record CHANGED outside SnapKit (does not match the seal)"; }
    return nullptr;
}
// find a snapshot by its id: its own store first, then every store
static std::wstring findImageById(const uint8_t id[16], const std::wstring& preferDir) {
    std::vector<std::wstring> dirs{preferDir};
    for (auto& d : allStores()) if (_wcsicmp(d.c_str(), preferDir.c_str()) != 0) dirs.push_back(d);
    for (auto& d : dirs) for (auto& e : listImages(d))
        if (e.h.complete && e.h.version == SK_VERSION3 && memcmp(e.h.snapId, id, 16) == 0) return e.path;
    return L"";
}

// target image + the parents it needs; for every chunk: which image of the chain holds its data
struct Chain {
    std::vector<std::unique_ptr<Img>> imgs;     // [0] = the snapshot, then its parents
    std::vector<MapEnt> map;                    // chunk map of the snapshot (empty for 0.4 / 0.5a images)
    std::vector<int16_t> src;                   // per chunk: index into imgs, -1 = not stored (unused chunk)
    std::vector<uint64_t> off;                  // per chunk: record offset in that image
    std::vector<uint32_t> rk;                   // sec fix 5: per chunk: position of that record in its image (sealed table)
    const SkHeader& H() const { return imgs[0]->H; }
};
static bool buildChain(const std::wstring& path, Chain& c, std::wstring& err, int mode = AM_STRICT) {
    c.imgs.clear();
    c.imgs.emplace_back(new Img());
    Img& t = *c.imgs[0];
    if (!openImg(path, t, err, true, true, mode)) return false;
    size_t total = (size_t)t.H.totalChunks;
    c.src.assign(total, -1); c.off.assign(total, 0); c.rk.assign(total, 0);
    for (size_t k = 0; k < t.recs.size(); ++k) { auto& r = t.recs[k]; c.src[(size_t)r.first] = 0; c.off[(size_t)r.first] = r.second; c.rk[(size_t)r.first] = (uint32_t)k; }
    if (t.H.version != SK_VERSION3) return true;                 // 0.4 / 0.5a image: all its data is in the file
    if (!loadMap(t, c.map, err)) return false;
    size_t need = 0;
    for (size_t i = 0; i < total; ++i) if ((c.map[i].flags & ME_USED) && c.src[i] < 0) ++need;
    Img* cur = &t;
    while (need) {
        if (isZero(cur->H.parentId, 16)) { err = L"the snapshot misses data that should be in it (damaged image)"; return false; }
        std::wstring pp = findImageById(cur->H.parentId, dirOf(cur->path));
        if (pp.empty()) {
            err = L"its parent snapshot (taken " + fmtTime(cur->H.parentTime) + L") is missing - connect the disk that holds it";
            g_lastErr = 26; return false;
        }
        if (c.imgs.size() > 200) { err = L"parent chain is too long or loops"; return false; }
        c.imgs.emplace_back(new Img());
        Img& p = *c.imgs.back();
        if (!openImg(pp, p, err, true, true, mode)) return false;
        if (p.H.chunkSize != t.H.chunkSize || p.H.totalChunks != t.H.totalChunks) { err = L"parent snapshot does not match (different volume size)"; return false; }
        int16_t k = (int16_t)(c.imgs.size() - 1);
        for (size_t q = 0; q < p.recs.size(); ++q) {
            auto& r = p.recs[q]; size_t i = (size_t)r.first;
            if (c.src[i] < 0 && (c.map[i].flags & ME_USED)) { c.src[i] = k; c.off[i] = r.second; c.rk[i] = (uint32_t)q; --need; }
        }
        cur = &p;
    }
    return true;
}
// decode chunk i of a chain into raw (rawSize bytes); nullptr = ok
static const wchar_t* chainChunk(Chain& c, size_t i, std::vector<uint8_t>& payload, uint8_t* raw, uint32_t& rawSize) {
    Img& im = *c.imgs[(size_t)c.src[i]];
    SkRecord r;
    if (!readRec(im, c.off[i], r, payload)) return g_recBad ? g_recBad : L"cannot read the record";
    if (const wchar_t* e = recVerify(im, c.rk[i], r, payload.data())) return e;   // sec fix 5
    if (r.index != i) return L"record index mismatch";
    if (const wchar_t* e = decodeChunk(im.H, im.gcm.get(), r, payload.data(), raw)) return e;
    rawSize = r.rawSize;
    if (!c.map.empty()) {
        const MapEnt& m = c.map[i];
        if (xxh64(raw, r.rawSize) != m.hash || pCrc(0, raw, r.rawSize) != m.crc) return L"content fingerprint mismatch (chain damaged)";
    }
    return nullptr;
}

// random access to the volume inside a snapshot (and its parents) - single file / folder restore
class ImageReader : public skntfs::Reader {
public:
    SkHeader H{};
    ~ImageReader() { if (raw_ != INVALID_HANDLE_VALUE) CloseHandle(raw_); }
    bool open(const std::wstring& path, std::wstring& err) {
        if (!buildChain(path, c_, err)) return false;
        H = c_.H();
        payload_.resize(H.chunkSize + MAX_STORED_EXTRA);
        zero_.assign(H.chunkSize, 0);
#if SK_BUILD_IS_TEST
        // sec fix 8 test hook (TEST builds only, elevated admin): SK_TEST_NTFS_IMAGE=<raw NTFS image file> - the volume inside the
        // snapshot is read from that file instead (crafted MFT / hostile names that Windows itself cannot create). Header,
        // seal and chain checks above still ran on the real snapshot.
        std::wstring t = skEnv(L"SK_TEST_NTFS_IMAGE");
        if (!t.empty() && secIsAdmin() && !secInPE()) {
            raw_ = CreateFileW(t.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
            LARGE_INTEGER sz{};
            if (raw_ == INVALID_HANDLE_VALUE || !GetFileSizeEx(raw_, &sz)) { err = L"(test) SK_TEST_NTFS_IMAGE cannot be opened: " + t; return false; }
            rawSize_ = (uint64_t)sz.QuadPart;
            epr(L"(test) SK_TEST_NTFS_IMAGE: the NTFS volume is read from %ls\n", t.c_str());
        }
#endif
        return true;
    }
    uint64_t size() const override { return raw_ != INVALID_HANDLE_VALUE ? rawSize_ : H.volumeBytes; }   // sec fix 8: bounds the NTFS reader
    bool read(uint64_t off, void* buf, size_t len) override {
        if (raw_ != INVALID_HANDLE_VALUE) {
            if (off > rawSize_ || len > rawSize_ - off) return false;
            LARGE_INTEGER p; p.QuadPart = (LONGLONG)off;
            return SetFilePointerEx(raw_, p, nullptr, FILE_BEGIN) && readAll(raw_, buf, (DWORD)len);
        }
        uint8_t* out = (uint8_t*)buf;
        while (len) {
            uint64_t idx = off / H.chunkSize, within = off % H.chunkSize;
            const uint8_t* c = chunk(idx);
            if (!c) return false;
            size_t take = (size_t)std::min<uint64_t>(len, H.chunkSize - within);
            memcpy(out, c + within, take);
            out += take; off += take; len -= take;
        }
        return true;
    }
private:
    struct Slot { uint64_t idx = ~0ull, used = 0; std::vector<uint8_t> data; };
    const uint8_t* chunk(uint64_t idx) {
        if (idx >= c_.src.size()) return nullptr;
        if (c_.src[(size_t)idx] < 0) return zero_.data();
        for (auto& s : cache_) if (s.idx == idx) { s.used = ++tick_; return s.data.data(); }
        Slot* victim = nullptr;
        if (cache_.size() < 16) { cache_.emplace_back(); victim = &cache_.back(); }
        else { victim = &cache_[0]; for (auto& s : cache_) if (s.used < victim->used) victim = &s; }
        victim->data.assign(H.chunkSize, 0);
        uint32_t rs = 0;
        if (const wchar_t* e = chainChunk(c_, (size_t)idx, payload_, victim->data.data(), rs)) {
            epr(L"ERROR: chunk %llu: %ls\n", (unsigned long long)idx, e); victim->idx = ~0ull; return nullptr;
        }
        victim->idx = idx; victim->used = ++tick_;
        return victim->data.data();
    }
    Chain c_;
    HANDLE raw_ = INVALID_HANDLE_VALUE; uint64_t rawSize_ = 0;   // sec fix 8 test hook
    std::vector<Slot> cache_; uint64_t tick_ = 0;
    std::vector<uint8_t> payload_, zero_;
};

// aligned, cached random access to a raw volume handle (live volume or VSS shadow device) for the NTFS reader
class VolReader : public skntfs::Reader {
public:
    VolReader(HANDLE h, uint32_t sector) : h_(h), sec_(sector ? sector : 512) { buf_.resize(BLK); }
    bool read(uint64_t off, void* out, size_t len) override {
        uint8_t* o = (uint8_t*)out;
        while (len) {
            uint64_t blk = off / BLK * BLK;
            if (blk != cur_) {
                if (!seekTo(h_, blk)) return false;
                DWORD got = 0, total = 0;
                while (total < BLK && ReadFile(h_, buf_.data() + total, BLK - total, &got, nullptr) && got) total += got;
                if (total == 0) return false;
                if (total < BLK) memset(buf_.data() + total, 0, BLK - total);
                cur_ = blk;
            }
            size_t within = (size_t)(off - blk), take = std::min<size_t>(len, BLK - within);
            memcpy(o, buf_.data() + within, take);
            o += take; off += take; len -= take;
        }
        return true;
    }
private:
    static const DWORD BLK = 256 * 1024;
    HANDLE h_; uint32_t sec_; uint64_t cur_ = ~0ull; std::vector<uint8_t> buf_;
};


// ---------------------------------------------------------------- feature timing (2026-12-17): time + size of every snapshot / restore
// Log only (Anis 2026-12-17: simplest path, no snapshot format change - old and new .ski files are byte-for-byte the same format).
// Every snapshot / restore prints one "Time: took h:mm:ss, ..." line, adds the numbers to its audit entry
// and appends one line to the plain timing log:  ProgramData\SnapKit\timing.log  (running Windows)  and, for restores, also
// <store>\timing.log (the boot restore runs in WinPE, whose ProgramData is lost at restart; the store is kept).
// "snapkit timing-log [N]" shows both merged; "snapkit timing-log last-restore [--tsv]" shows the newest restore.
static void appendLog(const std::wstring& file, const std::wstring& line);
static std::wstring g_auditTiming;        // added to the audit entry of this command
static uint64_t tmNowFt() { FILETIME f; GetSystemTimeAsFileTime(&f); return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static std::wstring tmDur(uint64_t ms) {
    uint64_t s = (ms + 500) / 1000; wchar_t b[40];
    swprintf(b, 40, L"%llu:%02u:%02u", (unsigned long long)(s / 3600), (unsigned)(s / 60 % 60), (unsigned)(s % 60)); return b;
}
static std::wstring tmSec(uint64_t ft) {       // local time with seconds
    FILETIME f; f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32);
    FILETIME lf; SYSTEMTIME st; FileTimeToLocalFileTime(&f, &lf); FileTimeToSystemTime(&lf, &st);
    wchar_t b[40]; swprintf(b, 40, L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); return b;
}
static std::wstring tmSpeed(uint64_t bytes, uint64_t ms) {
    if (ms == 0) ms = 1;
    double v = bytes / 1048576.0 / (ms / 1000.0); wchar_t b[32];
    swprintf(b, 32, v >= 10 ? L"%.0f MB/s" : L"%.1f MB/s", v); return b;
}
static void tmAppendTo(const std::wstring& path, const std::wstring& line) {
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fa) && (fa.nFileSizeHigh || fa.nFileSizeLow > 2u * 1024 * 1024)) {
        std::wstring old = path.substr(0, path.size() - 4) + L".old.log"; MoveFileExW(path.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    std::string u = toUtf8(line + L"\r\n"); DWORD w; WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(h);
}
// kind: "snapshot", "restore (windows)", "restore (boot)", "file restore", "restore deleted"
// one log line:  end | kind | drive | start ... | took h:mm:ss | <dataWord> X GB | <diskWord> Y GB | Z MB/s | file
static void tmRecord(const std::wstring& kind, const std::wstring& drive, uint64_t startFt, uint64_t endFt, uint64_t ms,
                     const wchar_t* dataWord, uint64_t data, const wchar_t* diskWord, uint64_t disk, const std::wstring& file,
                     const std::wstring& storeDir) {
    std::wstring sp = tmSpeed(data, ms);
    std::wstring diskTxt = diskWord ? std::wstring(diskWord) + L" " + gb(disk) : L"-";
    pr(L"Time: took %ls, %ls %ls, %ls, %ls  (start %ls, end %ls)\n", tmDur(ms).c_str(), dataWord, gb(data).c_str(),
       diskWord ? diskTxt.c_str() : L"-", sp.c_str(), tmSec(startFt).c_str(), tmSec(endFt).c_str());
    std::wstring line = tmSec(endFt) + L" | " + kind + L" | " + (drive.empty() ? L"-" : drive) + L" | start " + tmSec(startFt) + L" | took " + tmDur(ms) +
                        L" | " + dataWord + L" " + gb(data) + L" | " + diskTxt + L" | " + sp + L" | " + (file.empty() ? L"-" : nameOf(file));
    for (auto& ch : line) if (ch < 32) ch = L' ';
    if (!g_auditTiming.empty()) g_auditTiming += L";";
    g_auditTiming += L" took " + tmDur(ms) + L", " + dataWord + L" " + gb(data) + (diskWord ? L", " + diskTxt : L"") + L", " + sp;
    appendLog(L"timing.log", line);
    if (!storeDir.empty()) tmAppendTo(storeDir + L"\\timing.log", line);
}
static std::vector<std::wstring> tmSplit(const std::wstring& l) {
    std::vector<std::wstring> f; size_t a = 0;
    for (;;) { size_t b = l.find(L" | ", a); f.push_back(l.substr(a, b == std::wstring::npos ? std::wstring::npos : b - a)); if (b == std::wstring::npos) break; a = b + 3; }
    return f;
}
static std::vector<std::wstring> tmAllLines(const std::wstring& storeOpt) {
    std::vector<std::wstring> files; files.push_back(pdDir() + L"\\timing.log");
    bool autoSt = storeOpt.empty() || _wcsicmp(storeOpt.c_str(), L"auto") == 0;   // no store connected: ProgramData log only (never exit 4)
    for (auto& d : autoSt ? allStores() : readStores(storeOpt)) files.push_back(d + L"\\timing.log");
    std::vector<std::wstring> lines;
    for (auto& fp : files) {
        std::vector<uint8_t> b; if (!readBytes(fp, b, 4u << 20)) continue;
        std::wstring t = fromUtf8(std::string(b.begin(), b.end())); size_t a = 0;
        while (a < t.size()) {
            size_t e = t.find(L'\n', a); std::wstring l = t.substr(a, e == std::wstring::npos ? std::wstring::npos : e - a);
            while (!l.empty() && (l.back() == L'\r' || l.back() == L' ')) l.pop_back();
            if (tmSplit(l).size() >= 9) lines.push_back(l);
            if (e == std::wstring::npos) break; a = e + 1;
        }
    }
    std::sort(lines.begin(), lines.end());
    lines.erase(std::unique(lines.begin(), lines.end()), lines.end());     // a Windows restore is in ProgramData + the store
    return lines;
}
static int cmdTimingLog(const std::wstring& storeOpt, const std::vector<std::wstring>& a) {
    auto lines = tmAllLines(storeOpt);
    if (!a.empty() && a[0] == L"last-restore") {
        for (size_t i = lines.size(); i-- > 0;) {
            auto f = tmSplit(lines[i]);
            if (f[1].rfind(L"restore (", 0) != 0) continue;
            std::wstring took = f[4].size() > 5 ? f[4].substr(5) : f[4], data = f[5].find(L' ') != std::wstring::npos ? f[5].substr(f[5].find(L' ') + 1) : f[5];
            if (g_opt.tsv) pr(L"%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", f[0].c_str(), took.c_str(), data.c_str(), f[7].c_str(), f[2].c_str(), f[1].c_str());
            else pr(L"Last restore: took %ls, %ls, %ls  (%ls, %ls, %ls)\n", took.c_str(), data.c_str(), f[7].c_str(), f[0].c_str(), f[2].c_str(), f[1].c_str());
            return 0;
        }
        if (!g_opt.tsv) pr(L"No restore recorded yet.\n");
        return 1;
    }
    size_t n = a.empty() ? 50 : (size_t)std::max(1, _wtoi(a[0].c_str()));
    if (lines.empty()) { pr(L"No snapshot or restore timed yet (timing.log is empty).\n"); return 1; }
    pr(L"Timing log (newest last): end | what | drive | start | took | data | on disk | speed | file\n");
    for (size_t i = lines.size() > n ? lines.size() - n : 0; i < lines.size(); ++i) pr(L"%ls\n", lines[i].c_str());
    pr(L"Files: %ls\\timing.log (+ timing.log in each store)\n", pdDir().c_str());
    return 0;
}
// ---------------------------------------------------------------- 0.5b exclude list: Skip and Keep
// %ProgramData%\SnapKit\exclude.txt (copied into every store for the WinPE restore menu). One rule per line:
//   skip <path>   the data of these files is not saved (stored as zeros; the files exist but are empty of data after restore)
//   keep <path>   these files are NOT rolled back on restore: their current version is kept
// <path> is from the drive root, '*' and '?' work inside a name, an optional "D:" in front limits it to that drive.
static const wchar_t* DEFAULT_EXCLUDES[] = {
    L"skip \\pagefile.sys", L"skip \\hiberfil.sys", L"skip \\swapfile.sys",
    L"skip \\Windows\\Temp", L"skip \\Users\\*\\AppData\\Local\\Temp", L"skip \\$Recycle.Bin",
    L"skip \\Windows\\SoftwareDistribution\\Download",
    L"skip \\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\*\\Cache",
    L"skip \\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\*\\Code Cache",
    L"skip \\Users\\*\\AppData\\Local\\Microsoft\\Edge\\User Data\\*\\Cache",
    L"skip \\Users\\*\\AppData\\Local\\Microsoft\\Edge\\User Data\\*\\Code Cache",
    L"skip \\Users\\*\\AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data\\*\\Cache",
    L"skip \\Users\\*\\AppData\\Local\\Opera Software\\*\\Cache",
    L"skip \\Users\\*\\AppData\\Local\\Mozilla\\Firefox\\Profiles\\*\\cache2",
    L"skip \\Users\\*\\AppData\\Local\\Microsoft\\Windows\\INetCache",
    L"skip \\Users\\*\\AppData\\Local\\Microsoft\\Windows\\Temporary Internet Files",
};
struct ExclRule { bool keep = false; std::wstring drive, path; std::vector<std::wstring> parts; };
static std::vector<std::wstring> exclLines(bool* isDefault = nullptr) {
    if (isDefault) *isDefault = false;
    std::wstring p = pdDir() + L"\\exclude.txt";
    if (fileExists(p)) return readLines(p);
    for (auto& d : allStores()) if (fileExists(d + L"\\exclude.txt")) return readLines(d + L"\\exclude.txt");   // WinPE
    if (isDefault) *isDefault = true;
    std::vector<std::wstring> v; for (auto s : DEFAULT_EXCLUDES) v.push_back(s);
    return v;
}
static void saveExclLines(const std::vector<std::wstring>& lines) {
    std::vector<std::wstring> all{L"# SnapKit exclude list - skip = not saved, keep = not rolled back on restore"};
    for (auto& l : lines) if (!l.empty() && l[0] != L'#') all.push_back(l);
    CreateDirectoryW(pdDir().c_str(), nullptr);
    if (!writeLines(pdDir() + L"\\exclude.txt", all)) die(L"write exclude.txt");
    for (auto& d : allStores()) writeLines(d + L"\\exclude.txt", all);
}
static bool parseRule(const std::wstring& line, ExclRule& r) {
    std::wstring l = trim(line);
    if (l.empty() || l[0] == L'#') return false;
    size_t sp = l.find(L' ');
    if (sp == std::wstring::npos) return false;
    std::wstring mode = lower(l.substr(0, sp)), p = trim(l.substr(sp + 1));
    if (mode != L"skip" && mode != L"keep") return false;
    if (p.size() >= 2 && p[0] == L'"' && p.back() == L'"') p = p.substr(1, p.size() - 2);
    r.keep = mode == L"keep";
    if (p.size() >= 2 && p[1] == L':') { r.drive = normLetter(p); p = p.substr(2); }
    r.path = p;
    std::wstring cur;
    for (wchar_t c : p + L"\\") { if (c == L'\\' || c == L'/') { if (!cur.empty() && cur != L".") r.parts.push_back(cur); cur.clear(); } else cur += c; }
    return !r.parts.empty();
}
static std::vector<ExclRule> exclRules(const std::wstring& letter, bool keep) {
    std::vector<ExclRule> out;
    for (auto& l : exclLines()) {
        ExclRule r;
        if (parseRule(l, r) && r.keep == keep && (r.drive.empty() || _wcsicmp(r.drive.c_str(), normLetter(letter).c_str()) == 0)) out.push_back(r);
    }
    // Volume Shadow Copy diff-area files (Windows' own FilesNotToSnapshot rule): they change with every snapshot and
    // are worthless after a restore, so they are never saved - otherwise every incremental would re-store them
    if (!keep) { ExclRule r; if (parseRule(L"skip \\System Volume Information\\*{3808876b-c176-4e48-b7ae-04046e6cc752}", r)) out.push_back(r); }
    // a snapshot store on this drive (cross-store: another drive's snapshots live here) is never saved and never rolled back
    if (SKF_STOREMAP && !letter.empty() && fileExists(normLetter(letter) + L"\\" + STORE_DIR + L"\\" + STORE_MARK)) {
        ExclRule r; if (parseRule(std::wstring(keep ? L"keep \\" : L"skip \\") + STORE_DIR, r)) out.push_back(r);
    }
    return out;
}
// case-insensitive glob with * and ?
static bool globMatch(const std::u16string& p, const std::u16string& s, size_t i = 0, size_t j = 0) {
    while (i < p.size()) {
        if (p[i] == u'*') {
            while (i < p.size() && p[i] == u'*') ++i;
            if (i == p.size()) return true;
            for (size_t k = j; k <= s.size(); ++k) if (globMatch(p, s, i, k)) return true;
            return false;
        }
        if (j >= s.size()) return false;
        if (p[i] != u'?' && p[i] != s[j]) return false;
        ++i; ++j;
    }
    return j == s.size();
}
static bool globMatchW(const std::wstring& p, const std::wstring& s) {
    return globMatch(skntfs::foldCase(std::u16string(p.begin(), p.end())), skntfs::foldCase(std::u16string(s.begin(), s.end())));
}
// Skip rules on a volume (live or snapshot device): every file record they cover
static void ntfsCollect(skntfs::Volume& v, uint64_t rec, std::set<uint64_t>& files, int depth = 0) {
    skntfs::Entry e;
    if (depth > 64 || !v.info(rec, e)) return;
    if (!e.dir) { files.insert(rec); return; }
    if (e.reparse) return;                              // never follow junctions
    for (auto& c : v.children(rec)) ntfsCollect(v, c.rec, files, depth + 1);
}
static void ntfsMatch(skntfs::Volume& v, uint64_t rec, const ExclRule& r, size_t k, std::set<uint64_t>& files) {
    if (k == r.parts.size()) { ntfsCollect(v, rec, files); return; }
    std::u16string pat = skntfs::foldCase(std::u16string(r.parts[k].begin(), r.parts[k].end()));
    for (auto& c : v.children(rec)) {
        if (!globMatch(pat, skntfs::foldCase(c.name))) continue;
        if (k + 1 == r.parts.size()) ntfsCollect(v, c.rec, files);
        else if (c.dir && !c.reparse) ntfsMatch(v, c.rec, r, k + 1, files);
    }
}

// Keep rules at restore time: copy the current files aside, restore, copy them back
static bool isDots(const wchar_t* n) { return !wcscmp(n, L".") || !wcscmp(n, L".."); }
static void liveMatch(const std::wstring& root, const std::wstring& rel, const ExclRule& r, size_t k, std::vector<std::wstring>& out) {
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((root + rel + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (isDots(fd.cFileName) || !globMatchW(r.parts[k], fd.cFileName)) continue;
        std::wstring p = rel + L"\\" + fd.cFileName;
        if (k + 1 == r.parts.size()) out.push_back(p);
        else if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) liveMatch(root, p, r, k + 1, out);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}
static void treeStat(const std::wstring& p, uint64_t& files, uint64_t& bytes) {
    DWORD a = GetFileAttributesW(p.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return;
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
        WIN32_FILE_ATTRIBUTE_DATA d; if (GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) bytes += ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
        ++files; return;
    }
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) return;
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((p + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do { if (!isDots(fd.cFileName)) treeStat(p + L"\\" + fd.cFileName, files, bytes); } while (FindNextFileW(f, &fd));
    FindClose(f);
}
static void mkdirs(const std::wstring& path);
static bool copyTree(const std::wstring& src, const std::wstring& dst, uint64_t& files) {
    DWORD a = GetFileAttributesW(src.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return true;
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
        mkdirs(dirOf(dst));
        DWORD da = GetFileAttributesW(dst.c_str());
        if (da != INVALID_FILE_ATTRIBUTES && (da & FILE_ATTRIBUTE_READONLY)) SetFileAttributesW(dst.c_str(), da & ~FILE_ATTRIBUTE_READONLY);
        if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) { epr(L"WARNING: could not copy %ls (error %lu)\n", src.c_str(), GetLastError()); return false; }
        ++files; return true;
    }
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) return true;
    mkdirs(dst);
    bool ok = true;
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((src + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return true;
    do { if (!isDots(fd.cFileName)) ok = copyTree(src + L"\\" + fd.cFileName, dst + L"\\" + fd.cFileName, files) && ok; } while (FindNextFileW(f, &fd));
    FindClose(f);
    return ok;
}
static void deleteTree(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return;
    if (a & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(p.c_str(), a & ~FILE_ATTRIBUTE_READONLY);
    if (!(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT)) { if (a & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(p.c_str()); else DeleteFileW(p.c_str()); return; }
    WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((p + L"\\*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) { do { if (!isDots(fd.cFileName)) deleteTree(p + L"\\" + fd.cFileName); } while (FindNextFileW(f, &fd)); FindClose(f); }
    RemoveDirectoryW(p.c_str());
}
struct KeepSet { std::wstring tmp; std::vector<std::wstring> rels; uint64_t files = 0, bytes = 0; };
// root = "T:" style or "\\?\Volume{..}" (no trailing slash). 0 = ok, 28 = not enough space for the Keep files
static int keepSave(const std::wstring& root, const std::wstring& letter, const std::wstring& storeDir, KeepSet& ks) {
    if (g_opt.noKeep) return 0;
    auto rules = exclRules(letter, true);
    if (rules.empty()) return 0;
    for (auto& r : rules) liveMatch(root, L"", r, 0, ks.rels);
    std::sort(ks.rels.begin(), ks.rels.end()); ks.rels.erase(std::unique(ks.rels.begin(), ks.rels.end()), ks.rels.end());
    if (ks.rels.empty()) { pr(L"Keep list: nothing to keep on this drive.\n"); return 0; }
    for (auto& r : ks.rels) treeStat(root + r, ks.files, ks.bytes);
    ks.tmp = storeDir + L"\\keep.tmp";
    if (isUnc(storeDir) || freeBytesOf(storeDir) < ks.bytes + (64ull << 20)) {
        wchar_t t[MAX_PATH] = {0}; GetTempPathW(MAX_PATH, t);
        std::wstring alt = std::wstring(t) + L"snapkit-keep-" + secRandHex(8) + L".tmp";   // sec fix 2: random name, never a fixed one in %TEMP%
        if (freeBytesOf(t) >= ks.bytes + (64ull << 20) && towupper(t[0]) != towupper(root[0])) ks.tmp = alt;
        else if (freeBytesOf(storeDir) < ks.bytes + (64ull << 20)) {
            epr(L"ERROR: the Keep files (%llu files, %ls) do not fit into the store. Free space, or restore with --no-keep.\n", (unsigned long long)ks.files, gb(ks.bytes).c_str());
            return 28;
        }
    }
    deleteTree(ks.tmp); mkdirs(ks.tmp);
    uint64_t n = 0;
    for (auto& r : ks.rels) copyTree(root + r, ks.tmp + r, n);
    pr(L"Keep list: %llu file(s) (%ls) saved before the restore.\n", (unsigned long long)n, gb(ks.bytes).c_str());
    return 0;
}
static void keepRestore(const std::wstring& root, KeepSet& ks) {
    if (ks.tmp.empty() || ks.rels.empty()) return;
    for (int i = 0; i < 30 && !fileExists(root + L"\\"); ++i) Sleep(500);    // volume remounts after the restore
    uint64_t n = 0;
    for (auto& r : ks.rels) {
        // a kept folder gets exactly its current content back: what the snapshot had there is removed first
        DWORD a = GetFileAttributesW((ks.tmp + r).c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) deleteTree(root + r);
        copyTree(ks.tmp + r, root + r, n);
    }
    deleteTree(ks.tmp);
    pr(L"Keep list: %llu file(s) put back (not rolled back).\n", (unsigned long long)n);
}

// ---------------------------------------------------------------- 0.5b create helpers
static int deleteSnapshot(const std::wstring& path, bool verbose);
static int pruneGfs(const std::wstring& dir, uint64_t serial, int d, int w, int m, bool dryRun);
static int checkStoreSpace(const std::wstring& dir, bool notify, bool print);
static void notifyUser(const std::wstring& text, bool popup);

static bool onBattery() {
    if (fileExists(pdDir() + L"\\test-on-battery")) return true;          // CI hook: simulates a laptop on battery
    SYSTEM_POWER_STATUS ps;
    return GetSystemPowerStatus(&ps) && ps.ACLineStatus == 0;
}
static void setBackgroundPriority() {
    // process background mode would reset the visible priority class to Normal, so: Idle class for the process and
    // background mode (very low I/O + memory priority, Vista+) for the working thread, which does all reads and writes
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
}
static bool testNow(FILETIME& ft) {                                                // CI hook for GFS tests: SK_TEST_NOW=YYYY-MM-DD HH:MM
    wchar_t b[64] = {0};
    if (!skHookVar(L"SK_TEST_NOW", b, 64)) return false;
    SYSTEMTIME lt{}; unsigned y = 0, mo = 0, d = 0, h = 0, mi = 0;
    if (swscanf(b, L"%u-%u-%u %u:%u", &y, &mo, &d, &h, &mi) < 3) return false;
    lt.wYear = (WORD)y; lt.wMonth = (WORD)mo; lt.wDay = (WORD)d; lt.wHour = (WORD)h; lt.wMinute = (WORD)mi;
    SYSTEMTIME ut;
    if (!TzSpecificLocalTimeToSystemTime(nullptr, &lt, &ut)) return false;
    return SystemTimeToFileTime(&ut, &ft) != 0;
}
static int threadCount() {
    if (g_opt.background) return 1;
    int t = g_opt.threads >= 0 ? g_opt.threads : _wtoi(setting(L"threads", L"0").c_str());
    if (t <= 0) { SYSTEM_INFO si; GetSystemInfo(&si); t = (int)si.dwNumberOfProcessors; }
#ifdef _WIN64
    return std::max(1, std::min(t, 8));
#else
    return std::max(1, std::min(t, 4));               // 32-bit: address space
#endif
}
static std::vector<std::wstring> autoDrives() {          // drives chosen in setup
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::vector<std::wstring> lines = readLines(dirOf(exe) + L"\\drives.txt");
    if (lines.empty()) lines = readLines(pdDir() + L"\\drives.txt");
    std::vector<std::wstring> out;
    if (!lines.empty()) {
        std::wstring s = lines[0], cur;
        for (wchar_t c : s + L",") { if (c == L',' || c == L' ' || c == L';') { if (!cur.empty()) out.push_back(normLetter(cur)); cur.clear(); } else cur += c; }
    }
    if (out.empty()) { wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH); out.push_back(std::wstring(1, win[0]) + L":"); }
    return out;
}

// parallel zstd compression of a batch of chunks (zstd itself single-threaded; own worker threads)
struct CSlot { uint64_t idx = 0; uint32_t n = 0, crc = 0; bool zero = false; uint8_t* raw = nullptr; uint8_t* cmp = nullptr; size_t clen = 0; uint8_t ph[32]; };
struct CBatch { CSlot* slots = nullptr; int count = 0, nthreads = 1, level = 7; ZSTD_CCtx** cctx = nullptr; size_t cap = 0; bool hashPlain = false; };
struct CArg { CBatch* b; int tid; };
static void compressRange(CBatch* b, int tid) {
    for (int i = tid; i < b->count; i += b->nthreads) {
        CSlot& s = b->slots[i];
        if (s.zero) { s.clen = 0; continue; }
        size_t r = ZSTD_compressCCtx(b->cctx[tid], s.cmp, b->cap, s.raw, s.n, b->level);
        s.clen = (ZSTD_isError(r) || r >= s.n) ? 0 : r;
        if (b->hashPlain) skc::sha256(s.clen ? s.cmp : s.raw, s.clen ? s.clen : s.n, s.ph);   // sec fix 5: seal digest, in the worker threads
    }
}
static DWORD WINAPI compressThread(LPVOID p) { CArg* a = (CArg*)p; compressRange(a->b, a->tid); return 0; }
static void runBatch(CBatch& b) {
    if (b.nthreads <= 1 || b.count <= 1) { int nt = b.nthreads; b.nthreads = 1; compressRange(&b, 0); b.nthreads = nt; return; }
    std::vector<HANDLE> th; std::vector<CArg> args((size_t)b.nthreads);
    for (int t = 1; t < b.nthreads; ++t) {
        args[(size_t)t] = {&b, t};
        HANDLE h = CreateThread(nullptr, 0, compressThread, &args[(size_t)t], 0, nullptr);
        if (h) th.push_back(h); else compressRange(&b, t);
    }
    compressRange(&b, 0);
    if (!th.empty()) WaitForMultipleObjects((DWORD)th.size(), th.data(), TRUE, INFINITE);
    for (HANDLE h : th) CloseHandle(h);
}

// newest snapshot of this volume in this store that can be the parent of an incremental snapshot
static bool pickParent(const std::wstring& dir, uint64_t serial, bool enc, const uint8_t* mkId, uint64_t totalChunks,
                       int maxDepth, Img& parent, std::vector<MapEnt>& pmap, std::wstring& why) {
    const ImgEntry* best = nullptr;
    auto imgs = listImages(dir);
    for (auto& e : imgs) {
        const SkHeader& h = e.h;
        if (h.volumeSerial != serial || !h.complete) continue;
        if (!best || h.createdFileTime > best->h.createdFileTime) best = &e;
    }
    if (!best) { why = L"first snapshot of this drive in this store"; return false; }
    const SkHeader& h = best->h;
    if (h.version != SK_VERSION3 || !(h.mapFlags & MF_PRESENT)) { why = L"the newest snapshot is from an older SnapKit version"; return false; }
    if (((h.attrFlags & HF_ENCRYPTED) != 0) != enc) { why = L"encryption setting changed"; return false; }
    if (enc && memcmp(h.mkId, mkId, 8) != 0) { why = L"encryption key changed"; return false; }
    if (h.totalChunks != totalChunks || h.chunkSize != CHUNK) { why = L"the drive size changed"; return false; }
    if ((int)h.chainDepth + 1 > maxDepth) { why = L"a full snapshot is due (chain of " + std::to_wstring(h.chainDepth + 1) + L")"; return false; }
    std::wstring err;
    // sec fix 5: only a snapshot sealed by this PC (or checked with its data key) can be a parent; anything else -> full snapshot
    if (sealCheckPc(h) != SS_OK && !(enc && sealPresent(h))) { why = L"the newest snapshot is not sealed by this PC (older format or another PC)"; return false; }
    if (!openImg(best->path, parent, err, true, false, AM_OWN) || !loadMap(parent, pmap, err)) { why = L"parent not usable: " + err; return false; }
    return true;
}

// ---------------------------------------------------------------- 0.5b follow-up: skip the daily snapshot when nothing changed
// Cheapest reliable check, no driver: the NTFS change journal (USN). Every snapshot records the journal id + NextUsn read
// just before its shadow copy. The next scheduled run reads only the journal records written since then (a few KB on a
// quiet drive; no VSS, no volume read). Records inside System Volume Information (the shadow copy's own files) and files
// on the exclude list (skip rules, incl. a store on that drive) do not count. Zero records left = nothing changed.
// When the journal cannot prove it (no journal, wrapped, restored since, FAT), the snapshot runs and is still dropped
// at the end when every chunk matches its parent (fingerprint compare, no extra I/O).
static void appendLog(const std::wstring& file, const std::wstring& line);
static std::wstring nowText();
struct UsnState { bool ok = false; uint64_t journalId = 0, nextUsn = 0, lowestUsn = 0; };
static bool noUsnHook() { wchar_t b[8] = {0}; return skHookVar(L"SK_NO_USN", b, 8) && b[0] == L'1'; }   // CI hook
static UsnState usnQuery(const std::wstring& letter, bool create) {
    UsnState u;
    if (noUsnHook()) return u;
    HANDLE h = CreateFileW(rawVolumePath(letter).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return u;
    USN_JOURNAL_DATA jd{}; DWORD br = 0;
    bool ok = DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr) != 0;
    if (!ok && create && GetLastError() == ERROR_JOURNAL_NOT_ACTIVE) {    // turn the journal on (32 MB max, Windows' own feature)
        CREATE_USN_JOURNAL_DATA cj{}; cj.MaximumSize = 32ull << 20; cj.AllocationDelta = 4ull << 20;
        if (DeviceIoControl(h, FSCTL_CREATE_USN_JOURNAL, &cj, sizeof(cj), nullptr, 0, &br, nullptr)) {
            pr(L"Change journal turned on for %ls (used to skip unchanged daily snapshots).\n", letter.c_str());
            ok = DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr) != 0;
        }
    }
    CloseHandle(h);
    if (ok) { u.ok = true; u.journalId = jd.UsnJournalID; u.nextUsn = (uint64_t)jd.NextUsn; u.lowestUsn = (uint64_t)jd.LowestValidUsn; }
    return u;
}
static bool exclMatchRel(const std::wstring& rel, const std::vector<ExclRule>& rules) {   // rel = "\Windows\Temp\x.tmp"
    std::vector<std::wstring> comps; std::wstring cur;
    for (wchar_t c : rel + L"\\") { if (c == L'\\' || c == L'/') { if (!cur.empty()) comps.push_back(cur); cur.clear(); } else cur += c; }
    for (auto& r : rules) {
        if (comps.size() < r.parts.size()) continue;
        bool m = true;
        for (size_t i = 0; i < r.parts.size() && m; ++i) m = globMatchW(r.parts[i], comps[i]);
        if (m) return true;
    }
    return false;
}
static void enableBackupPrivilege() {     // lets an administrator / SYSTEM open System Volume Information + files by id (read only)
    HANDLE tok; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, L"SeBackupPrivilege", &tp.Privileges[0].Luid)) AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(tok);
}
static const wchar_t* VSS_DIFF_TAIL = L"{3808876b-c176-4e48-b7ae-04046e6cc752}";   // shadow copy diff-area / store files
static std::wstring restoredFlag(const std::wstring& dir, uint64_t serial) {
    wchar_t b[40]; swprintf(b, 40, L"restored-%016llX.flag", (unsigned long long)serial); return dir + L"\\" + b;
}
// 1 = nothing changed since `parent` (proved by the journal), 0 = changed or cannot tell; why = reason text
static int usnUnchanged(const std::wstring& letter, const SkHeader& parent, std::wstring& why) {
    if (!(parent.usnFlags & 1)) { why = L"the last snapshot has no change-journal mark"; return 0; }
    UsnState u = usnQuery(letter, false);
    if (!u.ok) { why = L"no change journal on this drive"; return 0; }
    if (u.journalId != parent.usnJournalId) { why = L"the change journal was reset"; return 0; }
    if (u.nextUsn < parent.usnNext) { why = L"the drive was restored or rolled back"; return 0; }
    if (parent.usnNext < u.lowestUsn) { why = L"the change journal no longer reaches back to the last snapshot"; return 0; }
    if (u.nextUsn == parent.usnNext) return 1;
    HANDLE h = CreateFileW(rawVolumePath(letter).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"cannot open the drive"; return 0; }
    enableBackupPrivilege();
    HANDLE hRoot = CreateFileW((letter + L"\\").c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    const uint64_t FRN = 0x0000FFFFFFFFFFFFull;
    uint64_t svi = ~0ull;
    {   HANDLE hs = CreateFileW((letter + L"\\System Volume Information").c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        BY_HANDLE_FILE_INFORMATION fi;
        if (hs != INVALID_HANDLE_VALUE) { if (GetFileInformationByHandle(hs, &fi)) svi = (((uint64_t)fi.nFileIndexHigh << 32) | fi.nFileIndexLow) & FRN; CloseHandle(hs); } }
    auto rules = exclRules(letter, false);
    std::map<uint64_t, std::wstring> dirPath;           // parent FRN -> "\path" ("" = could not resolve)
    auto pathOf = [&](uint64_t frn) -> std::wstring {
        auto it = dirPath.find(frn & FRN); if (it != dirPath.end()) return it->second;
        std::wstring p;
        if (hRoot != INVALID_HANDLE_VALUE) {
            FILE_ID_DESCRIPTOR fid{}; fid.dwSize = sizeof(fid); fid.Type = FileIdType; fid.FileId.QuadPart = (LONGLONG)frn;
            HANDLE hf = OpenFileById(hRoot, &fid, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, FILE_FLAG_BACKUP_SEMANTICS);
            if (hf != INVALID_HANDLE_VALUE) {
                wchar_t b[1024]; DWORD n = GetFinalPathNameByHandleW(hf, b, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_NONE);
                if (n && n < 1024) p.assign(b, n);
                CloseHandle(hf);
            }
        }
        dirPath[frn & FRN] = p; return p;
    };
    READ_USN_JOURNAL_DATA rd{}; rd.StartUsn = (USN)parent.usnNext; rd.ReasonMask = 0xFFFFFFFF; rd.UsnJournalID = u.journalId;
    std::vector<uint8_t> buf(64 * 1024);
    uint64_t seen = 0, ignored = 0; bool changed = false, fail = false;
    std::wstring first;
    while (!changed && (uint64_t)rd.StartUsn < u.nextUsn) {
        DWORD br = 0;
        if (!DeviceIoControl(h, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &br, nullptr)) { fail = true; break; }
        if (br < 8) break;
        USN next = *(USN*)buf.data();
        for (DWORD off = 8; off + sizeof(USN_RECORD) <= br; ) {
            const USN_RECORD* r = (const USN_RECORD*)(buf.data() + off);
            if (r->RecordLength == 0) break;
            off += r->RecordLength;
            if ((uint64_t)r->Usn >= u.nextUsn) break;
            ++seen;
            if (r->MajorVersion != 2) { changed = true; first = L"(unknown journal record)"; break; }
            uint64_t me = r->FileReferenceNumber & FRN, par = r->ParentFileReferenceNumber & FRN;
            if (me == svi || par == svi) { ++ignored; continue; }                  // shadow copy bookkeeping
            std::wstring name((const wchar_t*)((const uint8_t*)r + r->FileNameOffset), r->FileNameLength / sizeof(wchar_t));
            const size_t tl = wcslen(VSS_DIFF_TAIL);
            if (name.size() >= tl && _wcsicmp(name.c_str() + name.size() - tl, VSS_DIFF_TAIL) == 0) { ++ignored; continue; }
            std::wstring dp = pathOf(r->ParentFileReferenceNumber);
            if (!dp.empty()) {
                std::wstring rel = (dp == L"\\" ? L"" : dp) + L"\\" + name;
                if (rel.rfind(L"\\System Volume Information\\", 0) == 0 || exclMatchRel(rel, rules)) { ++ignored; continue; }
                first = rel;
            } else first = name;
            changed = true; break;
        }
        if (next <= rd.StartUsn) break;
        rd.StartUsn = next;
        if (seen > 2000000) { fail = true; break; }
    }
    if (hRoot != INVALID_HANDLE_VALUE) CloseHandle(hRoot);
    CloseHandle(h);
    if (changed) { why = L"changed: " + first + (svi == ~0ull ? L" [System Volume Information not readable]" : L""); return 0; }
    if (fail) { why = L"the change journal could not be read"; return 0; }
    why = std::to_wstring(ignored) + L" journal record(s), all in System Volume Information or on the exclude list";
    return 1;
}

// ---------------------------------------------------------------- create
static int cmdCreate(const std::wstring& vol, const std::wstring& storeOpt, int keep, const std::wstring& desc) {
    licGuard(L"snapshot");   // 0.7: second licence check inside the snapshot code itself
    const uint64_t tmStart = tmNowFt(); const ULONGLONG tmTick0 = GetTickCount64();   // feature timing: whole snapshot incl. VSS
    const bool novss = g_opt.novss;
    if (isWow64() && !novss) { epr(L"ERROR: 64-bit Windows detected. Use snapkit64.exe (VSS needs matching bitness).\n"); snapWhySet(L"vss-missing", 5, L"32-bit engine on 64-bit Windows"); return 5; }
    std::wstring letter = normLetter(vol);
    if (!fileExists(letter + L"\\")) { epr(L"ERROR: drive %ls not found.\n", letter.c_str()); snapWhySet(L"drive", 4, L"drive " + letter + L" not found", letter); return 4; }
    std::wstring dir = resolveStoreDir(storeOpt, letter);
    g_snapStoreDir = dir;   // vss writers fix: free space of the store in a "store full" reason
    {
        std::wstring fs = fsOf(dir);
        if (_wcsnicmp(fs.c_str(), L"FAT", 3) == 0) {
            epr(L"ERROR: the store %ls is %ls, which cannot hold files over 4 GB. Format that drive as NTFS (or exFAT).\n", dir.c_str(), fs.c_str());
            snapWhySet(L"drive", 4, L"the store " + dir + L" is " + fs + L" (files over 4 GB not possible)", letter); return 4;
        }
        std::wstring sv = volumeOf(dir), tv = volumeOf(letter + L"\\");
        if (!sv.empty() && _wcsicmp(sv.c_str(), tv.c_str()) == 0) {
            epr(L"ERROR: the store is on %ls itself. Keep snapshots on another drive.\n", letter.c_str());
            snapWhySet(L"drive", 4, L"the store is on " + letter + L" itself", letter); return 4;
        }
    }
    if (SKF_BG && g_opt.background) { setBackgroundPriority(); pr(L"Priority: background (low CPU + I/O), pauses on battery power.\n"); }
    // origin: --tag wins, else the daily task (--scheduled) is "scheduled", everything else was made by the user
    uint32_t origin;
    {   std::wstring tg = lower(g_opt.tag);
        origin = tg == L"pre-install" || tg == L"preinstall" ? SO_PREINSTALL : tg == L"scheduled" ? SO_SCHEDULED :
                 tg == L"manual" ? SO_MANUAL : g_opt.scheduled ? SO_SCHEDULED : SO_MANUAL; }
    // skip-if-unchanged: only the scheduled daily snapshot, never a manual or pre-install one; setting skipunchanged=off turns it off
    const bool skipMode = g_opt.skipUnchanged && origin == SO_SCHEDULED && lower(setting(L"skipunchanged", L"on")) != L"off" && !g_opt.legacyLznt1;
    if (g_opt.skipUnchanged && origin != SO_SCHEDULED) pr(L"note: --skip-if-unchanged applies to the scheduled daily snapshot only; a %ls snapshot is always taken.\n", originName(origin));
    uint64_t liveSerial = 0;
    {   HANDLE hq = CreateFileW(rawVolumePath(letter).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        NTFS_VOLUME_DATA_BUFFER q; DWORD bq = 0;
        if (hq != INVALID_HANDLE_VALUE) { if (DeviceIoControl(hq, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &q, sizeof(q), &bq, nullptr)) liveSerial = (uint64_t)q.VolumeSerialNumber.QuadPart; CloseHandle(hq); } }
    const bool wasRestored = liveSerial && (fileExists(restoredFlag(dir, liveSerial)) || fileExists(restoredFlag(pdDir(), liveSerial)));
    if (skipMode && liveSerial) {
        const ImgEntry* last = nullptr; auto imgs = listImages(dir);
        for (auto& e : imgs) if (e.h.volumeSerial == liveSerial && e.h.complete && (!last || e.h.createdFileTime > last->h.createdFileTime)) last = &e;
        std::wstring why;
        if (!last) why = L"first snapshot of this drive";
        else if (wasRestored) why = L"the drive was restored since the last snapshot";
        else if (usnUnchanged(letter, last->h, why) == 1) {
            pr(L"%ls: no changes, skipped (nothing changed since the snapshot of %ls; %ls).\n", letter.c_str(), fmtTime(last->h.createdFileTime).c_str(), why.c_str());
            appendLog(L"snapshot.log", nowText() + L"  " + letter + L"  no changes, skipped (change journal)");
            return 0;
        }
        pr(L"Change check: %ls - taking the snapshot.\n", why.c_str());
    }
    const bool legacy = g_opt.legacyLznt1;                  // test hook: write an old-format LZNT1 image (0.4 layout)
    const int level = levelValue(g_opt.level.empty() ? setting(L"level", L"balanced") : g_opt.level);
    const bool wantInc = SKF_INC && !g_opt.full && !legacy && lower(setting(L"incremental", L"on")) != L"off";
    const int maxDepth = std::max(1, _wtoi(setting(L"fullevery", L"30").c_str()));

    // encryption: --encrypt, or the store is marked encrypted (snapkit\encrypt.on)
    const bool enc = !legacy && (g_opt.encrypt || (!g_opt.noEncrypt && fileExists(dir + L"\\encrypt.on")));
    SkAuth auth; uint8_t mk[32] = {0};
    if (enc) {
        if (!loadAuth(auth) || !(auth.flags & AF_PASSWORD)) {
            epr(L"ERROR: encrypted snapshots need a restore password. Run 'snapkit password set' first.\n"); snapWhySet(L"password", 20, L"no restore password set", letter); return 20;
        }
        if (!mkByRecovery(auth, mk)) {        // no recovery key on this PC: the password unlocks the master key
            std::wstring pw; uint8_t kek[32];
            if (!getPassword(pw, L"SnapKit restore password: ") || !checkPw(auth, pw, kek) || !skc::unwrapKey(kek, auth.mkByPw, "SKMK-PW", mk)) {
                epr(L"ERROR: cannot unlock the encryption key (recovery key missing and no correct --password).\n"); snapWhySet(L"password", 20, L"encryption key could not be unlocked", letter); return 20;
            }
        }
    }
    pr(L"\n=== Snapshot of %ls  ->  %ls%ls%ls\n", letter.c_str(), dir.c_str(), enc ? L"  [encrypted AES-256-GCM]" : L"", novss ? L"  [no VSS, volume locked]" : L"");

    UsnState usn0 = legacy ? UsnState() : usnQuery(letter, skipMode);   // before the shadow copy: later changes all have a higher USN
    Shadow s; HANDLE hv;
    NTFS_VOLUME_DATA_BUFFER preNd{}; std::vector<uint8_t> preBits; bool havePre = false;
    if (novss) {   // data drive without VSS (WinPE, or 32-bit engine on 64-bit Windows): lock the volume so nothing changes while it is read
        hv = CreateFileW(rawVolumePath(letter).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hv == INVALID_HANDLE_VALUE) die(L"open volume");
        DWORD bl = 0;
        preNd = ntfsData(hv); havePre = true;                  // read before the lock (some systems refuse FSCTLs on a locked volume)
        preBits = volumeBitmap(hv, (uint64_t)preNd.TotalClusters.QuadPart);
        if (!DeviceIoControl(hv, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bl, nullptr)) {
            epr(L"ERROR: cannot lock %ls - files are open on it. Close them or create the snapshot without --novss.\n", letter.c_str());
            CloseHandle(hv); snapWhySet(L"drive", 4, L"cannot lock " + letter + L" (files are open)", letter); return 4;
        }
        pr(L"Volume %ls locked (no VSS).\n", letter.c_str());
    } else {
        if (!vssCreate(letter, s)) { SecureZeroMemory(mk, 32); return 3; }
        if (s.noWriters) g_anyNoWriters = true;   // vss writers fix: made without writers (note in the result file)   // vss fix: nothing left behind; "create C: D:" goes on with D:
        if (!g_opt.signal.empty()) { HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, g_opt.signal.c_str()); if (e) { SetEvent(e); CloseHandle(e); } }   // 0.5c watcher
        hv = CreateFileW(s.device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (hv == INVALID_HANDLE_VALUE) die(L"open snapshot device");   // die() aborts + deletes the live set first (skVssEmergency)
        if (vssTestFail(L"image")) die(L"(test) simulated failure while writing the image", ERROR_DISK_FULL);
    }
    { DWORD b0 = 0; DeviceIoControl(hv, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &b0, nullptr); }

    NTFS_VOLUME_DATA_BUFFER nd;
    { DWORD br0 = 0; if (!havePre || !DeviceIoControl(hv, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &nd, sizeof(nd), &br0, nullptr)) nd = havePre ? preNd : ntfsData(hv); }
    uint64_t bps = nd.BytesPerSector, bpc = nd.BytesPerCluster;
    uint64_t totalClusters = (uint64_t)nd.TotalClusters.QuadPart;
    uint64_t volBytes = (uint64_t)nd.NumberSectors.QuadPart * bps + bps;  // + backup boot sector
    GET_LENGTH_INFORMATION gli; DWORD br = 0;
    if (DeviceIoControl(hv, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gli, sizeof(gli), &br, nullptr))
        volBytes = (uint64_t)gli.Length.QuadPart;
    std::vector<uint8_t> bits;
    if (havePre) {   // after the lock nothing changes any more; re-read the bitmap when the system allows it
        bits = tryVolumeBitmap(hv, totalClusters);
        if (bits.empty()) { bits = preBits; pr(L"note: using the cluster bitmap read just before the lock\n"); }
    } else bits = volumeBitmap(hv, totalClusters);

    uint64_t totalChunks = (volBytes + CHUNK - 1) / CHUNK;
    uint64_t clustersPerChunk = CHUNK / bpc;
    uint64_t dataEnd = totalClusters * bpc;
    std::vector<uint8_t> used((size_t)totalChunks, 0);
    std::vector<uint32_t> usedClusters((size_t)totalChunks, 0);
    uint64_t usedCount = 0;
    for (uint64_t c = 0; c < totalChunks; ++c) {
        bool force = (c == 0) || (c * CHUNK + CHUNK > dataEnd);   // boot area + tail (backup boot sector)
        uint64_t first = c * clustersPerChunk, last = std::min(first + clustersPerChunk, totalClusters);
        uint32_t n = 0;
        for (uint64_t k = first; k < last; ) {
            if ((k & 7) == 0 && k + 8 <= last) { uint8_t b = bits[(size_t)(k >> 3)]; while (b) { n += b & 1; b >>= 1; } k += 8; }
            else { if (bits[(size_t)(k >> 3)] & (1 << (k & 7))) ++n; ++k; }
        }
        usedClusters[(size_t)c] = n;
        used[(size_t)c] = force || n > 0; usedCount += used[(size_t)c];
    }
    pr(L"Volume %ls: %ls, used ~%ls in %llu chunks\n", letter.c_str(), gb(volBytes).c_str(),
            gb(usedCount * CHUNK).c_str(), (unsigned long long)usedCount);

    // exclude list (Skip): chunks whose used clusters all belong to skipped files are stored as zeros
    std::vector<uint8_t> excluded((size_t)totalChunks, 0);
    uint64_t exclChunks = 0;
    if (SKF_EXCLUDE && !g_opt.noExclude && !legacy) {
        auto rules = exclRules(letter, false);
        if (!rules.empty()) {
            VolReader vr(hv, (uint32_t)bps); skntfs::Volume nv; std::string e8;
            if (nv.open(&vr, e8)) {
                std::set<uint64_t> files;
                for (auto& r : rules) ntfsMatch(nv, skntfs::Volume::ROOT, r, 0, files);
                std::vector<uint32_t> exclCnt((size_t)totalChunks, 0);
                uint64_t exclBytes = 0;
                for (uint64_t rec : files) {
                    std::vector<std::pair<uint64_t, uint64_t>> ext; std::string err;
                    if (!nv.extents(rec, ext, err)) continue;
                    for (auto& x : ext) {
                        uint64_t lcn = x.first, cnt = x.second;
                        if (lcn >= totalClusters) continue;
                        if (lcn + cnt > totalClusters) cnt = totalClusters - lcn;
                        exclBytes += cnt * bpc;
                        while (cnt) {
                            uint64_t ch = lcn / clustersPerChunk, within = lcn % clustersPerChunk;
                            uint64_t take = std::min(cnt, clustersPerChunk - within);
                            if (ch < totalChunks) exclCnt[(size_t)ch] += (uint32_t)take;
                            lcn += take; cnt -= take;
                        }
                    }
                }
                for (uint64_t c = 1; c < totalChunks; ++c) {
                    if (!used[(size_t)c] || c * CHUNK + CHUNK > dataEnd) continue;
                    if (usedClusters[(size_t)c] && exclCnt[(size_t)c] >= usedClusters[(size_t)c]) { excluded[(size_t)c] = 1; ++exclChunks; }
                }
                pr(L"Exclude list: %zu file(s), %ls skipped (%llu whole chunks not saved).\n", files.size(), gb(exclBytes).c_str(), (unsigned long long)exclChunks);
            } else epr(L"WARNING: exclude list not applied (%ls)\n", fromUtf8(e8).c_str());
        }
    }

    // retention by count (--keep N) and space: oldest first, merged into their children; locked snapshots stay
    uint64_t needFull = usedCount * CHUNK * 7 / 10;
    {
        auto imgs = listImages(dir);
        std::vector<ImgEntry> mine;
        size_t lockedCount = 0; bool haveV3 = false;
        for (auto& e : imgs) if (e.h.volumeSerial == (uint64_t)nd.VolumeSerialNumber.QuadPart) {
            if (e.h.version == SK_VERSION3) haveV3 = true;
            if (e.h.attrFlags & HF_LOCKED) { ++lockedCount; continue; }     // locked snapshots are never rotated away
            mine.push_back(e);
        }
        if (lockedCount) pr(L"%zu locked snapshot(s) of this drive are kept.\n", lockedCount);
        uint64_t need = (wantInc && haveV3) ? std::max<uint64_t>(1ull << 30, needFull / 10) : needFull;
        size_t delIdx = 0;
        while (delIdx < mine.size() && ((keep > 0 && (int)(mine.size() - delIdx) >= keep) || freeBytesOf(dir) < need)) {
            pr(L"Removing old snapshot %ls\n", mine[delIdx].path.c_str());
            if (deleteSnapshot(mine[delIdx].path, true) != 0) { epr(L"WARNING: could not remove %ls\n", mine[delIdx].path.c_str()); break; }
            ++delIdx;
        }
        if (freeBytesOf(dir) < need) epr(L"WARNING: store may be too small (%ls free, ~%ls needed).\n", gb(freeBytesOf(dir)).c_str(), gb(need).c_str());
    }

    // parent for an incremental snapshot
    Img parent; std::vector<MapEnt> pmap; bool inc = false;
    if (wantInc) {
        std::wstring why;
        inc = pickParent(dir, (uint64_t)nd.VolumeSerialNumber.QuadPart, enc, auth.mkId, totalChunks, maxDepth, parent, pmap, why);
        pr(inc ? L"Incremental: only chunks changed since %ls are stored.\n" : L"Full snapshot (%ls).\n",
           inc ? fmtTime(parent.H.createdFileTime).c_str() : why.c_str());
    }

    SYSTEMTIME st; FILETIME ft;
    if (testNow(ft)) { FILETIME lf; FileTimeToLocalFileTime(&ft, &lf); FileTimeToSystemTime(&lf, &st); }
    else { GetSystemTimeAsFileTime(&ft); GetLocalTime(&st); }
    wchar_t fname[96];
    swprintf(fname, 96, L"%lc_%04u%02u%02u_%02u%02u%02u", letter[0], st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::wstring outPath = dir + L"\\" + fname + L".ski";
    for (int k = 2; fileExists(outPath); ++k) outPath = dir + L"\\" + fname + L"_" + std::to_wstring(k) + L".ski";
    std::wstring tmpPath = outPath + L".part";
    HANDLE ho = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (ho == INVALID_HANDLE_VALUE) die(L"create image file");

    SkHeader H; memset(&H, 0, sizeof(H));
    memcpy(H.magic, SK_MAGIC, 8); H.version = legacy ? SK_VERSION : SK_VERSION3; H.headerSize = sizeof(H);
    H.volumeBytes = volBytes; H.bytesPerSector = (uint32_t)bps; H.bytesPerCluster = (uint32_t)bpc;
    H.chunkSize = CHUNK; H.totalChunks = totalChunks; H.volumeSerial = (uint64_t)nd.VolumeSerialNumber.QuadPart;
    H.createdFileTime = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    wcsncpy(H.sourceLetter, letter.c_str(), 7);
    { wchar_t lab[64] = {0}; GetVolumeInformationW((letter + L"\\").c_str(), lab, 64, nullptr, nullptr, nullptr, nullptr, 0); wcsncpy(H.sourceLabel, lab, 63); }
    wcsncpy(H.description, desc.c_str(), 127);
    H.origin = origin;
    if (usn0.ok) { H.usnFlags = 1; H.usnJournalId = usn0.journalId; H.usnNext = usn0.nextUsn; }
    if (!legacy) {
        H.compAlg = CA_ZSTD; H.compLevel = level;
        skc::randomBytes(H.snapId, 16);
        if (inc) { memcpy(H.parentId, parent.H.snapId, 16); H.parentTime = parent.H.createdFileTime; H.chainDepth = parent.H.chainDepth + 1; }
    }
    skc::Gcm gcm;
    uint8_t kdkNew[32] = {0};            // sec fix 5: data-key seal key of this snapshot
    if (enc) {
        uint8_t dk[32];
        if (!skc::randomBytes(dk, 32) || !skc::randomBytes(H.noncePrefix, 4) || !skc::wrapKey(mk, dk, "SKDK", H.dkByMk) || !gcm.setKey(dk))
            die(L"set up encryption (CNG AES-GCM)");
        sealDkKey(dk, kdkNew);                 // sec fix 5: the seal is also checkable with the data key (any PC that can open it)
        SecureZeroMemory(dk, 32); SecureZeroMemory(mk, 32);
        H.attrFlags |= HF_ENCRYPTED; H.encAlg = 1;
        memcpy(H.mkId, auth.mkId, 8);
        memcpy(H.pwSalt, auth.salt, 16); H.pwIters = auth.iters; memcpy(H.mkByPw, auth.mkByPw, 60);
        memcpy(H.rkId, auth.rkId, 8); memcpy(H.mkByRk, auth.mkByRk, 60);
    }
    if (!writeAll(ho, &H, sizeof(H))) die(L"write header");

    // buffers: a batch of chunks is read + fingerprinted here, compressed by worker threads, then written in order
    const int nthreads = legacy ? 1 : threadCount();
    const int batchMax = nthreads * 4;
    const size_t cap = std::max<size_t>(ZSTD_compressBound(CHUNK), CHUNK + 4096);
    std::vector<CSlot> slots((size_t)batchMax);
    for (auto& sl : slots) { sl.raw = (uint8_t*)bigAlloc(CHUNK); sl.cmp = (uint8_t*)bigAlloc(cap); }
    std::vector<ZSTD_CCtx*> cctx((size_t)nthreads, nullptr);
    for (auto& c : cctx) { c = ZSTD_createCCtx(); if (!c) die(L"zstd context"); }
    CBatch batch; batch.slots = slots.data(); batch.nthreads = nthreads; batch.level = level; batch.cctx = cctx.data(); batch.cap = cap;
    // sec fix 5 (H2): every record goes into the sealed record table (not for the old-format test hook, or SK_TEST_NO_SEAL=1)
    bool sealIt = !legacy;
#if SK_BUILD_IS_TEST
    if (skHookEnv(L"SK_TEST_NO_SEAL") == L"1") { sealIt = false; pr(L"(test) SK_TEST_NO_SEAL=1: this snapshot gets no seal, like one made before sec fix 5\n"); }
#endif
    batch.hashPlain = sealIt && !enc;
    std::vector<SealEnt> sealTab;
    ULONG wsBuf = 0, wsFrag = 0; void* ws = nullptr;
    if (legacy) { pWs(FMT_LZNT1, &wsBuf, &wsFrag); ws = bigAlloc(wsBuf ? wsBuf : 4096); }
    uint8_t* encBuf = (uint8_t*)bigAlloc(cap + MAX_STORED_EXTRA);
    std::vector<MapEnt> map(legacy ? 0 : (size_t)totalChunks, MapEnt{0, 0, 0});
    uint64_t stored = 0, bytesOut = sizeof(H), done = 0, inherited = 0, readTotal = 0;
    DWORD t0 = GetTickCount();
    if (nthreads > 1) pr(L"Compression: zstd level %d (%ls), %d threads\n", level, levelName(level).c_str(), nthreads);
    else if (!legacy) pr(L"Compression: zstd level %d (%ls)\n", level, levelName(level).c_str());

    auto writeBatch = [&]() {
        runBatch(batch);
        for (int i = 0; i < batch.count; ++i) {
            CSlot& sl = slots[(size_t)i];
            SkRecord r; r.index = sl.idx; r.rawSize = sl.n; r.crc = sl.crc; r.flags = 0;
            const uint8_t* payload = sl.raw;
            if (sl.zero) { r.flags = F_ZERO; r.storedSize = 0; payload = nullptr; }
            else if (sl.clen) { r.flags = F_ZSTD; r.storedSize = (uint32_t)sl.clen; payload = sl.cmp; }
            else r.storedSize = sl.n;
            if (enc && !(r.flags & F_ZERO)) {      // AES-256-GCM over the stored bytes; record header is authenticated data
                memcpy(encBuf, payload, r.storedSize);
                r.flags |= F_ENC; r.crc = 0;
                uint8_t nonce[12], aad[16]; chunkNonce(H, sl.idx, nonce); chunkAad(r, aad);
                if (!gcm.encrypt(nonce, aad, 16, encBuf, r.storedSize, encBuf + r.storedSize)) die(L"encrypt chunk");
                r.storedSize += 16; payload = encBuf;
            }
            if (sealIt) { SealEnt e; e.index = r.index; e.offset = bytesOut; recDigest(r, payload, (r.flags & (F_ZERO | F_ENC)) ? nullptr : sl.ph, e.dig); sealTab.push_back(e); }
            if (!writeAll(ho, &r, sizeof(r))) die(L"write record");
            if (r.storedSize && !writeAll(ho, payload, r.storedSize)) die(L"write data (store full?)");
            bytesOut += sizeof(r) + r.storedSize; ++stored;
        }
        batch.count = 0;
    };
    bool paused = false;
    for (uint64_t c = 0; c < totalChunks; ++c) {
        if (!used[(size_t)c]) continue;
        if (g_opt.background && (c & 15) == 0) {
            while (onBattery()) {
                if (!paused) { pr(L"\n  Paused: the PC is running on battery power. Waiting for the charger...\n"); paused = true; }
                Sleep(2000);
            }
            if (paused) { pr(L"  Resumed: power connected.\n"); paused = false; }
        }
        uint64_t off = c * CHUNK;
        DWORD n = (DWORD)std::min<uint64_t>(CHUNK, volBytes - off);
        CSlot& sl = slots[(size_t)batch.count];
        uint8_t* raw = sl.raw;
        if (excluded[(size_t)c]) memset(raw, 0, n);
        else {
            if (!seekTo(hv, off)) die(L"seek snapshot");
            // read in a loop; the last bytes of a shadow device can come back short at the volume end
            DWORD got = 0, total = 0;
            while (total < n && ReadFile(hv, raw + total, n - total, &got, nullptr) && got) total += got;
            readTotal += n;                                                            // feature timing: used data read
            if (total < n) {
                if (off + n < volBytes - 64ull * 1024 * 1024) die(L"read snapshot");   // short read in the middle = real error
                memset(raw + total, 0, n - total);                                      // tail beyond readable end: zero-fill
                epr(L"\n  note: last %lu bytes of the volume were not readable, stored as zeros\n", (unsigned long)(n - total));
            }
        }
        ++done;
        uint32_t crc = pCrc(0, raw, n);
        bool zero = excluded[(size_t)c] || isZero(raw, n);
        if (legacy) {   // 0.4 layout: LZNT1, no map (test hook only, proves old images still read)
            SkRecord r; r.index = c; r.rawSize = n; r.crc = crc; r.flags = 0;
            ULONG outLen = 0; const void* payload = raw;
            LONG stc = zero ? STATUS_BUFFER_ALL_ZEROS_ : pCompress(FMT_LZNT1, raw, n, sl.cmp, (ULONG)cap, 4096, &outLen, ws);
            if (zero) { r.flags = F_ZERO; r.storedSize = 0; payload = nullptr; }
            else if (stc >= 0 && outLen && outLen < n) { r.flags = F_COMPRESSED; r.storedSize = outLen; payload = sl.cmp; }
            else r.storedSize = n;
            if (!writeAll(ho, &r, sizeof(r)) || (r.storedSize && !writeAll(ho, payload, r.storedSize))) die(L"write data (store full?)");
            bytesOut += sizeof(r) + r.storedSize; ++stored;
        } else {
            MapEnt& m = map[(size_t)c];
            m.hash = xxh64(raw, n); m.crc = crc; m.flags = ME_USED | (zero ? ME_ZERO : 0) | (excluded[(size_t)c] ? ME_EXCL : 0);
            if (inc && (pmap[(size_t)c].flags & ME_USED) && pmap[(size_t)c].hash == m.hash && pmap[(size_t)c].crc == m.crc) { ++inherited; }
            else {
                sl.idx = c; sl.n = n; sl.crc = crc; sl.zero = zero; sl.clen = 0;
                if (++batch.count == batchMax) writeBatch();
            }
        }
        if ((done & 255) == 0) {
            double sec = (GetTickCount() - t0) / 1000.0;
            pr(L"\r  %3llu%%  %ls written  (%.0f MB/s)   ", (unsigned long long)(done * 100 / (usedCount ? usedCount : 1)),
                    gb(bytesOut).c_str(), sec > 0 ? done / sec : 0.0);
        }
    }
    if (batch.count) writeBatch();
    // fallback check (no journal proof): every used chunk equals the parent's and no chunk was freed -> nothing to keep
    bool sameAsParent = false;
    if (skipMode && inc && !wasRestored && stored == 0 && inherited == usedCount) {
        sameAsParent = true;
        for (uint64_t c = 0; c < totalChunks && sameAsParent; ++c) if (((pmap[(size_t)c].flags & ME_USED) != 0) != (used[(size_t)c] != 0)) sameAsParent = false;
    }
    if (!legacy && !sameAsParent) {   // chunk map: zstd-compressed, encrypted with the snapshot's key when the snapshot is encrypted
        size_t raw = map.size() * sizeof(MapEnt);
        std::vector<uint8_t> mb(ZSTD_compressBound(raw) + 16);
        size_t ml = ZSTD_compress(mb.data(), mb.size() - 16, map.data(), raw, 3);
        if (ZSTD_isError(ml)) die(L"compress chunk map");
        H.mapFlags = MF_PRESENT | MF_ZSTD;
        if (enc) {
            uint8_t n[12]; chunkNonce(H, MAP_NONCE_INDEX, n);
            if (!gcm.encrypt(n, H.snapId, 16, mb.data(), ml, mb.data() + ml)) die(L"encrypt chunk map");
            ml += 16; H.mapFlags |= MF_ENC;
        }
        H.mapOffset = bytesOut; H.mapStored = ml; H.mapRaw = raw;
        if (!writeAll(ho, mb.data(), (DWORD)ml)) die(L"write chunk map (store full?)");
        bytesOut += ml;
        if (sealIt) { SkSeal sl = sealGet(H); skc::sha256(mb.data(), ml, sl.mapHash); sealPut(H, sl); }
        H.usedChunks = usedCount; H.inheritedChunks = inherited; H.excludedChunks = exclChunks;
    }
    if (sealIt && !sameAsParent) {   // sec fix 5: record table after the map, then the seal (PC MAC + data-key MAC) in the header
        SkSeal sl = sealGet(H); sl.tabOffset = bytesOut; sl.tabCount = sealTab.size();
        if (!sealWriteTable(ho, sealTab, sl.tabHash)) die(L"write the record table (store full?)");
        bytesOut += sealTab.size() * sizeof(SealEnt);
        sealPut(H, sl);
    }
    H.storedChunks = stored; H.storedBytes = bytesOut; H.complete = 1; ++g_licSnapsMade;
    const uint64_t tmEnd = tmNowFt(); const uint64_t tmMs = GetTickCount64() - tmTick0;
    if (sealIt && !sameAsParent && !sealMacs(H, enc ? kdkNew : nullptr)) epr(L"WARNING: no seal key on this PC - the snapshot is not sealed.\n");
    SecureZeroMemory(kdkNew, 32);
    if (!seekTo(ho, 0) || !writeAll(ho, &H, sizeof(H))) die(L"finalize header");
    FlushFileBuffers(ho);
    CloseHandle(ho);
    if (novss) { DWORD bl = 0; DeviceIoControl(hv, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bl, nullptr); }
    CloseHandle(hv);
    if (!novss) vssFinish(s);
    for (auto& sl : slots) { VirtualFree(sl.raw, 0, MEM_RELEASE); VirtualFree(sl.cmp, 0, MEM_RELEASE); }
    for (auto c : cctx) ZSTD_freeCCtx(c);
    if (ws) VirtualFree(ws, 0, MEM_RELEASE);
    VirtualFree(encBuf, 0, MEM_RELEASE);
    std::wstring parentTime = inc ? fmtTime(parent.H.createdFileTime) : L"";
    parent.close();     // close the parent before any rotation touches it
    if (sameAsParent) {
        DeleteFileW(tmpPath.c_str());
        pr(L"\n%ls: no changes, skipped (all %llu used chunks match the snapshot of %ls).\n", letter.c_str(), (unsigned long long)usedCount, parentTime.c_str());
        appendLog(L"snapshot.log", nowText() + L"  " + letter + L"  no changes, skipped (chunk fingerprints)");
        return 0;
    }
    if (!MoveFileExW(tmpPath.c_str(), outPath.c_str(), MOVEFILE_REPLACE_EXISTING)) die(L"rename image");
    if (wasRestored) { DeleteFileW(restoredFlag(dir, H.volumeSerial).c_str()); DeleteFileW(restoredFlag(pdDir(), H.volumeSerial).c_str()); }
    double sec = (GetTickCount() - t0) / 1000.0;
    pr(L"\nDone: %ls  (%ls, %.1f%% of used data, %.0f s)%ls\n", outPath.c_str(), gb(bytesOut).c_str(),
            usedCount ? bytesOut * 100.0 / (usedCount * (double)CHUNK) : 0.0, sec, inc ? L"  [incremental]" : L"");
    if (inc) pr(L"  %llu of %llu chunks unchanged since the parent (not stored again).\n", (unsigned long long)inherited, (unsigned long long)usedCount);
    tmRecord(L"snapshot", letter, tmStart, tmEnd, tmMs, L"read", readTotal, L"on disk", bytesOut, outPath, L"");   // feature timing

    // retention policy when no --keep was given: GFS (7 daily / 4 weekly / 12 monthly by default)
    if (SKF_GFS && keep < 0 && lower(setting(L"retention", L"gfs")) == L"gfs") {
        int d = 7, w = 4, m = 12;
        swscanf(setting(L"gfs", L"7,4,12").c_str(), L"%d,%d,%d", &d, &w, &m);
        pruneGfs(dir, H.volumeSerial, d, w, m, false);
    } else if (keep < 0) {
        int k = _wtoi(setting(L"keep", L"0").c_str());
        if (k > 0) {
            std::vector<ImgEntry> mine;
            for (auto& e : listImages(dir)) if (e.h.volumeSerial == H.volumeSerial && !(e.h.attrFlags & HF_LOCKED)) mine.push_back(e);
            for (size_t i = 0; i + (size_t)k < mine.size(); ++i) deleteSnapshot(mine[i].path, true);
        }
    }
    if (SKF_MOVE) checkStoreSpace(dir, g_opt.notify || lower(setting(L"notify", L"on")) == L"on", false);
    return 0;
}

// ---------------------------------------------------------------- read/verify/restore core
static std::wstring pickImage(const std::vector<std::wstring>& dirs, const std::wstring& sel) {
    if (sel.find(L'\\') != std::wstring::npos || sel.find(L'.') != std::wstring::npos) { g_auditObj = sel; return sel; }
    auto imgs = listImages(dirs);
    int n = _wtoi(sel.c_str());
    if (n < 1 || n > (int)imgs.size()) { epr(L"ERROR: no snapshot number %ls (see 'snapkit list').\n", sel.c_str()); ExitProcess(6); }
    g_auditObj = imgs[n - 1].path;
    return imgs[n - 1].path;
}
// verify (hTarget == INVALID) or restore a snapshot together with the parents it is based on.
// Every chunk is decoded and checked (CRC / GCM tag, and for 0.5b images the XXH64 + CRC fingerprint of the chunk map).
// 0.5c delta restore (hTarget given, delta on): each chunk of the target is read first; when its XXH64 + CRC32 fingerprint
// equals the snapshot's chunk map entry (0.5b+ images) or its bytes equal the decoded chunk (older images), it is skipped.
// Only differing chunks are written, so the result is the same as writing every chunk. --full writes every chunk.
static uint64_t g_restWritten = 0, g_restTotal = 0, g_restBytes = 0, g_restData = 0;   // g_restData: feature timing, drive data restored (written + already identical)
static int g_procSeal = SS_LEGACY;   // sec fix 5: seal state of the snapshot processImage opened last (worst of its chain)
static bool processImage(const std::wstring& path, HANDLE hTarget, SkHeader* outH, bool delta = false, int mode = AM_STRICT) {
    Chain c; std::wstring err;
    g_procSeal = SS_LEGACY;
    if (!buildChain(path, c, err, mode)) { epr(L"ERROR: %ls\n", err.c_str()); return false; }
    g_procSeal = SS_OK; for (auto& im : c.imgs) if (im->seal != SS_OK) g_procSeal = im->seal;
    if (outH) *outH = c.H();
    if (c.imgs.size() > 1) pr(L"  incremental: uses %zu older snapshot(s) of the chain\n", c.imgs.size() - 1);
    const SkHeader& H = c.H();
    std::vector<uint8_t> payload(H.chunkSize + MAX_STORED_EXTRA);
    uint8_t* raw = (uint8_t*)bigAlloc(H.chunkSize);
    uint64_t total = 0, done = 0, lastPct = 0;
    for (auto s : c.src) if (s >= 0) ++total;
    // 0.6: percent printed on every change (the boot restore screen shows it with the time left)
    auto tick = [&]() { uint64_t p = ++done * 100 / (total ? total : 1); if (p != lastPct) { lastPct = p; pr(L"\r  %3llu%%   ", (unsigned long long)p); } };
    bool ok = true;
    uint8_t* cur = (delta && hTarget != INVALID_HANDLE_VALUE) ? (uint8_t*)bigAlloc(H.chunkSize) : nullptr;
    g_restWritten = g_restTotal = g_restBytes = g_restData = 0;
    for (size_t i = 0; i < c.src.size() && ok; ++i) {
        if (c.src[i] < 0) continue;
        uint32_t rs = 0;
        bool haveCur = false; uint32_t clen = 0;
        if (cur) {
            ++g_restTotal;
            uint64_t at = (uint64_t)i * H.chunkSize;
            clen = (uint32_t)std::min<uint64_t>(H.chunkSize, H.volumeBytes > at ? H.volumeBytes - at : 0);
            haveCur = clen && seekTo(hTarget, at) && readAll(hTarget, cur, clen);
            if (haveCur && !c.map.empty() && xxh64(cur, clen) == c.map[i].hash && pCrc(0, cur, clen) == c.map[i].crc) {
                g_restData += clen;
                tick();
                continue;                                     // same content already on the target
            }
        }
        if (const wchar_t* e = chainChunk(c, i, payload, raw, rs)) {
            epr(L"ERROR: %ls at chunk %llu (%ls)\n", e, (unsigned long long)i, nameOf(c.imgs[(size_t)c.src[i]]->path).c_str()); ok = false; break;
        }
        if (hTarget != INVALID_HANDLE_VALUE) {
            g_restData += rs;
            bool same = cur && haveCur && c.map.empty() && rs == clen && memcmp(cur, raw, rs) == 0;
            if (!same) {
                if (!seekTo(hTarget, (uint64_t)i * H.chunkSize) || !writeAll(hTarget, raw, rs)) die(L"write to target volume");
                ++g_restWritten; g_restBytes += rs;
            }
        }
        tick();
    }
    if (ok) pr(L"\r  100%%   \n");
    if (cur) VirtualFree(cur, 0, MEM_RELEASE);
    VirtualFree(raw, 0, MEM_RELEASE);
    return ok;
}

static uint64_t volSerialOf(const std::wstring& guidPath) {
    HANDLE h = CreateFileW(rawVolumePath(guidPath).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    NTFS_VOLUME_DATA_BUFFER d; DWORD br = 0; uint64_t s = 0;
    if (DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &d, sizeof(d), &br, nullptr)) s = (uint64_t)d.VolumeSerialNumber.QuadPart;
    CloseHandle(h);
    return s;
}

static int cmdRestore(const std::wstring& storeOpt, const std::wstring& sel, const std::wstring& targetOpt, bool yes) {
    licGuard(L"restore");    // 0.7: second licence check inside the restore code itself
    if (int rc = requirePassword(L"restore")) return rc;
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    {   std::wstring why; int hr = skReadHdr(img, H, why);     // sec fix 6 (H6): checked before any field is printed or used
        if (hr == 2) die(L"open image");
        if (hr) { epr(L"ERROR: %ls\nNothing was written.\n", why.c_str()); g_lastErr = hr; return hr; } }

    std::wstring target;
    if (targetOpt.empty() || _wcsicmp(targetOpt.c_str(), L"auto") == 0) {
        for (auto& v : enumVolumes()) if (_wcsicmp(v.fs.c_str(), L"NTFS") == 0 && volSerialOf(v.guidPath) == H.volumeSerial) { target = v.guidPath; break; }
        if (target.empty()) { epr(L"ERROR: original volume not found automatically. Pass --target <letter> (see 'snapkit volumes').\n"); return 7; }
    } else target = targetOpt;

    std::wstring raw = rawVolumePath(target);
    pr(L"Snapshot : %ls  (%ls, taken %ls%ls)\nTarget   : %ls\n", img.c_str(), H.sourceLetter, fmtTime(H.createdFileTime).c_str(),
       isIncremental(H) ? L", incremental" : L"", raw.c_str());
    if (!yes) {
        pr(L"ALL DATA ON THE TARGET WILL BE REPLACED. Type YES to continue: ");
        wchar_t ans[16] = {0}; fgetws(ans, 16, stdin);
        if (wcsncmp(ans, L"YES", 3) != 0) { pr(L"Cancelled.\n"); return 1; }
    }
    const uint64_t tmStart = tmNowFt(); const ULONGLONG tmTick0 = GetTickCount64();   // feature timing: check + write (not the questions)
    if (!processImage(img, INVALID_HANDLE_VALUE, nullptr)) { epr(L"Image check failed, nothing was written.\n"); return g_lastErr ? g_lastErr : 8; }

    // Keep list: current files that must survive the restore
    std::wstring root = target;
    if (root.rfind(L"\\\\?\\Volume", 0) == 0) { if (root.back() == L'\\') root.pop_back(); }
    else root = normLetter(target);
    KeepSet ks;
    if (SKF_EXCLUDE) { if (int rc = keepSave(root, H.sourceLetter, dirOf(img), ks)) return rc; }

    HANDLE ht = CreateFileW(raw.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (ht == INVALID_HANDLE_VALUE) die(L"open target volume");
    GET_LENGTH_INFORMATION gli; DWORD br = 0;
    if (DeviceIoControl(ht, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gli, sizeof(gli), &br, nullptr) && (uint64_t)gli.Length.QuadPart < H.volumeBytes) {
        epr(L"ERROR: target is smaller than the snapshot (%ls < %ls).\n", gb(gli.Length.QuadPart).c_str(), gb(H.volumeBytes).c_str()); return 9;
    }
    if (!DeviceIoControl(ht, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr))
        die(L"cannot lock target volume (it is in use - restore C: from the boot menu, not from running Windows)");
    DeviceIoControl(ht, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
    DeviceIoControl(ht, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &br, nullptr);
    bool delta = SKF_DELTA && !g_opt.full;
    pr(delta ? L"Restoring (fast: only chunks that differ are written; --full writes all) ...\n" : L"Restoring (writing every chunk) ...\n");
    bool ok = processImage(img, ht, nullptr, delta);
    if (ok && SKF_DELTA) {
        if (!delta) { g_restTotal = g_restWritten; }
        pr(L"%llu of %llu chunks written (%ls)%ls\n", (unsigned long long)g_restWritten, (unsigned long long)g_restTotal, gb(g_restBytes).c_str(),
           delta ? L", the rest were already identical" : L", full write");
    }
    FlushFileBuffers(ht);
    DeviceIoControl(ht, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
    CloseHandle(ht);
    if (ok && SKF_EXCLUDE) keepRestore(root, ks);
    {   // the drive went back in time: the next scheduled snapshot must not be skipped on the change journal's word
        HANDLE hf = CreateFileW(restoredFlag(dirOf(img), H.volumeSerial).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        CreateDirectoryW(pdDir().c_str(), nullptr);
        hf = CreateFileW(restoredFlag(pdDir(), H.volumeSerial).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }
    if (ok) {   // feature timing: Time line + timing.log (ProgramData and the store: the boot restore's ProgramData is lost at restart)
        uint64_t ms = GetTickCount64() - tmTick0;
        tmRecord(secInPE() ? L"restore (boot)" : L"restore (windows)", H.sourceLetter, tmStart, tmNowFt(), ms, L"restored", g_restData,
                 L"written", g_restBytes, img, dirOf(img));
    }
    pr(ok ? L"Restore finished. Reboot now.\n" : L"RESTORE FAILED - volume may be inconsistent; try again or pick another snapshot.\n");
    return ok ? 0 : 10;
}

// ---------------------------------------------------------------- list / verify / delete (merge) / prune
static std::wstring kindOf(const SkHeader& h) {
    if (h.version != SK_VERSION3) return L"full*";      // 0.4 / 0.5a image (LZNT1)
    return isIncremental(h) ? L"inc" : L"full";
}
static int cmdList(const std::wstring& storeOpt) {
    auto dirs = readStores(storeOpt);
    auto imgs = listImages(dirs);
    std::map<std::string, size_t> byId;
    for (size_t i = 0; i < imgs.size(); ++i) if (imgs[i].h.version == SK_VERSION3) byId[std::string((const char*)imgs[i].h.snapId, 16)] = i + 1;
    auto parentNo = [&](const SkHeader& h) -> size_t {
        if (!isIncremental(h)) return 0;
        auto it = byId.find(std::string((const char*)h.parentId, 16)); return it == byId.end() ? 0 : it->second;
    };
    // sec fix 5: seal column, header only (ok / old / other / bad; "pw" = encrypted + sealed elsewhere: checked when it is opened)
    auto sealOfEntry = [](const SkHeader& h) -> std::wstring {
        int s = sealCheckPc(h);
        if (s == SS_FOREIGN && (h.attrFlags & HF_ENCRYPTED) && !isZero(sealGet(h).macDk, 32)) return L"pw";
        return sealWord(s);
    };
    if (g_opt.tsv) {      // machine readable (GUI): # date drive storedBytes label locked encrypted complete path kind parent# compression depth origin seal
        for (size_t i = 0; i < imgs.size(); ++i) {
            auto& h = imgs[i].h;
            std::wstring comp = h.version == SK_VERSION3 ? L"zstd-" + std::to_wstring(h.compLevel) : L"lznt1";
            pr(L"%zu\t%ls\t%ls\t%llu\t%ls\t%d\t%d\t%d\t%ls\t%ls\t%zu\t%ls\t%u\t%ls\t%ls\n", i + 1, fmtTime(h.createdFileTime).c_str(), h.sourceLetter,
               (unsigned long long)h.storedBytes, h.description, (h.attrFlags & HF_LOCKED) ? 1 : 0, (h.attrFlags & HF_ENCRYPTED) ? 1 : 0,
               h.complete ? 1 : 0, imgs[i].path.c_str(), kindOf(h).c_str(), parentNo(h), comp.c_str(), h.chainDepth, originName(h.origin),
               sealOfEntry(h).c_str());
        }
        return 0;
    }
    if (imgs.empty()) { pr(L"No snapshots found (%zu store(s) checked).\n", dirs.size()); return 0; }
    pr(L" #  Date              Drive  Size        Type      Label\n");
    for (size_t i = 0; i < imgs.size(); ++i) {
        auto& h = imgs[i].h;
        std::wstring type = kindOf(h);
        if (isIncremental(h)) { size_t p = parentNo(h); type = p ? L"inc<" + std::to_wstring(p) : L"inc<?"; }
        std::wstring sl = sealOfEntry(h);
        const wchar_t* st = sl == L"old" ? L"  [NOT SEALED: older format]" : sl == L"other" ? L"  [NOT SEALED: other PC]" :
                            sl == L"bad" ? L"  [CHANGED OUTSIDE SNAPKIT - do not use]" : L"";
        pr(L"%2zu  %ls  %-5ls  %-10ls  %-8ls  %ls%ls%ls%ls%ls\n", i + 1, fmtTime(h.createdFileTime).c_str(), h.sourceLetter,
                gb(h.storedBytes).c_str(), type.c_str(), h.description, (h.attrFlags & HF_LOCKED) ? L"  [LOCKED]" : L"",
                (h.attrFlags & HF_ENCRYPTED) ? L"  [ENCRYPTED]" : L"", h.complete ? L"" : L"  [INCOMPLETE]", st);
    }
    return 0;
}
static int cmdVerify(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    pr(L"Verifying %ls\n", img.c_str());
    bool ok = processImage(img, INVALID_HANDLE_VALUE, nullptr);
    if (ok) pr(L"Seal: %ls\n", g_procSeal == SS_OK ? L"ok (sealed, not changed since it was made)" :
                                g_procSeal == SS_FOREIGN ? L"NOT sealed by this PC (other PC) - content readable, used because you confirmed it" :
                                L"NOT sealed (older format) - content readable, used because you confirmed it");
    pr(ok ? L"OK\n" : L"FAILED\n");
    return ok ? 0 : (g_lastErr ? g_lastErr : 8);
}
// sane (optional): set to whether the header passed the sec fix 6 bounds check; text fields are always terminated
static bool imageHeader(const std::wstring& img, SkHeader& H, bool* sane = nullptr) {
    HANDLE hi = CreateFileW(img.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hi == INVALID_HANDLE_VALUE) return false;
    bool ok = readAll(hi, &H, sizeof(H)) && memcmp(H.magic, SK_MAGIC, 8) == 0;
    if (ok) { std::wstring why; bool s = skHdrCheck(H, skFileSize(hi), why); if (sane) *sane = s; H.sourceLetter[7] = 0; H.sourceLabel[63] = 0; H.description[127] = 0; }
    CloseHandle(hi);
    return ok;
}
static bool copyBytes(HANDLE from, uint64_t off, uint64_t n, HANDLE to, std::vector<uint8_t>& buf) {
    if (!seekTo(from, off)) return false;
    if (buf.size() < (1u << 20)) buf.resize(1u << 20);
    while (n) { DWORD t = (DWORD)std::min<uint64_t>(n, buf.size()); if (!readAll(from, buf.data(), t) || !writeAll(to, buf.data(), t)) return false; n -= t; }
    return true;
}
// Deleting a parent: the chunks its child still needs are copied into the child (re-encrypted with the child's key when
// needed), and the child then points to the parent's own parent. So children never break. 0 ok, 25 blocked.
static int mergeIntoChild(const std::wstring& parentPath, const std::wstring& childPath, bool verbose) {
    Img P, C; std::wstring err;
    // sec fix 5: opened LENIENT (old / other-PC images still merge; a changed image refuses). The result is sealed for this PC
    // only when both were trusted; otherwise it is written without a seal (it was not provable before either).
    if (!openImg(parentPath, P, err, true, true, AM_LENIENT) || !openImg(childPath, C, err, true, true, AM_LENIENT)) { epr(L"ERROR: cannot merge: %ls\n", err.c_str()); return 25; }
    if (P.H.chunkSize != C.H.chunkSize || P.H.totalChunks != C.H.totalChunks || P.H.volumeBytes != C.H.volumeBytes) {   // sec fix 6
        epr(L"ERROR: cannot merge: %ls and %ls are not of the same drive size.\n", nameOf(parentPath).c_str(), nameOf(childPath).c_str()); return 25;
    }
    const bool reseal = C.trusted() && P.trusted();
    std::vector<SealEnt> tab;
    std::vector<MapEnt> cmap;
    if (!loadMap(C, cmap, err)) { epr(L"ERROR: cannot merge: %ls\n", err.c_str()); return 25; }
    std::vector<uint8_t> inC((size_t)C.H.totalChunks, 0);
    for (auto& r : C.recs) inC[(size_t)r.first] = 1;
    std::vector<std::pair<uint64_t, uint64_t>> need;     // parent records the child needs
    std::map<uint64_t, uint64_t> last;      // chunk index -> position of the record in P.recs
    for (size_t q = 0; q < P.recs.size(); ++q) { auto& r = P.recs[q]; if (r.first < C.H.totalChunks && !inC[(size_t)r.first] && (cmap[(size_t)r.first].flags & ME_USED)) last[r.first] = q; }
    uint64_t extra = 0;
    std::vector<uint8_t> payload(P.H.chunkSize + MAX_STORED_EXTRA), raw(P.H.chunkSize), cmp(ZSTD_compressBound(P.H.chunkSize) + 64);
    for (auto& kv : last) {
        SkRecord r; if (!seekTo(P.h, P.recs[(size_t)kv.second].second) || !readAll(P.h, &r, sizeof(r))) { epr(L"ERROR: cannot merge: parent unreadable\n"); return 25; }
        need.push_back(kv); extra += sizeof(r) + r.storedSize + 16 + sizeof(SealEnt);
    }
    LARGE_INTEGER csz; GetFileSizeEx(C.h, &csz);
    uint64_t want = (uint64_t)csz.QuadPart + extra + (16ull << 20);
    if (freeBytesOf(dirOf(childPath)) < want) {
        epr(L"BLOCKED: deleting %ls needs %ls free to merge it into the newer snapshot %ls (only %ls free). Move the store or delete newer snapshots first.\n",
            nameOf(parentPath).c_str(), gb(want).c_str(), nameOf(childPath).c_str(), gb(freeBytesOf(dirOf(childPath))).c_str());
        return 25;
    }
    std::wstring tmp = childPath + L".merge";
    HANDLE ho = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (ho == INVALID_HANDLE_VALUE) { epr(L"ERROR: cannot create %ls\n", tmp.c_str()); return 25; }
    SkHeader H = C.H; H.complete = 0; memset(H.seal, 0, sizeof(H.seal));
    bool ok = writeAll(ho, &H, sizeof(H));
    uint64_t pos = sizeof(H); std::vector<uint8_t> buf;
    for (size_t q = 0; q < C.recs.size() && ok; ++q) {   // the child's own records, unchanged (checked against its seal)
        SkRecord rr;
        if (!readRec(C, C.recs[q].second, rr, payload) || recVerify(C, q, rr, payload.data())) { ok = false; break; }
        if (reseal) { SealEnt e; e.index = rr.index; e.offset = pos; if (!C.dig.empty()) memcpy(e.dig, &C.dig[q * 32], 32); else recDigest(rr, payload.data(), nullptr, e.dig); tab.push_back(e); }
        ok = writeAll(ho, &rr, sizeof(rr)) && (!rr.storedSize || (rr.flags & F_ZERO) || writeAll(ho, payload.data(), rr.storedSize));
        pos += sizeof(rr) + ((rr.flags & F_ZERO) ? 0 : rr.storedSize);
    }
    for (auto& kv : need) {
        if (!ok) break;
        SkRecord r;
        size_t pq = (size_t)kv.second;
        if (!readRec(P, P.recs[pq].second, r, payload) || recVerify(P, pq, r, payload.data())) { ok = false; break; }
        if (!(r.flags & F_ZERO) && (P.enc || C.enc)) {
            if (P.enc && C.enc) {                  // decrypt with the parent's key, encrypt with the child's key
                uint32_t len = r.storedSize - 16; uint8_t n[12], aad[16];
                chunkNonce(P.H, r.index, n); chunkAad(r, aad);
                if (!P.gcm->decrypt(n, aad, 16, payload.data(), len, payload.data() + len)) { ok = false; break; }
                chunkNonce(C.H, r.index, n);
                if (!C.gcm->encrypt(n, aad, 16, payload.data(), len, payload.data() + len)) { ok = false; break; }
            } else {                               // encryption differs: decode and encode again
                if (decodeChunk(P.H, P.gcm.get(), r, payload.data(), raw.data())) { ok = false; break; }
                SkRecord nr; nr.index = r.index; nr.rawSize = r.rawSize; nr.crc = pCrc(0, raw.data(), r.rawSize); nr.flags = 0;
                size_t cl = ZSTD_compress(cmp.data(), cmp.size(), raw.data(), r.rawSize, C.H.compLevel ? C.H.compLevel : 3);
                if (!ZSTD_isError(cl) && cl < r.rawSize) { nr.flags = F_ZSTD; memcpy(payload.data(), cmp.data(), cl); nr.storedSize = (uint32_t)cl; }
                else { memcpy(payload.data(), raw.data(), r.rawSize); nr.storedSize = r.rawSize; }
                if (C.enc) {
                    nr.flags |= F_ENC; nr.crc = 0; uint8_t n[12], aad[16]; chunkNonce(C.H, nr.index, n); chunkAad(nr, aad);
                    if (!C.gcm->encrypt(n, aad, 16, payload.data(), nr.storedSize, payload.data() + nr.storedSize)) { ok = false; break; }
                    nr.storedSize += 16;
                }
                r = nr;
            }
        }
        if (reseal) { SealEnt e; e.index = r.index; e.offset = pos; recDigest(r, payload.data(), nullptr, e.dig); tab.push_back(e); }
        ok = writeAll(ho, &r, sizeof(r)) && (!r.storedSize || (r.flags & F_ZERO) || writeAll(ho, payload.data(), r.storedSize));
        pos += sizeof(r) + ((r.flags & F_ZERO) ? 0 : r.storedSize);
    }
    if (ok) {                                     // the child's chunk map, unchanged
        H.mapOffset = pos;
        ok = copyBytes(C.h, C.H.mapOffset, C.H.mapStored, ho, buf);
        pos += C.H.mapStored;
    }
    SkSeal sl{};
    if (ok && reseal) {                           // sec fix 5: new record table (file order = offsets ascending)
        std::sort(tab.begin(), tab.end(), [](const SealEnt& a, const SealEnt& b) { return a.offset < b.offset; });
        sl = sealGet(C.H); sl.tabOffset = pos; sl.tabCount = tab.size();
        ok = sealWriteTable(ho, tab, sl.tabHash);
        pos += tab.size() * sizeof(SealEnt);
    }
    if (ok) {
        H.storedChunks = C.recs.size() + need.size(); H.storedBytes = pos;
        memcpy(H.parentId, P.H.parentId, 16); H.parentTime = P.H.parentTime; H.chainDepth = P.H.chainDepth;
        H.inheritedChunks = H.inheritedChunks > need.size() ? H.inheritedChunks - need.size() : 0;
        if (isZero(H.parentId, 16)) H.inheritedChunks = 0;
        H.complete = 1;
        if (reseal) { sealPut(H, sl); sealMacs(H, C.haveKdk ? C.kdk : nullptr); }   // the map hash stays (map copied unchanged)
        else if (sealPresent(C.H) || sealPresent(P.H)) pr(L"note: %ls is written without a seal (it or the deleted snapshot was not sealed by this PC).\n", nameOf(childPath).c_str());
        ok = seekTo(ho, 0) && writeAll(ho, &H, sizeof(H)) && FlushFileBuffers(ho);
    }
    CloseHandle(ho);
    P.close(); C.close();
    if (!ok) { DeleteFileW(tmp.c_str()); epr(L"ERROR: merge into %ls failed (disk full or damaged parent) - nothing deleted.\n", nameOf(childPath).c_str()); return 25; }
    DWORD ca = GetFileAttributesW(childPath.c_str());
    if (ca != INVALID_FILE_ATTRIBUTES && (ca & FILE_ATTRIBUTE_READONLY)) SetFileAttributesW(childPath.c_str(), ca & ~FILE_ATTRIBUTE_READONLY);
    if (!MoveFileExW(tmp.c_str(), childPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        if (ca != INVALID_FILE_ATTRIBUTES) SetFileAttributesW(childPath.c_str(), ca);
        DeleteFileW(tmp.c_str()); epr(L"ERROR: cannot replace %ls\n", childPath.c_str()); return 25;
    }
    if (ca != INVALID_FILE_ATTRIBUTES && (ca & FILE_ATTRIBUTE_READONLY)) SetFileAttributesW(childPath.c_str(), ca);
    if (verbose) pr(L"Merged %zu chunk(s) of %ls into %ls (it no longer needs the deleted snapshot).\n", need.size(), nameOf(parentPath).c_str(), nameOf(childPath).c_str());
    return 0;
}
static int deleteSnapshot(const std::wstring& path, bool verbose) {
    SkHeader H; bool sane = false;
    if (!imageHeader(path, H, &sane)) { epr(L"ERROR: cannot read %ls\n", path.c_str()); return 2; }
    if (H.attrFlags & HF_LOCKED) { epr(L"ERROR: %ls is locked.\n", path.c_str()); return 21; }
    // sec fix 6: a damaged / crafted file holds no usable data, so nothing is merged out of it - it is just removed
    if (!sane && verbose) pr(L"note: %ls is damaged or crafted - deleted without merging.\n", nameOf(path).c_str());
    if (sane && H.version == SK_VERSION3) {
        std::vector<std::wstring> kids, dirs{dirOf(path)};          // its own folder first (it may be a plain folder, not a marked store)
        std::set<std::string> seen;                                  // the same file reachable by two paths is merged once
        auto fileKey = [](const std::wstring& f) {
            HANDLE h = CreateFileW(f.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
            BY_HANDLE_FILE_INFORMATION fi{}; bool ok = h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &fi);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            if (!ok) return toUtf8(lower(f));
            char b[64]; snprintf(b, sizeof(b), "%08lx-%08lx%08lx", fi.dwVolumeSerialNumber, fi.nFileIndexHigh, fi.nFileIndexLow); return std::string(b);
        };
        for (auto& d : allStores()) dirs.push_back(d);
        for (auto& d : dirs) for (auto& e : listImages(d))
            if (e.h.version == SK_VERSION3 && memcmp(e.h.parentId, H.snapId, 16) == 0 && memcmp(e.h.snapId, H.snapId, 16) != 0 &&
                seen.insert(fileKey(e.path)).second) kids.push_back(e.path);
        for (auto& k : kids) if (int rc = mergeIntoChild(path, k, verbose)) return rc;
    }
    if (!DeleteFileW(path.c_str())) { epr(L"ERROR: cannot delete %ls (error %lu)\n", path.c_str(), GetLastError()); return 2; }
    if (g_auditAction != L"delete") auditWrite(L"delete", L"ok", L"automatic (retention / rotation)  [" + nameOf(path) + L"]");
    return 0;
}
static int cmdDelete(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    if (imageHeader(img, H) && (H.attrFlags & HF_LOCKED)) {
        epr(L"ERROR: snapshot %ls is locked. Run 'snapkit unlock %ls' first.\n", sel.c_str(), sel.c_str()); return 21;
    }
    if (int rc = requirePassword(L"delete")) return rc;
    int rc = deleteSnapshot(img, true);
    if (rc == 0) pr(L"Deleted %ls\n", img.c_str());
    return rc;
}

// ---- GFS retention: newest per day for D days, per ISO week for W weeks, per month for M months (+ newest + locked)
static uint64_t localFt(uint64_t ft) { FILETIME a, b; a.dwLowDateTime = (DWORD)ft; a.dwHighDateTime = (DWORD)(ft >> 32); FileTimeToLocalFileTime(&a, &b); return ((uint64_t)b.dwHighDateTime << 32) | b.dwLowDateTime; }
static const uint64_t FT_DAY = 864000000000ull;
static void ymd(uint64_t ft, int& y, int& m, int& d, int& dow) {     // dow: 1 = Monday .. 7 = Sunday
    FILETIME f; f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32); SYSTEMTIME s; FileTimeToSystemTime(&f, &s);
    y = s.wYear; m = s.wMonth; d = s.wDay; dow = s.wDayOfWeek == 0 ? 7 : s.wDayOfWeek;
}
static int isoWeekKey(uint64_t ft) {
    int y, m, d, dow; ymd(ft, y, m, d, dow);
    uint64_t thu = ft - (uint64_t)(dow - 1) * FT_DAY + 3 * FT_DAY;      // Thursday of the same ISO week
    int ty, tm, td, tdow; ymd(thu, ty, tm, td, tdow);
    static const int cum[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    int yday = cum[tm - 1] + td + ((tm > 2 && ((ty % 4 == 0 && ty % 100 != 0) || ty % 400 == 0)) ? 1 : 0);
    return ty * 100 + (yday - 1) / 7 + 1;
}
// GFS exemption (0.5b follow-up): manual and pre-install snapshots are not thinned by the one-per-day rule while they are
// younger than GFS_EXEMPT_DAYS days; after that normal GFS applies. Scheduled / unknown-origin snapshots follow GFS as before.
static bool gfsExempt(uint32_t origin, uint64_t created, uint64_t now) {
    if (origin != SO_MANUAL && origin != SO_PREINSTALL) return false;
    return now < created || now - created < GFS_EXEMPT_DAYS * FT_DAY;     // a clock set back counts as young
}
// times = local FILETIMEs sorted newest first. true = keep
static std::vector<bool> gfsSelect(const std::vector<uint64_t>& times, const std::vector<bool>& locked, int D, int W, int M) {
    std::vector<bool> keep(times.size(), false);
    if (!times.empty()) keep[0] = true;
    for (size_t i = 0; i < times.size(); ++i) if (locked[i]) keep[i] = true;
    auto pass = [&](int limit, const std::function<int(uint64_t)>& key) {
        int n = 0, lastK = -1;
        for (size_t i = 0; i < times.size() && n < limit; ++i) {
            int k = key(times[i]);
            if (k != lastK) { keep[i] = true; ++n; lastK = k; }
        }
    };
    pass(D, [](uint64_t t) { int y, m, d, w; ymd(t, y, m, d, w); return y * 10000 + m * 100 + d; });
    pass(W, isoWeekKey);
    pass(M, [](uint64_t t) { int y, m, d, w; ymd(t, y, m, d, w); return y * 100 + m; });
    return keep;
}
static int pruneGfs(const std::wstring& dir, uint64_t serial, int D, int W, int M, bool dryRun) {
    std::vector<ImgEntry> v;
    for (auto& e : listImages(dir)) if (e.h.volumeSerial == serial && e.h.complete) v.push_back(e);
    std::sort(v.begin(), v.end(), [](const ImgEntry& a, const ImgEntry& b) { return a.h.createdFileTime > b.h.createdFileTime; });
    std::vector<uint64_t> t; std::vector<bool> lk;
    FILETIME nf; if (!testNow(nf)) GetSystemTimeAsFileTime(&nf);
    uint64_t now = ((uint64_t)nf.dwHighDateTime << 32) | nf.dwLowDateTime;
    size_t exempt = 0;
    for (auto& e : v) {        // locked snapshots, and young manual / pre-install ones, are kept outside the GFS slots
        bool ex = gfsExempt(e.h.origin, e.h.createdFileTime, now); exempt += ex;
        t.push_back(localFt(e.h.createdFileTime)); lk.push_back((e.h.attrFlags & HF_LOCKED) != 0 || ex);
    }
    auto keep = gfsSelect(t, lk, D, W, M);
    if (exempt && dryRun) pr(L"GFS: %zu manual / pre-install snapshot(s) younger than %u days are kept.\n", exempt, GFS_EXEMPT_DAYS);
    int removed = 0, failed = 0;
    for (size_t i = 0; i < v.size(); ++i) {          // newest first: middle snapshots merge cheaply into their newer child
        if (keep[i]) continue;
        pr(L"GFS: %ls %ls  (%ls)\n", dryRun ? L"would remove" : L"removing", fmtTime(v[i].h.createdFileTime).c_str(), nameOf(v[i].path).c_str());
        if (!dryRun) { if (deleteSnapshot(v[i].path, false) == 0) ++removed; else ++failed; }
        else ++removed;
    }
    if (removed || failed || dryRun) pr(L"GFS retention (%d daily / %d weekly / %d monthly): %zu kept, %d %ls%ls\n", D, W, M,
        v.size() - removed - failed, removed, dryRun ? L"would be removed" : L"removed", failed ? L" (some could not be removed)" : L"");
    return failed ? 25 : 0;
}

// ---- alerts: %ProgramData%\SnapKit\alerts.log + a message box on the user's desktop (also from the SYSTEM task)
static void notifyUser(const std::wstring& text, bool popup) {
    SYSTEMTIME st; GetLocalTime(&st); wchar_t ts[40];
    swprintf(ts, 40, L"%04u-%02u-%02u %02u:%02u  ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    std::wstring pd = pdDir();
    if (!pd.empty()) {
        CreateDirectoryW(pd.c_str(), nullptr);
        HANDLE h = CreateFileW((pd + L"\\alerts.log").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) { std::string u = toUtf8(ts + text + L"\r\n"); DWORD w; WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(h); }
    }
    epr(L"ALERT: %ls\n", text.c_str());
    if (SKF_TELEGRAM) tgNotify(text);
    if (popup) {
        std::wstring title = L"SnapKit - Developed by Anis Ansari";
        DWORD resp = 0;
        WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTSGetActiveConsoleSessionId(), &title[0], (DWORD)(title.size() * 2),
                        (LPWSTR)text.c_str(), (DWORD)(text.size() * 2), MB_OK | MB_ICONWARNING, 0, &resp, FALSE);
    }
}
// 0 = enough space, 31 = low
static int checkStoreSpace(const std::wstring& dir, bool notify, bool print) {
    uint64_t total = totalBytesOf(dir), fr = freeBytesOf(dir);
    auto imgs = listImages(dir);
    uint64_t sum = 0, incSum = 0, incN = 0, lastFull = 0;
    for (auto it = imgs.rbegin(); it != imgs.rend(); ++it) {
        sum += it->h.storedBytes;
        if (isIncremental(it->h)) { if (incN < 3) { incSum += it->h.storedBytes; ++incN; } }
        else if (!lastFull) lastFull = it->h.storedBytes;
    }
    uint64_t need = incN ? std::max<uint64_t>(1ull << 30, 3 * incSum / incN) : std::max<uint64_t>(1ull << 30, lastFull * 7 / 10);
    bool low = total && (fr < need || fr < total / 10);
    if (g_opt.tsv && print) pr(L"%ls\t%llu\t%llu\t%llu\t%llu\t%zu\t%ls\n", dir.c_str(), (unsigned long long)total, (unsigned long long)fr,
                               (unsigned long long)need, (unsigned long long)sum, imgs.size(), low ? L"LOW" : L"OK");
    else if (print) pr(L"%ls  %ls  free %ls of %ls, %zu snapshot(s) %ls, next snapshot needs ~%ls\n", low ? L"LOW " : L"OK  ", dir.c_str(),
                       gb(fr).c_str(), gb(total).c_str(), imgs.size(), gb(sum).c_str(), gb(need).c_str());
    if (low) {
        notifyUser(L"Low space on the snapshot store " + dir + L": " + gb(fr) + L" free of " + gb(total) + L", the next snapshot needs about " + gb(need) +
                   L". Advice: 1) move the store to a bigger disk (snapkit store-move, or Stores > Move store in the app); "
                   L"2) delete old snapshots or turn on GFS retention (snapkit retention gfs); 3) use Max compression (snapkit config level max).", notify);
        return 31;
    }
    return 0;
}


// ---------------------------------------------------------------- sec fix 5 (H2): trust (seal for this PC) + trust-check
// Re-checks every chunk of a snapshot that has no seal (older format) or a seal from another PC, then seals it for this PC:
// old images get a record table appended after their last byte (SnapKit 0.3-0.7 never read past their own data) and the
// seal written into the header pad; other-PC images keep their table and get this PC's MAC. A changed (BAD) image is never
// sealed. Writes only into the snapshot file itself.
static bool sealImageFile(const std::wstring& path, std::wstring& err) {
    Img im;
    if (!openImg(path, im, err, true, true, AM_LENIENT)) return false;
    if (im.trusted()) return true;
    std::vector<MapEnt> map;
    bool hasMap = im.H.version == SK_VERSION3 && (im.H.mapFlags & MF_PRESENT);
    if (hasMap && !loadMap(im, map, err)) return false;
    std::vector<uint8_t> payload(im.H.chunkSize + MAX_STORED_EXTRA), raw(im.H.chunkSize);
    std::vector<SealEnt> tab; tab.reserve(im.recs.size());
    for (size_t q = 0; q < im.recs.size(); ++q) {      // full check first: every record decodes and matches the map
        SkRecord r;
        if (!readRec(im, im.recs[q].second, r, payload)) { err = L"cannot read a record"; return false; }
        if (const wchar_t* e = recVerify(im, q, r, payload.data())) { err = e; return false; }
        if (r.index != im.recs[q].first) { err = L"record index mismatch"; return false; }
        SealEnt e; e.index = r.index; e.offset = im.recs[q].second;
        if (!im.dig.empty()) memcpy(e.dig, &im.dig[q * 32], 32); else recDigest(r, payload.data(), nullptr, e.dig);
        if (const wchar_t* x = decodeChunk(im.H, im.gcm.get(), r, payload.data(), raw.data())) { err = x; return false; }
        if (!map.empty() && (xxh64(raw.data(), r.rawSize) != map[(size_t)r.index].hash || pCrc(0, raw.data(), r.rawSize) != map[(size_t)r.index].crc)) { err = L"fingerprint mismatch"; return false; }
        tab.push_back(e);
    }
    SkHeader H = im.H; SkSeal sl = sealGet(H);
    bool newTable = !sealPresent(H);
    if (newTable) {
        memset(&sl, 0, sizeof(sl));
        if (hasMap) {
            std::vector<uint8_t> st((size_t)im.H.mapStored);
            if (!seekTo(im.h, im.H.mapOffset) || (im.H.mapStored && !readAll(im.h, st.data(), (DWORD)st.size()))) { err = L"cannot read the chunk map"; return false; }
            skc::sha256(st.data(), st.size(), sl.mapHash);
        }
    }
    uint8_t kdk[32] = {0}; bool haveKdk = im.haveKdk; if (haveKdk) memcpy(kdk, im.kdk, 32);
    im.close();
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    bool ok = h != INVALID_HANDLE_VALUE;
    SkHeader cur;
    if (ok) ok = readAll(h, &cur, sizeof(cur)) && memcmp(&cur, &im.H, sizeof(cur)) == 0;     // unchanged since it was checked
    if (ok && newTable) {
        LARGE_INTEGER sz; ok = GetFileSizeEx(h, &sz) != 0;
        if (ok) { sl.tabOffset = (uint64_t)sz.QuadPart; sl.tabCount = tab.size(); LARGE_INTEGER z; z.QuadPart = sz.QuadPart; ok = SetFilePointerEx(h, z, nullptr, FILE_BEGIN) && sealWriteTable(h, tab, sl.tabHash); }
        if (ok) { ok = FlushFileBuffers(h) != 0; H.storedBytes = sl.tabOffset + tab.size() * sizeof(SealEnt); }
    }
    if (ok) {
        sealPut(H, sl);
        if (!sealMacs(H, haveKdk ? kdk : nullptr, true, !newTable)) { err = L"no seal key on this PC"; ok = false; }
    }
    if (ok) ok = seekTo(h, 0) && writeAll(h, &H, sizeof(H)) && FlushFileBuffers(h);
    else if (err.empty()) err = L"cannot write the seal (file in use or changed meanwhile)";
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) SetFileAttributesW(path.c_str(), attr);
    SecureZeroMemory(kdk, 32);
    if (!ok && err.empty()) err = L"cannot write the seal";
    return ok;
}
// the snapshot + every parent it is based on (incremental chain), newest first
static std::vector<std::wstring> chainPaths(const std::wstring& path) {
    std::vector<std::wstring> out{path}; SkHeader H;
    std::wstring cur = path;
    while (out.size() < 200) {
        HANDLE h = CreateFileW(cur.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) break;
        bool ok = readAll(h, &H, sizeof(H)) && memcmp(H.magic, SK_MAGIC, 8) == 0; CloseHandle(h);
        if (!ok || !isIncremental(H)) break;
        std::wstring p = findImageById(H.parentId, dirOf(cur));
        if (p.empty()) break;
        bool seen = false; for (auto& o : out) if (_wcsicmp(o.c_str(), p.c_str()) == 0) seen = true;
        if (seen) break;
        out.push_back(p); cur = p;
    }
    return out;
}
// snapkit trust <#|file|all> [--store ..] [--yes]
static int cmdTrust(const std::wstring& storeOpt, const std::wstring& sel, bool yes) {
    if (int rc = requirePassword(L"trusting snapshots")) return rc;
    std::vector<std::wstring> want;
    if (lower(sel) == L"all") { for (auto& e : listImages(readStores(storeOpt))) if (e.h.complete) want.push_back(e.path); }
    else for (auto& p : chainPaths(pickImage(readStores(storeOpt), sel))) want.push_back(p);
    std::vector<std::wstring> todo; int bad = 0, already = 0;
    std::set<std::wstring> seen;
    for (auto& p : want) {
        if (!seen.insert(lower(p)).second) continue;
        Img im; std::wstring err; g_lastErr = 0;
        if (!openImg(p, im, err, true, false, AM_LENIENT)) {
            if (g_lastErr == SK_RC_TAMPERED) { ++bad; epr(L"REFUSED: %ls\n", err.c_str()); continue; }
            epr(L"ERROR: %ls\n", err.c_str()); return g_lastErr ? g_lastErr : 8;
        }
        if (im.trusted()) { ++already; continue; }
        todo.push_back(p);
        pr(L"  %ls  (%ls)\n", nameOf(p).c_str(), im.seal == SS_FOREIGN ? L"sealed on another PC" : L"older format, no seal");
    }
    if (todo.empty()) {
        pr(bad ? L"Nothing was trusted.\n" : L"Nothing to do: %d snapshot(s) already sealed by this PC.\n", already);
        return bad ? SK_RC_TAMPERED : 0;
    }
    pr(L"%zu snapshot(s) above have no seal of this PC, so SnapKit cannot prove nobody changed them.\n"
       L"Trust them only if the disk was always in safe hands. Every chunk is checked again, then they are sealed for this PC.\n", todo.size());
    if (!yes) {
        std::wstring ans;
        if (!stdinIsConsole() || !readLineIn(L"Type YES to trust them: ", ans, false) || ans != L"YES") { epr(L"Not trusted (add --yes after checking).\n"); return SK_RC_UNSEALED; }
    }
    int done = 0, failed = 0;
    for (auto& p : todo) {
        std::wstring err; g_lastErr = 0;
        pr(L"Checking + sealing %ls ... ", nameOf(p).c_str());
        if (sealImageFile(p, err)) { ++done; pr(L"sealed\n"); auditWrite(L"trust", L"ok", L"sealed for this PC after the user confirmed  [" + nameOf(p) + L"]"); }
        else { ++failed; pr(L"\n"); epr(L"ERROR: %ls not sealed: %ls\n", nameOf(p).c_str(), err.c_str()); if (g_lastErr == SK_RC_TAMPERED) ++bad; }
    }
    pr(L"%d snapshot(s) sealed for this PC%ls.\n", done, failed ? L", some could not be sealed (see above)" : L"");
    return bad ? SK_RC_TAMPERED : failed ? 8 : 0;
}
// snapkit trust-check <#|file> : 0 = sealed (whole chain), 46 = not sealed by this PC (old / other PC), 47 = changed
static int cmdTrustCheck(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    Chain c; std::wstring err; g_lastErr = 0;
    if (!buildChain(img, c, err, AM_LENIENT)) { epr(L"ERROR: %ls\n", err.c_str()); pr(L"SEAL=%ls\n", g_lastErr == SK_RC_TAMPERED ? L"bad" : L"unknown"); return g_lastErr ? g_lastErr : 8; }
    int worst = SS_OK;
    for (auto& im : c.imgs) { if (im->seal == SS_LEGACY) worst = SS_LEGACY; else if (im->seal == SS_FOREIGN && worst == SS_OK) worst = SS_FOREIGN; }
    pr(L"SEAL=%ls\n", sealWord(worst));
    if (worst == SS_OK) { pr(L"Sealed by this PC (or checked with its encryption key) - not changed since it was made.\n"); return 0; }
    pr(L"NOT sealed by this PC (%ls). SnapKit cannot prove nobody changed it.\n", worst == SS_FOREIGN ? L"sealed on another PC" : L"older format");
    return SK_RC_UNSEALED;
}
static int cmdVolumes() {
    if (g_opt.tsv) {
        for (auto& v : enumVolumes())
            pr(L"%ls\t%ls\t%ls\t%llu\t%llu\t%ls\n", v.letter.c_str(), v.label.c_str(), v.fs.c_str(), (unsigned long long)v.size, (unsigned long long)v.freeBytes, v.guidPath.c_str());
        return 0;
    }
    pr(L"Letter  Label            FS     Size        Free        Volume\n");
    for (auto& v : enumVolumes())
        pr(L"%-6ls  %-15ls  %-5ls  %-10ls  %-10ls  %ls\n", v.letter.empty() ? L"-" : v.letter.c_str(), v.label.c_str(),
                v.fs.c_str(), gb(v.size).c_str(), gb(v.freeBytes).c_str(), v.guidPath.c_str());
    return 0;
}

// ---------------------------------------------------------------- stores, disks, rescue helpers
static void copyStoreSideFiles(const std::wstring& dir) {          // what WinPE needs next to the snapshots
    SkAuth au; if (loadAuth(au)) writeBytes(dir + L"\\auth.dat", &au, sizeof(au));
    if (fileExists(pdDir() + L"\\exclude.txt")) writeLines(dir + L"\\exclude.txt", readLines(pdDir() + L"\\exclude.txt"));
    authSyncDir(dir);                           // sec fix 3 (H3b): registered for this PC's restore system (store.sig)
}
static bool writeMarker(const std::wstring& dir) {
    secStoreMkdir(dir);
    secStoreAcl(dir, true, false);              // sec fix 1 (C2): store-init, nas-add, store-move
    const char txt[] = "SnapKit snapshot store. Do not delete this folder.\r\n";
    return writeBytes(dir + L"\\" + STORE_MARK, txt, sizeof(txt) - 1);
}
static int cmdStoreInit(const std::wstring& vol, bool makeDefault) {
    std::wstring letter = normLetter(vol), root = letter + L"\\";
    if (!fileExists(root)) { epr(L"ERROR: drive %ls not found.\n", letter.c_str()); return 4; }
    std::wstring fs = fsOf(root);
    if (_wcsnicmp(fs.c_str(), L"FAT", 3) == 0 || fs.empty()) {
        epr(L"ERROR: %ls is %ls. Snapshot files are bigger than 4 GB, so format it as NTFS (or exFAT) first.\n", letter.c_str(), fs.empty() ? L"unformatted" : fs.c_str());
        return 4;
    }
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    if (towupper(win[0]) == letter[0]) { epr(L"ERROR: %ls is the Windows drive. Use another drive for snapshots.\n", letter.c_str()); return 4; }
    std::wstring dir = root + STORE_DIR;
    if (!writeMarker(dir)) die(L"write store marker");
    if (g_opt.encrypt) {
        const char t[] = "New snapshots in this store are encrypted (AES-256-GCM).\r\n";
        writeBytes(dir + L"\\encrypt.on", t, sizeof(t) - 1);
        pr(L"Encryption ON for new snapshots in this store.\n");
    } else if (g_opt.noEncrypt) DeleteFileW((dir + L"\\encrypt.on").c_str());
    copyStoreSideFiles(dir);
    std::wstring vg = volumeOf(root);                       // store by volume GUID: survives a letter change (and a hidden partition)
    std::wstring target = (vg.empty() ? root : vg) + STORE_DIR;
    if (makeDefault) {
        if (!writeDefaultStore(target)) die(L"write config");
        pr(L"Default store for new snapshots: %ls\n", target.c_str());
    }
    if (!g_opt.forDrive.empty()) {                          // 0.5b: this store holds the snapshots of these drives (cross-store)
        auto m = loadStoreMap();
        std::wstring cur;
        for (wchar_t c : g_opt.forDrive + L",") { if (c == L',' || c == L' ') { if (!cur.empty()) { m[normLetter(cur)] = target; pr(L"Snapshots of %ls go to %ls\n", normLetter(cur).c_str(), target.c_str()); } cur.clear(); } else cur += c; }
        saveStoreMap(m);
    }
    pr(L"Store ready on %ls (%ls, %ls free).\n", letter.c_str(), fs.c_str(), gb(freeBytesOf(root)).c_str());
    return 0;
}
static int cmdStores() {
    std::wstring def = readDefaultStore();
    auto m = loadStoreMap();
    for (auto& d : allStores()) {
        std::wstring forDrives;
        for (auto& kv : m) if (_wcsicmp(kv.second.c_str(), d.c_str()) == 0) forDrives += L" " + kv.first;
        if (g_opt.tsv) { pr(L"%ls\t%llu\t%llu\t%zu\t%d\t%ls\t%ls\n", d.c_str(), (unsigned long long)freeBytesOf(d), (unsigned long long)totalBytesOf(d),
                            listImages(d).size(), _wcsicmp(def.c_str(), d.c_str()) == 0 ? 1 : 0, isUnc(d) ? L"NAS" : L"disk", trim(forDrives).c_str()); continue; }
        pr(L"%ls  free %ls  %zu snapshot(s)%ls%ls%ls%ls\n", d.c_str(), gb(freeBytesOf(d)).c_str(), listImages(d).size(),
                _wcsicmp(def.c_str(), d.c_str()) == 0 ? L"  [default]" : L"", isUnc(d) ? L"  [NAS]" : L"",
                forDrives.empty() ? L"" : L"  [for", forDrives.empty() ? L"" : (forDrives + L"]").c_str());
    }
    return 0;
}
static int cmdInfo(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    {   std::wstring why; int hr = skReadHdr(img, H, why);     // sec fix 6 (H6): text fields + sizes checked before printing
        if (hr == 2) die(L"open image");
        if (hr) { epr(L"ERROR: %ls\n", why.c_str()); return hr; } }
    // machine readable, for rescue.cmd:  for /f "tokens=1,* delims==" %a in ('snapkit info 3') do set SK_%a=%b
    // sec fix 21 (audit L8): every text value is made safe for cmd before printing: no line breaks / control characters and
    // none of " & | < > ^ % ! (a crafted volume label or path could otherwise add a line like TRUST_UNVERIFIED=1 in rescue.cmd)
    auto cmdSafe = [](std::wstring v) { for (auto& ch : v) if (ch < 32 || ch == 127 || wcschr(L"\"&|<>^%!", ch)) ch = L'_'; return v; };
    pr(L"FILE=%ls\nLETTER=%ls\nSIZE_MB=%llu\nLABEL=%ls\nDATE=%ls\n", cmdSafe(img).c_str(), cmdSafe(H.sourceLetter).c_str(),
            (unsigned long long)((H.volumeBytes + 1048575) / 1048576), cmdSafe(H.sourceLabel).c_str(), fmtTime(H.createdFileTime).c_str());
    std::wstring parent;
    if (isIncremental(H)) { parent = findImageById(H.parentId, dirOf(img)); if (parent.empty()) parent = L"MISSING (taken " + fmtTime(H.parentTime) + L")"; }
    pr(L"FORMAT=%u\nKIND=%ls\nPARENT=%ls\nDEPTH=%u\nCOMPRESSION=%ls\nLEVEL=%d\nSTORED_MB=%llu\nUSED_CHUNKS=%llu\nINHERITED_CHUNKS=%llu\nEXCLUDED_CHUNKS=%llu\nENCRYPTED=%d\nLOCKED=%d\nORIGIN=%ls\n",
       H.version, H.version != SK_VERSION3 ? L"full" : (isIncremental(H) ? L"incremental" : L"full"), cmdSafe(parent).c_str(), H.chainDepth,
       H.version == SK_VERSION3 ? L"zstd" : L"lznt1", H.compLevel, (unsigned long long)(H.storedBytes >> 20),
       (unsigned long long)H.usedChunks, (unsigned long long)H.inheritedChunks, (unsigned long long)H.excludedChunks,
       (H.attrFlags & HF_ENCRYPTED) ? 1 : 0, (H.attrFlags & HF_LOCKED) ? 1 : 0, originName(H.origin));
    pr(L"SEAL=%ls\n", sealWord(sealCheckPc(H)));     // sec fix 5: header check with this PC's key (encrypted other-PC: "other" until opened)
    return 0;
}

// sec fix 16 (M5): a password of 8+ characters can still be easy to guess: all one kind of character and short, the same
// character repeated, a run like 12345678 / abcdefgh, or a well-known word. Only a hint - the length rule is the gate.
static bool skPwWeak(const std::wstring& pw) {
    std::wstring l = lower(pw);
    static const wchar_t* common[] = { L"password", L"12345678", L"123456789", L"1234567890", L"qwertyui", L"qwerty123", L"iloveyou", L"admin123", L"11111111", L"00000000", L"abc12345", L"passw0rd" };
    for (auto* c : common) if (l.find(c) != std::wstring::npos && l.size() <= wcslen(c) + 3) return true;
    bool same = true, run = true;
    for (size_t i = 1; i < l.size(); ++i) { if (l[i] != l[0]) same = false; if (l[i] != l[i - 1] + 1 && l[i] != l[i - 1] - 1) run = false; }
    if (same || run) return true;
    int kinds = 0; bool lo = false, up = false, di = false, ot = false;
    for (wchar_t c : pw) { if (iswlower(c)) lo = true; else if (iswupper(c)) up = true; else if (iswdigit(c)) di = true; else ot = true; }
    kinds = lo + up + di + ot;
    return pw.size() < 12 && kinds <= 1;
}

// sec fix 17 (audit M6): a vendor reset code could be replayed by writing an old reset.req back. Now the 8-byte nonce
// inside the request code (the part the vendor signs) is hash("SKRESET2" | install id | salt | verifier | rounds |
// change counter | day | r), where r is a random secret kept only in reset.req next to the request. reset-apply
// recomputes it from the CURRENT password file: after any password change (set / clear / reset - each also bumps the
// counter kept in auth.dat) an old code no longer matches. The day is inside the hash too, so a request is valid for 7
// days only, and the hashes of used requests are kept (reset.used, last 32) so the same code never works twice.
// The request code keeps its 19-byte form, so the vendor tool (skreset) is unchanged.
static uint32_t skAuthCounter(const SkAuth& a) { uint32_t c; memcpy(&c, a.reserved, 4); return c; }
static void skAuthBump(SkAuth& a) { uint32_t c = skAuthCounter(a) + 1; memcpy(a.reserved, &c, 4); }
static uint32_t skToday() { FILETIME f; GetSystemTimeAsFileTime(&f); uint64_t t = (uint64_t)f.dwHighDateTime << 32 | f.dwLowDateTime; return (uint32_t)(t / 864000000000ull) - 145731u; }   // days since 2000-01-01
static uint8_t g_resetR[8]; static uint32_t g_resetDay = 0;
static void skResetMix(const SkAuth& a, const uint8_t r[8], uint32_t day, uint8_t out[8]) {
    uint32_t cnt = skAuthCounter(a);
    skc::Sha256 h; h.update("SKRESET2", 8); h.update(a.installId, 8); h.update(a.salt, 16); h.update(a.verifier, 32); h.update(&a.iters, 4);
    h.update(&cnt, 4); h.update(&day, 4); h.update(r, 8);
    uint8_t d[32]; h.final(d); memcpy(out, d, 8);
}
static bool skResetNonce(const SkAuth& a, uint8_t nonce[8]) {
    if (!skc::randomBytes(g_resetR, 8)) return false;
    g_resetDay = skToday(); skResetMix(a, g_resetR, g_resetDay, nonce); return true;
}
static bool skResetWrite(const std::wstring& path, const uint8_t req[19]) {   // request 19 + r 8 + day 4
    uint8_t b[31]; memcpy(b, req, 19); memcpy(b + 19, g_resetR, 8); memcpy(b + 27, &g_resetDay, 4);
    bool ok = writeBytes(path, b, sizeof(b)); SecureZeroMemory(b, sizeof(b)); return ok;
}
static bool skResetRead(const std::wstring& path, std::vector<uint8_t>& req) {
    std::vector<uint8_t> b;
    if (!readBytes(path, b, 64) || b.size() != 31) return false;
    memcpy(g_resetR, b.data() + 19, 8); memcpy(&g_resetDay, b.data() + 27, 4);
    req.assign(b.begin(), b.begin() + 19); SecureZeroMemory(b.data(), b.size());
    return true;
}
static int skResetBound(const uint8_t req[19]) {
    SkAuth a;
    if (!loadAuth(a)) { epr(L"ERROR: no password file found.\n"); return 22; }
    uint8_t want[8]; skResetMix(a, g_resetR, g_resetDay, want);
    if (memcmp(req + 1, a.installId, 8) != 0 || !skc::ctEqual(want, req + 9, 8)) {
        epr(L"ERROR: this reset code belongs to an older request: the restore password was changed since. Run 'snapkit reset-request' again.\n");
        auditWrite(L"reset-apply", L"fail(22)", L"old reset code refused (password changed since the request)");
        return 22;
    }
    uint32_t today = skToday();
    if (g_resetDay > today + 1 || today - g_resetDay > 7) {
        epr(L"ERROR: this reset request is older than 7 days. Run 'snapkit reset-request' again and send the new code.\n");
        auditWrite(L"reset-apply", L"fail(22)", L"expired reset request refused");
        return 22;
    }
    uint8_t h[32]; skc::sha256(req, 19, h); std::string hx = skc::hexEnc(h, 16);
    std::wstring uf = pdDir() + L"\\reset.used"; auto used = readLines(uf);
    for (auto& u : used) if (toUtf8(trim(u)) == hx) { epr(L"ERROR: this reset code was already used.\n"); auditWrite(L"reset-apply", L"fail(22)", L"reset code used twice refused"); return 22; }
    used.push_back(fromUtf8(hx)); if (used.size() > 32) used.erase(used.begin(), used.end() - 32);
    writeLines(uf, used);
    return 0;
}
static int diskNumberOf(const std::wstring& volPathOrLetter) {
    std::wstring raw = rawVolumePath(volPathOrLetter);
    HANDLE h = CreateFileW(raw.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    STORAGE_DEVICE_NUMBER n; DWORD br = 0; int r = -1;
    if (DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &n, sizeof(n), &br, nullptr) && n.DeviceType == FILE_DEVICE_DISK) r = (int)n.DeviceNumber;
    CloseHandle(h);
    return r;
}
struct DiskInfo { int num; uint64_t size; int bus; bool removable; int parts; std::wstring model, letters; bool store = false, windows = false; };
static bool queryDisk(int num, DiskInfo& d) {
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", num);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    d = DiskInfo(); d.num = num; DWORD br = 0;
    GET_LENGTH_INFORMATION gli;
    if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gli, sizeof(gli), &br, nullptr)) d.size = gli.Length.QuadPart;
    if (!d.size) {
        DISK_GEOMETRY_EX g{};
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &g, sizeof(g), &br, nullptr)) d.size = g.DiskSize.QuadPart;
    }
    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    std::vector<uint8_t> buf(4096);
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf.data(), (DWORD)buf.size(), &br, nullptr)) {
        auto* dd = (STORAGE_DEVICE_DESCRIPTOR*)buf.data();
        d.bus = dd->BusType; d.removable = dd->RemovableMedia != 0;
        auto str = [&](DWORD off) { std::wstring w; if (off && off < br) for (const char* c = (const char*)buf.data() + off; *c && c < (const char*)buf.data() + br; ++c) w += (wchar_t)*c; return w; };
        d.model = str(dd->VendorIdOffset) + str(dd->ProductIdOffset);
        while (!d.model.empty() && d.model.back() == L' ') d.model.pop_back();
        while (!d.model.empty() && d.model[0] == L' ') d.model.erase(0, 1);
    }
    std::vector<uint8_t> lay(64 * 1024);
    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, lay.data(), (DWORD)lay.size(), &br, nullptr)) {
        auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data();
        for (DWORD i = 0; i < L->PartitionCount; ++i) if (L->PartitionEntry[i].PartitionLength.QuadPart > 0) ++d.parts;
    }
    CloseHandle(h);
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    auto stores = allStores();
    for (auto& v : enumVolumes()) {
        if (diskNumberOf(v.guidPath) != num) continue;
        if (!v.letter.empty()) { if (!d.letters.empty()) d.letters += L" "; d.letters += v.letter; if (towupper(v.letter[0]) == towupper(win[0]) && towupper(win[0]) != L'X') d.windows = true; }
        for (auto& s : stores) if (_wcsnicmp(s.c_str(), v.guidPath.c_str(), v.guidPath.size()) == 0) d.store = true;
    }
    return true;
}
static const wchar_t* busName(int b) {
    switch (b) { case 7: return L"USB"; case 11: return L"SATA"; case 17: return L"NVMe"; case 15: return L"VHD"; case 10: return L"SAS"; case 3: return L"ATA"; case 1: return L"SCSI"; case 8: return L"RAID"; default: return L"other"; }
}
static int cmdDisks() {
    if (!g_opt.tsv) pr(L"Disk  Size        Bus    Parts  Drives        Notes\n");
    for (int i = 0; i < 64; ++i) {
        DiskInfo d; if (!queryDisk(i, d)) continue;
        std::wstring notes;
        if (d.parts == 0) notes += L"EMPTY ";
        if (d.store) notes += L"HAS-SNAPSHOTS ";
        if (d.windows) notes += L"WINDOWS ";
        if (d.removable || d.bus == 7) notes += L"removable ";
        // 0.6 boot screen (skboot): disk# sizeBytes bus parts letters notes model
        if (g_opt.tsv) { pr(L"%d\t%llu\t%ls\t%d\t%ls\t%ls\t%ls\n", d.num, (unsigned long long)d.size, busName(d.bus), d.parts, d.letters.c_str(), notes.c_str(), d.model.c_str()); continue; }
        pr(L"%-4d  %-10ls  %-5ls  %-5d  %-12ls  %ls %ls\n", d.num, gb(d.size).c_str(), busName(d.bus), d.parts,
                d.letters.empty() ? L"-" : d.letters.c_str(), notes.c_str(), d.model.c_str());
    }
    return 0;
}
// safety gate used by rescue.cmd / make-rescue-usb.cmd before a disk is wiped
//   exit 0 ok, 11 disk holds snapshots, 12 too small, 13 not found, 14 holds Windows, 15 not removable (--usb without --fixed-ok)
static int cmdCheckDisk(int num, uint64_t needMB, bool usb, bool fixedOk) {
    DiskInfo d;
    if (num < 0 || !queryDisk(num, d)) { epr(L"ERROR: disk %d not found.\n", num); return 13; }
    if (d.windows) { epr(L"ERROR: disk %d holds the running Windows. Choose another disk.\n", num); return 14; }
    if (d.store)   { epr(L"ERROR: disk %d holds your snapshots. Choose another disk.\n", num); return 11; }
    if (needMB && d.size / 1048576 < needMB) { epr(L"ERROR: disk %d is too small (%ls, needs %llu MB).\n", num, gb(d.size).c_str(), (unsigned long long)needMB); return 12; }
    if (usb && !fixedOk && !(d.removable || d.bus == 7)) { epr(L"ERROR: disk %d is not a USB/removable disk.\n", num); return 15; }
    pr(L"Disk %d OK: %ls %ls %ls\n", num, gb(d.size).c_str(), busName(d.bus), d.model.c_str());
    pr(L"SIZE_MB=%llu\n", (unsigned long long)(d.size / 1048576));
    return 0;
}
// copy the restore system (boot.wim + boot.sdi) from the SNAPSTORE partition to a folder (used to make a Rescue USB)
static int cmdCopyBoot(const std::wstring& dest) {
    std::wstring sr = findStoreRoot();
    if (sr.empty()) { epr(L"ERROR: SNAPSTORE partition not found - install SnapKit first.\n"); return 4; }
    CreateDirectoryW((dest + L"\\sources").c_str(), nullptr);
    CreateDirectoryW((dest + L"\\boot").c_str(), nullptr);
    pr(L"Copying restore system (boot.wim) ...\n");
    if (!CopyFileW((sr + L"sources\\boot.wim").c_str(), (dest + L"\\sources\\boot.wim").c_str(), FALSE)) die(L"copy boot.wim");
    if (!CopyFileW((sr + L"boot\\boot.sdi").c_str(), (dest + L"\\boot\\boot.sdi").c_str(), FALSE)) die(L"copy boot.sdi");
    pr(L"Done.\n");
    return 0;
}

// ---------------------------------------------------------------- 0.5a commands: password, reset, label/lock, files/extract
static void mkdirs(const std::wstring& path) {
    for (size_t i = 0; i <= path.size(); ++i)
        if (i == path.size() || path[i] == L'\\' || path[i] == L'/') {
            std::wstring p = path.substr(0, i);
            if (p.size() > 2 && !(p.size() == 2 && p[1] == L':')) CreateDirectoryW(p.c_str(), nullptr);
        }
}
static int cmdPassword(const std::wstring& sub) {
    SkAuth a; bool have = loadAuth(a); bool set = have && (a.flags & AF_PASSWORD);
    if (sub == L"status") { pr(set ? L"Password: SET\n" : L"Password: NOT SET\n"); return set ? 0 : 1; }
    if (sub == L"check") {
        if (!set) { pr(L"No restore password is set.\n"); return 0; }
        int rc = requirePassword(L"password check");
        pr(rc ? L"Password: WRONG\n" : L"Password: OK\n");
        return rc;
    }
    if (sub == L"prompt") {   // for the WinPE menu:  for /f %%p in ('snapkit password prompt') do set SK_PASSWORD=%%p
        if (!set) { pr(L"NOPASS\n"); return 0; }
        for (int t = 0; t < 3; ++t) {
            std::wstring pw; uint8_t kek[32];
            if (!readLineIn(L"SnapKit restore password: ", pw, true)) return 20;   // sec fix 3: also a piped line (text menu tests)
            if (checkPw(a, pw, kek)) { std::string u = toUtf8(pw); pr(L"hex:%ls\n", fromUtf8(skc::hexEnc((const uint8_t*)u.data(), u.size())).c_str()); return 0; }
            HANDLE ho = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (ho != INVALID_HANDLE_VALUE) { DWORD w; WriteConsoleW(ho, L"Wrong password.\r\n", 17, &w, nullptr); CloseHandle(ho); }
        }
        return 20;
    }
    if (sub == L"set") {
        std::wstring cur;
        if (set) { if (int rc = requirePassword(L"changing the password")) return rc; cur = g_opt.password; }
        std::wstring nw;
        if (!newPasswordInput(nw) || nw.empty()) { epr(L"ERROR: give the new password with --new <password> (or SK_NEW_PASSWORD).\n"); return 1; }
        if (nw.size() < 8) { epr(L"ERROR: the restore password needs at least 8 characters (a short sentence you can remember is best).\n"); return 1; } if (skPwWeak(nw)) epr(L"HINT: this password is easy to guess. A longer one (a short sentence) is much safer.\n");
        if (!have) { memset(&a, 0, sizeof(a)); memcpy(a.magic, AUTH_MAGIC, 8); a.version = 1; skc::randomBytes(a.installId, 8); }
        uint8_t mk[32]; bool haveMk = false;
        if (!isZero(a.mkId, 8)) {
            if (mkByRecovery(a, mk)) haveMk = true;
            else if (set) { uint8_t kek[32]; if (checkPw(a, cur, kek) && skc::unwrapKey(kek, a.mkByPw, "SKMK-PW", mk)) haveMk = true; }
        }
        if (!haveMk) {
            if (!isZero(a.mkId, 8)) epr(L"WARNING: the old encryption key could not be opened; new snapshots get a new key.\n");
            if (!skc::randomBytes(mk, 32) || !skc::randomBytes(a.mkId, 8)) die(L"random");
        }
        uint8_t rk[32];
        if (loadRk(rk) || createRk(rk)) { rkIdOf(rk, a.rkId); if (!skc::wrapKey(rk, mk, "SKMK-RK", a.mkByRk)) die(L"wrap (recovery)"); SecureZeroMemory(rk, 32); }
        else { epr(L"WARNING: no recovery key could be stored on this PC (DPAPI); a forgotten password could then not unlock encrypted snapshots.\n"); memset(a.rkId, 0, 8); memset(a.mkByRk, 0, 60); }
        uint8_t kek[32];
        if (!skc::randomBytes(a.salt, 16)) die(L"random");
        a.iters = PBKDF2_ITERS;
        if (!kekFor(nw, a.salt, a.iters, kek)) die(L"PBKDF2");
        verifierOf(kek, a.verifier);
        if (!skc::wrapKey(kek, mk, "SKMK-PW", a.mkByPw)) die(L"wrap (password)");
        SecureZeroMemory(kek, 32); SecureZeroMemory(mk, 32);
        a.flags |= AF_PASSWORD; skAuthBump(a);
        saveAuth(a);
        updateSnapshotSlots(a);
        pr(L"Restore password set. It is now needed for restore and delete (also in the boot restore menu).\n");
        return 0;
    }
    if (sub == L"clear") {
        if (!set) { pr(L"No restore password is set.\n"); return 0; }
        if (int rc = requirePassword(L"clearing the password")) return rc;
        a.flags &= ~AF_PASSWORD; memset(a.verifier, 0, 32); memset(a.mkByPw, 0, 60); memset(a.salt, 0, 16); a.iters = 0; skAuthBump(a);
        saveAuth(a);
        updateSnapshotSlots(a);
        pr(L"Restore password removed.\n");
        return 0;
    }
    epr(L"usage: snapkit password set|clear|check|status|prompt [--password <current>] [--new <new>]\n");
    return 1;
}

static const char* RESET_DOMAIN = "SNAPKIT-RESET-1";
static void resetHash(const uint8_t req[19], uint8_t h[32]) {
    skc::Sha256 s; s.update(RESET_DOMAIN, strlen(RESET_DOMAIN)); s.update(req, 19); s.final(h);
}
static int cmdResetRequest() {
    SkAuth a;
    if (!loadAuth(a) || !(a.flags & AF_PASSWORD)) { epr(L"No restore password is set - nothing to reset.\n"); return 1; }
    uint8_t req[19]; req[0] = 1; memcpy(req + 1, a.installId, 8);
    if (!skResetNonce(a, req + 9)) die(L"random");   // sec fix 17: nonce = hash(password state, counter, day, secret r)
    uint8_t h[32]; skc::sha256(req, 17, h); req[17] = h[0]; req[18] = h[1];
    std::wstring pd = pdDir(); CreateDirectoryW(pd.c_str(), nullptr);
    if (!skResetWrite(pd + L"\\reset.req", req)) die(L"write reset.req");
    std::string code = skc::group(skc::base32Enc(req, 19));
    pr(L"Request code: %ls\n", fromUtf8(code).c_str());
    pr(L"Send this code to Anis Ansari (anis.ansari1991@gmail.com). You will get a reset code back;\n"
       L"then run:  snapkit reset-apply <reset code> [--new <new password>]\n"
       L"Only the newest request code is valid, for 7 days, and only until the password is changed.\n");
#if SK_RESET_PUBKEY_IS_TEST
    pr(L"NOTE: this build uses the TEST reset key (CI build).\n");
#endif
    return 0;
}
static int cmdResetApply(const std::wstring& code) {
    std::wstring pd = pdDir();
    std::vector<uint8_t> req, sig, pub;
    if (!skResetRead(pd + L"\\reset.req", req)) { epr(L"ERROR: no pending reset request (or one made by an older SnapKit). Run 'snapkit reset-request' first.\n"); return 22; }
    if (!skc::base32Dec(toUtf8(code), sig) || sig.size() != 64) { epr(L"ERROR: the reset code is not valid (wrong length or characters).\n"); return 22; }
    if (!skc::hexDec(SK_RESET_PUBKEY_HEX, pub) || pub.size() != 64) { epr(L"ERROR: bad built-in reset key.\n"); return 22; }
    uint8_t h[32]; resetHash(req.data(), h);
    if (!skc::ecdsaVerify(pub.data(), h, sig.data())) { epr(L"ERROR: the reset code is not valid for this PC's request code.\n"); return 22; }
    DeleteFileW((pd + L"\\reset.req").c_str()); if (int brc = skResetBound(req.data())) return brc;   // single use; sec fix 17: same state, not expired, not used
    SkAuth a;
    if (!loadAuth(a)) { epr(L"ERROR: no password file found.\n"); return 22; }
    uint8_t mk[32]; bool haveMk = mkByRecovery(a, mk);
    std::wstring nw; bool setNew = g_opt.haveNew ? true : envPassword(L"SK_NEW_PASSWORD", nw);
    if (g_opt.haveNew) nw = g_opt.newPassword;
    if (!setNew && stdinIsConsole()) {
        if (readHidden(L"New restore password (empty = no password): ", nw) && !nw.empty()) {
            std::wstring b; readHidden(L"Repeat the new password: ", b);
            if (b != nw) { epr(L"ERROR: the two passwords are different.\n"); return 1; }
            setNew = true;
        }
    }
    if (setNew && nw.size() < 8) { epr(L"ERROR: the restore password needs at least 8 characters (a short sentence you can remember is best).\n"); return 1; }
    if (setNew) {
        uint8_t kek[32];
        skc::randomBytes(a.salt, 16); a.iters = PBKDF2_ITERS;
        kekFor(nw, a.salt, a.iters, kek); verifierOf(kek, a.verifier);
        if (haveMk) skc::wrapKey(kek, mk, "SKMK-PW", a.mkByPw); else memset(a.mkByPw, 0, 60);
        SecureZeroMemory(kek, 32);
        a.flags |= AF_PASSWORD;
    } else {
        a.flags &= ~AF_PASSWORD; memset(a.verifier, 0, 32); memset(a.mkByPw, 0, 60); memset(a.salt, 0, 16); a.iters = 0;
    }
    if (!haveMk && !isZero(a.mkId, 8)) epr(L"WARNING: the recovery key of this PC was not found - encrypted snapshots still need the OLD password.\n");
    SecureZeroMemory(mk, 32); skAuthBump(a);
    saveAuth(a);
    if (haveMk) updateSnapshotSlots(a);
    pr(setNew ? L"Reset done: new restore password set.\n" : L"Reset done: restore password removed.\n");
    return 0;
}

static int cmdLabel(const std::wstring& storeOpt, const std::wstring& sel, const std::wstring& text) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    if (!rewriteHeader(img, [&](SkHeader& H) { memset(H.description, 0, sizeof(H.description)); wcsncpy(H.description, text.c_str(), 127); }))
        die(L"update snapshot label");
    pr(L"Label of snapshot %ls: %ls\n", sel.c_str(), text.c_str());
    return 0;
}
static int cmdLock(const std::wstring& storeOpt, const std::wstring& sel, bool lock) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    if (!rewriteHeader(img, [&](SkHeader& H) { if (lock) H.attrFlags |= HF_LOCKED; else H.attrFlags &= ~HF_LOCKED; }))
        die(L"update snapshot lock");
    pr(lock ? L"Snapshot %ls locked - rotation and delete will skip it.\n" : L"Snapshot %ls unlocked.\n", sel.c_str());
    return 0;
}

static std::u16string u16of(const std::wstring& w) { return std::u16string(w.begin(), w.end()); }
static std::wstring wof(const std::u16string& s) { return std::wstring(s.begin(), s.end()); }
// ---- browse files in a snapshot + single file / folder restore (extract). Replaces orig_05a 1452-1511.
// sec fix 8 (H7 + M4): names are checked (skntfs::safeName), every write goes through SkSafeDir (no link followed, final path
// re-checked, nothing written outside the chosen folder), folder depth capped, a damaged / crafted NTFS volume is exit 49.
static bool openSnapFs(const std::wstring& storeOpt, const std::wstring& sel, ImageReader& ir, skntfs::Volume& v) {
    std::wstring img = pickImage(readStores(storeOpt), sel), err;
    if (!ir.open(img, err)) { epr(L"ERROR: %ls\n", err.c_str()); return false; }
    std::string e8;
    if (!v.open(&ir, e8)) {
        if (e8 == "not an NTFS volume") { epr(L"ERROR: %ls (only NTFS snapshots can be browsed)\n", fromUtf8(e8).c_str()); return false; }
        if (!g_lastErr) g_lastErr = SK_RC_MALFORMED;      // sec fix 8: the NTFS inside the snapshot is damaged or crafted
        epr(L"ERROR: the file system inside snapshot %ls is damaged or crafted (%ls) - nothing was read from it.\n", sel.c_str(), fromUtf8(e8).c_str());
        return false;
    }
    return true;
}
static int cmdFiles(const std::wstring& storeOpt, const std::wstring& sel, const std::wstring& path) {
    ImageReader ir; skntfs::Volume v;
    if (!openSnapFs(storeOpt, sel, ir, v)) return g_lastErr ? g_lastErr : 23;
    uint64_t rec; std::string err;
    if (!v.lookup(u16of(path), rec, err)) { epr(L"ERROR: %ls: %ls\n", skShowName(path).c_str(), fromUtf8(err).c_str()); return 24; }
    skntfs::Entry e; v.info(rec, e);
    std::vector<skntfs::Entry> items;
    if (e.dir) items = v.children(rec);
    else { size_t p = path.find_last_of(L"\\/"); e.name = u16of(p == std::wstring::npos ? path : path.substr(p + 1)); e.unsafe = !skntfs::safeName(e.name); items.push_back(e); }
    if (!g_opt.tsv) pr(L"Snapshot %ls  %ls\\%ls\n", sel.c_str(), ir.H.sourceLetter, skShowName(path).c_str());
    for (auto& it : items) {
        std::wstring nm = skShowName(wof(it.name));      // a crafted name cannot break the list (tab / newline) or the console
        if (g_opt.tsv) pr(L"%lc\t%llu\t%ls%ls\n", it.dir ? L'D' : L'F', (unsigned long long)it.size, nm.c_str(), it.unsafe ? L"\tunsafe" : L"");
        else pr(L"  %ls  %14ls  %ls%ls\n", it.dir ? L"<DIR>" : L"     ", it.dir ? L"" : std::to_wstring(it.size).c_str(), nm.c_str(),
                it.unsafe ? L"  [unsafe name - never restored]" : it.reparse ? L"  [link/reparse - not extractable]" : L"");
    }
    if (!g_opt.tsv) pr(L"%zu item(s)\n", items.size());
    return 0;
}
struct ExtractStats { uint64_t files = 0, dirs = 0, bytes = 0, skipped = 0, refused = 0; };
static void extractNode(skntfs::Volume& v, uint64_t rec, const std::wstring& shownPath, SkSafeDir& sd, const std::wstring& rel, ExtractStats& st, int depth) {
    skntfs::Entry e;
    if (!v.info(rec, e)) return;
    if (depth > 256) { epr(L"SKIPPED %ls: folders nested deeper than 256 levels\n", shownPath.c_str()); ++st.skipped; return; }
    if (e.dir) {
        if (e.reparse) { epr(L"SKIPPED %ls: junction / folder link\n", shownPath.c_str()); ++st.skipped; return; }
        if (!sd.mkdirs(rel)) {
            if (sd.refused) { skRefuse(shownPath, sd.why); ++st.refused; } else { epr(L"SKIPPED %ls: %ls\n", shownPath.c_str(), sd.why.c_str()); ++st.skipped; }
            return;
        }
        ++st.dirs;
        for (auto& c : v.children(rec)) {
            std::wstring nm = wof(c.name), sp = shownPath + L"\\" + skShowName(nm);
            std::wstring why;
            bool ok = skSafeNameW(nm, &why);
            if (!ok || c.unsafe) { skRefuse(sp, L"unsafe name (" + (why.empty() ? std::wstring(L"not a valid Windows name") : why) + L")"); ++st.refused; continue; }
            extractNode(v, c.rec, sp, sd, rel.empty() ? nm : rel + L"\\" + nm, st, depth + 1);
        }
        return;
    }
    if (e.reparse) { epr(L"SKIPPED %ls: unsupported: reparse point (symbolic link, junction, WOF-compressed or deduplicated file)\n", shownPath.c_str()); ++st.skipped; return; }
    HANDLE h = sd.create(rel, true);
    if (h == INVALID_HANDLE_VALUE) {
        if (sd.refused) { skRefuse(shownPath, sd.why); ++st.refused; }
        else { epr(L"SKIPPED %ls: %ls\n", shownPath.c_str(), sd.why.c_str()); ++st.skipped; }
        return;
    }
    std::string err; uint64_t n = 0;
    bool ok = v.readFile(rec, [&](const uint8_t* p, size_t len) { n += len; return len == 0 || writeAll(h, p, (DWORD)len); }, err);
    if (!ok) skDeleteByHandle(h);
    CloseHandle(h);
    if (!ok) { epr(L"SKIPPED %ls: %ls\n", shownPath.c_str(), fromUtf8(err).c_str()); ++st.skipped; return; }
    ++st.files; st.bytes += n;
}
static int cmdExtract(const std::wstring& storeOpt, const std::wstring& sel, const std::wstring& path, const std::wstring& dest) {
    ImageReader ir; skntfs::Volume v;
    if (!openSnapFs(storeOpt, sel, ir, v)) return g_lastErr ? g_lastErr : 23;
    uint64_t rec; std::string err;
    if (!v.lookup(u16of(path), rec, err)) { epr(L"ERROR: %ls: %ls\n", skShowName(path).c_str(), fromUtf8(err).c_str()); return 24; }
    std::wstring name = path; while (!name.empty() && (name.back() == L'\\' || name.back() == L'/')) name.pop_back();
    size_t p = name.find_last_of(L"\\/"); if (p != std::wstring::npos) name = name.substr(p + 1);
    bool whole = rec == skntfs::Volume::ROOT || name.empty() || name == L".";
    std::wstring why;
    if (!whole && !skSafeNameW(name, &why)) { skRefuse(skShowName(path), L"unsafe name (" + why + L")"); return SK_RC_UNSAFE; }
    SkSafeDir sd;
    if (!sd.open(dest, true)) {
        epr(L"ERROR: target folder: %ls\n", sd.why.c_str());
        return sd.refused ? SK_RC_UNSAFE : 24;
    }
    ExtractStats st;
    if (whole) {
        for (auto& c : v.children(rec)) {
            std::wstring nm = wof(c.name);
            why.clear();
            bool ok = skSafeNameW(nm, &why);
            if (!ok || c.unsafe) { skRefuse(skShowName(nm), L"unsafe name (" + (why.empty() ? std::wstring(L"not a valid Windows name") : why) + L")"); ++st.refused; continue; }
            extractNode(v, c.rec, nm, sd, nm, st, 1);
        }
    } else extractNode(v, rec, path, sd, name, st, 0);
    pr(L"Extracted %llu file(s), %llu folder(s), %ls into %ls\n", (unsigned long long)st.files, (unsigned long long)st.dirs, gb(st.bytes).c_str(), sd.root.c_str());
    if (st.refused) {
        pr(L"%llu item(s) REFUSED for safety (unsafe name, or a link in the target folder) - nothing was written outside %ls.\n", (unsigned long long)st.refused, sd.root.c_str());
        if (st.skipped) pr(L"%llu item(s) skipped (unsupported type, see messages above).\n", (unsigned long long)st.skipped);
        return SK_RC_UNSAFE;
    }
    if (st.skipped) { pr(L"%llu item(s) skipped (unsupported type, see messages above).\n", (unsigned long long)st.skipped); return 24; }
    return 0;
}
static int runProcess(const std::wstring& cmdline, std::string* output = nullptr) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (output && !CreatePipe(&rd, &wr, &sa, 0)) return -1;
    if (rd) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    if (output) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); }
    PROCESS_INFORMATION pi{};
    std::wstring c = cmdline;
    if (!CreateProcessW(nullptr, &c[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) { if (rd) { CloseHandle(rd); CloseHandle(wr); } return -1; }
    if (wr) CloseHandle(wr);
    if (rd) { char b[4096]; DWORD n; while (ReadFile(rd, b, sizeof(b), &n, nullptr) && n) output->append(b, n); CloseHandle(rd); }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (int)code;
}
// ---------------------------------------------------------------- reinstall fix (2026-12-23): the hidden store partition of an earlier install
// Real Win10 32-bit MBR VM: uninstall keeps the hidden SNAPSTORE partition (snapshots are never deleted without asking), so
// System Reserved + C: + Recovery + the old store = 4 primary partitions and a reinstall shrank C: and then could not create
// a new partition. Now:
//   snapkit store-part find [X:] [--tsv]  -> the SNAPSTORE partition on a fixed disk (the one on X:'s disk first):
//        "found<TAB>volume<TAB>disk<TAB>sizeMB<TAB>freeMB<TAB>snapshots"   (exit 0; exit 3 = none)  - install.cmd REUSES it
//   snapkit store-part plan X:            -> how a NEW store partition is made on X:'s disk: primary | extended (MBR with 3
//        primary partitions and no extended one: extended + logical) | logical (extended exists, no free slot) | full (exit 7)
//   snapkit store-part kept               -> EN + AR note after an uninstall that kept the store (how to remove it)
//   snapkit store-part ask-uninstall      -> uninstall window (EN + AR): keep (default) or delete every snapshot; a second
//        window confirms the delete. exit 0 keep, 10 delete. No window without a console (scripts, tests): keep.
//   snapkit store-part delete --yes       -> deletes the SNAPSTORE partition (+ an extended partition left empty) and gives
//        the space back to the drive in front of it (C:); otherwise it stays free space and the user is told
static bool spVolPart(const std::wstring& guid, int& disk, PARTITION_INFORMATION_EX& pi) {
    std::wstring raw = rawVolumePath(guid);
    HANDLE h = CreateFileW(raw.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    STORAGE_DEVICE_NUMBER n{}; DWORD br = 0;
    bool ok = DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &n, sizeof(n), &br, nullptr) && n.DeviceType == FILE_DEVICE_DISK;
    if (ok) { disk = (int)n.DeviceNumber; ok = DeviceIoControl(h, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0, &pi, sizeof(pi), &br, nullptr) != 0; }
    CloseHandle(h);
    return ok;
}
static std::vector<uint8_t> spLayout(int disk) {
    wchar_t p[64]; swprintf(p, 64, L"\\\\.\\PhysicalDrive%d", disk);
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    std::vector<uint8_t> b;
    if (h == INVALID_HANDLE_VALUE) return b;
    b.resize(64 * 1024); DWORD br = 0;
    if (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, b.data(), (DWORD)b.size(), &br, nullptr)) b.clear();
    CloseHandle(h);
    return b;
}
static bool spIsContainer(BYTE t) { return t == PARTITION_EXTENDED || t == PARTITION_XINT13_EXTENDED; }
struct SpStore { std::wstring guid, letter; int disk = -1; DWORD partNo = 0; uint64_t off = 0, len = 0, size = 0, freeB = 0; int snaps = 0; bool mbr = false, logical = false; };
// every SNAPSTORE partition on a fixed disk; the one on the disk of `near` (a drive letter) first
static std::vector<SpStore> spFindStores(const std::wstring& nearL) {
    std::vector<SpStore> out; int nearDisk = nearL.empty() ? -1 : diskNumberOf(nearL);
    for (auto& v : enumVolumes()) {
        if (_wcsicmp(v.label.c_str(), STORE_LABEL) != 0 || GetDriveTypeW(v.guidPath.c_str()) != DRIVE_FIXED) continue;
        SpStore s; PARTITION_INFORMATION_EX pi{};
        if (!spVolPart(v.guidPath, s.disk, pi)) continue;
        DiskInfo d; if (queryDisk(s.disk, d) && (d.removable || d.bus == 7)) continue;          // never a USB disk
        s.guid = v.guidPath; s.letter = v.letter; s.partNo = pi.PartitionNumber; s.off = (uint64_t)pi.StartingOffset.QuadPart; s.len = (uint64_t)pi.PartitionLength.QuadPart;
        s.size = v.size; s.freeB = v.freeBytes; s.mbr = pi.PartitionStyle == PARTITION_STYLE_MBR;
        s.snaps = (int)listImages(v.guidPath + STORE_DIR).size();
        if (s.mbr) {                                         // logical drive = not one of the 4 entries of the MBR itself
            auto lay = spLayout(s.disk);
            if (!lay.empty()) {
                auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data(); bool inMbr = false;
                for (DWORD i = 0; i < L->PartitionCount && i < 4; ++i)
                    if ((uint64_t)L->PartitionEntry[i].StartingOffset.QuadPart == s.off && L->PartitionEntry[i].Mbr.PartitionType != 0 && !spIsContainer(L->PartitionEntry[i].Mbr.PartitionType)) inMbr = true;
                s.logical = !inMbr;
            }
        }
        if (s.disk == nearDisk) out.insert(out.begin(), s); else out.push_back(s);
    }
    return out;
}
static std::wstring spSys(const wchar_t* exe) {
    wchar_t sys[MAX_PATH] = {0}; GetSystemDirectoryW(sys, MAX_PATH);
    BOOL wow = FALSE; IsWow64Process(GetCurrentProcess(), &wow);
    std::wstring s = sys;
    if (wow) { wchar_t w[MAX_PATH] = {0}; GetWindowsDirectoryW(w, MAX_PATH); s = std::wstring(w) + L"\\Sysnative"; }
    return s + L"\\" + exe;
}
// diskpart with a script in the admin-only %ProgramData%\SnapKit (random name), output kept for the caller
static int spDiskpart(const std::vector<std::wstring>& lines, std::string& out) {
    std::wstring pd = pdDir(); CreateDirectoryW(pd.c_str(), nullptr);
    std::wstring f = pd + L"\\dp-" + secRandHex(8) + L".txt";
    std::string s; for (auto& l : lines) { s += toUtf8(l); s += "\r\n"; }
    if (!writeBytes(f, s.data(), s.size())) return -1;
    int rc = runProcess(L"\"" + spSys(L"diskpart.exe") + L"\" /s \"" + f + L"\"", &out);
    DeleteFileW(f.c_str());
    return rc;
}
static uint64_t spVolSize(const std::wstring& root) { ULARGE_INTEGER fr{}, tot{}; return GetDiskFreeSpaceExW(root.c_str(), &fr, &tot, nullptr) ? tot.QuadPart : 0; }
static void spSay(const wchar_t* en, const wchar_t* ar) { pr(L"%ls\n%ls\n", en, ar); }

// an MBR extended partition with no logical drive left in it is removed (Storage module, Windows 8+; Windows 7: it stays).
// The engine checks the partition table first (never while a logical drive is left). Get-Partition names an extended
// partition by its type byte ("XINT13 Extended" = 0x0F, "Extended" = 0x05), so it is matched by MbrType.
static bool spHasLogical(int disk) {
    auto l = spLayout(disk); if (l.empty()) return true;
    auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)l.data();
    if (L->PartitionStyle != PARTITION_STYLE_MBR) return true;
    for (DWORD i = 4; i < L->PartitionCount; ++i) if (L->PartitionEntry[i].Mbr.PartitionType != 0 && !spIsContainer(L->PartitionEntry[i].Mbr.PartitionType) && L->PartitionEntry[i].PartitionLength.QuadPart > 0) return true;
    return false;
}
static int spDropEmptyExtended(int disk) {
    if (spHasLogical(disk)) return 2;
    std::string po;
    std::wstring ps = L"Get-Partition -DiskNumber " + std::to_wstring(disk) + L" -ErrorAction Stop | Where-Object { $_.MbrType -eq 5 -or $_.MbrType -eq 15 } | Remove-Partition -Confirm:$false -ErrorAction Stop";
    int rc = runProcess(L"\"" + spSys(L"WindowsPowerShell\\v1.0\\powershell.exe") + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + ps + L"\"", &po);
    if (rc != 0) epr(L"%ls\n", fromUtf8(po).c_str());
    return rc;
}
// ---- extra stores fix (2026-12-24): real Win10 32-bit PC had TWO 17 GB SNAPSTORE partitions (an earlier test install's
// store, made before the reuse fix, plus the one in use). Which one is in use = the one the SnapKit Restore boot entry
// boots from (bcdedit shows [\Device\HarddiskVolumeN] or [X:]); without a boot entry: the only one holding snapshots.
//   snapkit store-part list [--tsv]   -> every SNAPSTORE partition: inuse | unused (no snapshots, not in use) |
//        extra (holds snapshots, not in use - listed, never deleted) | unknown (cannot tell which one is in use)
//   snapkit store-part ask-unused     -> window (EN + AR, default No): remove the unused partition(s)? exit 10 = yes
//   snapkit store-part remove-unused --yes -> deletes ONLY partitions that are unused right now (checked again just before),
//        the drive in front of each gets the space back
static int snapkitBootTextFor(std::wstring& text);
static std::wstring spDevName(const std::wstring& guid) {
    std::wstring v = guid; if (v.size() > 4 && v.compare(0, 4, L"\\\\?\\") == 0) v = v.substr(4); if (!v.empty() && v.back() == L'\\') v.pop_back();
    wchar_t b[1024] = {0}; if (!QueryDosDeviceW(v.c_str(), b, 1024)) return L"";
    return b;
}
static std::wstring g_spBootText; static bool g_spBootRead = false;
static const std::wstring& spBootText() { if (!g_spBootRead) { g_spBootRead = true; snapkitBootTextFor(g_spBootText); g_spBootText = lower(g_spBootText); } return g_spBootText; }
static bool spIsBootStore(const std::wstring& guid, const std::wstring& letter) {
    const std::wstring& t = spBootText(); if (t.empty()) return false;
    std::wstring d = lower(spDevName(guid));
    if (!d.empty() && t.find(L"[" + d + L"]") != std::wstring::npos) return true;
    if (!letter.empty() && t.find(L"[" + lower(letter.substr(0, 2)) + L"]") != std::wstring::npos) return true;
    return false;
}
static std::wstring spPreferredStore(const std::vector<std::wstring>& guids) {
    for (auto& g : guids) if (spIsBootStore(g, L"")) return g;
    std::wstring best; size_t most = 0;                       // no boot entry: the one with the most snapshots
    for (auto& g : guids) { size_t n = listImages(g + STORE_DIR).size(); if (best.empty() || n > most) { best = g; most = n; } }
    return best;
}
// the hidden store partition must never show up in Explorer: a drive letter left on it (setup stopped between its temporary
// letter and hiding it again, or one Windows gave it) is removed when a snapshot uses it - only on a HIDDEN-type partition
// (MBR 0x27 / GPT recovery), so a SNAPSTORE drive the user made visible on purpose as a normal partition is left alone
static void spKeepHidden(const std::wstring& guid) {
    if (skPeMode()) return;
    int disk = -1; PARTITION_INFORMATION_EX pi{};
    if (!spVolPart(guid, disk, pi)) return;
    static const GUID recov = {0xde94bba4, 0x06d1, 0x4d40, {0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac}};
    bool hidden = (pi.PartitionStyle == PARTITION_STYLE_MBR && pi.Mbr.PartitionType == 0x27) ||
                  (pi.PartitionStyle == PARTITION_STYLE_GPT && memcmp(&pi.Gpt.PartitionType, &recov, sizeof(GUID)) == 0);
    if (!hidden) return;
    wchar_t paths[1024] = {0}; DWORD len = 0;
    if (!GetVolumePathNamesForVolumeNameW(guid.c_str(), paths, 1024, &len)) return;
    for (wchar_t* p = paths; *p; p += wcslen(p) + 1)
        if (p[1] == L':' && DeleteVolumeMountPointW(p)) appendLog(L"snapshot.log", nowText() + L"  the hidden SnapKit store had drive letter " + std::wstring(p, 2) + L" - removed (it is never shown in Explorer)");
}
struct SpClass { SpStore s; std::wstring state; };
static std::vector<SpClass> spClassify() {
    std::vector<SpClass> v; for (auto& s : spFindStores(L"")) v.push_back({s, L""});
    int inUse = -1;
    for (size_t i = 0; i < v.size(); ++i) if (spIsBootStore(v[i].s.guid, v[i].s.letter)) { inUse = (int)i; break; }
    if (inUse < 0) {
        int withSnaps = 0, last = -1; for (size_t i = 0; i < v.size(); ++i) if (v[i].s.snaps > 0) { ++withSnaps; last = (int)i; }
        if (v.size() == 1) inUse = 0; else if (withSnaps == 1) inUse = last;
    }
    for (size_t i = 0; i < v.size(); ++i)
        v[i].state = (int)i == inUse ? L"inuse" : inUse < 0 ? L"unknown" : v[i].s.snaps > 0 ? L"extra" : L"unused";
    return v;
}
static int cmdStorePartDelete(bool yes, const SpStore* pick = nullptr);
static int cmdStorePartList() {
    auto v = spClassify();
    if (v.empty()) { if (g_opt.tsv) pr(L"none\n"); else pr(L"No SnapKit store partition on this PC.\n"); return 3; }
    int unused = 0, extra = 0;
    for (auto& c : v) {
        if (c.state == L"unused") ++unused; if (c.state == L"extra") ++extra;
        if (g_opt.tsv) pr(L"store\t%ls\t%d\t%lu\t%llu\t%d\t%ls\t%ls\n", c.s.guid.c_str(), c.s.disk, (unsigned long)c.s.partNo, (unsigned long long)(c.s.size >> 20), c.s.snaps, c.s.letter.c_str(), c.state.c_str());
        else {
            const wchar_t* en = c.state == L"inuse" ? L"IN USE (SnapKit uses this one)" : c.state == L"unused" ? L"NOT USED - no snapshots, left by an earlier install (can be removed)" :
                                c.state == L"extra" ? L"extra store - holds snapshots, kept (not deleted)" : L"cannot tell which one is in use - nothing is removed";
            const wchar_t* ar = c.state == L"inuse" ? L"قيد الاستخدام (يستخدمه SnapKit)" : c.state == L"unused" ? L"غير مستخدم - بلا لقطات، من تثبيت سابق (يمكن حذفه)" :
                                c.state == L"extra" ? L"مخزن إضافي - يحتوي على لقطات، يُحتفظ به (لا يُحذف)" : L"لا يمكن معرفة أيها قيد الاستخدام - لن يُحذف شيء";
            pr(L"SnapKit partition: disk %d, partition %lu, %ls, %d snapshot(s)%ls%ls\n  %ls\n  %ls\n", c.s.disk, (unsigned long)c.s.partNo, gb(c.s.size).c_str(), c.s.snaps,
               c.s.letter.empty() ? L"" : L", drive ", c.s.letter.c_str(), en, ar);
        }
    }
    if (!g_opt.tsv && unused) spSay(L"Remove the unused SnapKit partition and give the space back to C: -> Stores & disks, or: snapkit store-part remove-unused --yes",
                                    L"احذف قسم SnapKit غير المستخدم وأرجع المساحة إلى C: -> المخازن والأقراص، أو: snapkit store-part remove-unused --yes");
    return 0;
}
static int cmdStorePartRemoveUnused(bool yes) {
    if (skPeMode() || !secIsAdmin()) { epr(L"ERROR: run as Administrator on the installed Windows.\n"); return 5; }
    if (!yes) { epr(L"ERROR: add --yes (only SnapKit partitions with no snapshots that SnapKit does not use are removed).\n"); return 1; }
    int done = 0, failed = 0;
    for (int round = 0; round < 8; ++round) {                  // one at a time: the partition table changes after each
        auto v = spClassify(); const SpClass* c = nullptr;
        for (auto& x : v) if (x.state == L"unused") { c = &x; break; }
        if (!c) break;
        if (!listImages(c->s.guid + STORE_DIR).empty()) break;  // checked again right before
        pr(L"Removing the unused SnapKit partition (disk %d, partition %lu, %ls, no snapshots)...\n", c->s.disk, (unsigned long)c->s.partNo, gb(c->s.size).c_str());
        SpStore s = c->s; int rc = cmdStorePartDelete(true, &s);
        if (rc == 0) ++done; else { ++failed; break; }
    }
    if (!done && !failed) spSay(L"No unused SnapKit partition - nothing removed.", L"لا يوجد قسم SnapKit غير مستخدم - لم يُحذف شيء.");
    return failed ? 4 : 0;
}
static int cmdStorePartAskUnused() {
    auto v = spClassify(); int n = 0; uint64_t bytes = 0;
    for (auto& c : v) if (c.state == L"unused") { ++n; bytes += c.s.len; }
    for (auto& c : v) if (c.state == L"extra") pr(L"Extra SnapKit store found (disk %d, partition %lu, %d snapshot(s)) - kept and listed, never deleted.\n", c.s.disk, (unsigned long)c.s.partNo, c.s.snaps);
    if (!n) return 0;
    std::wstring q = L"Found " + std::to_wstring(n) + L" unused SnapKit partition(s) (" + gb(bytes) + L", no snapshots) left by an earlier install.\n\n"
        L"Remove the unused SnapKit partition and give the space back to C:?\nThe partition SnapKit uses and your snapshots are not touched.\n\n"
        L"تم العثور على " + std::to_wstring(n) + L" قسم SnapKit غير مستخدم (" + gb(bytes) + L"، بلا لقطات) من تثبيت سابق.\n\n"
        L"هل تريد حذف قسم SnapKit غير المستخدم وإرجاع المساحة إلى C:؟\nلن يُمس القسم الذي يستخدمه SnapKit ولا لقطاتك.";
    pr(L"%ls\n", q.c_str());
    std::wstring hook = skHookEnv(L"SK_TEST_UNUSED_ASK");          // TEST builds: yes | no
    DWORD m = 0; bool console = GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_CHAR && GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &m);
    int a = IDNO;
    if (!hook.empty()) a = hook == L"yes" ? IDYES : IDNO;
    else if (console) a = MessageBoxW(nullptr, q.c_str(), L"SnapKit", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST);
    pr(L"Choice: %ls\n", a == IDYES ? L"remove the unused partition" : L"keep it");
    return a == IDYES ? 10 : 0;
}
static int cmdStorePartDelete(bool yes, const SpStore* pick) {
    if (skPeMode() || !secIsAdmin()) { epr(L"ERROR: run as Administrator on the installed Windows.\n"); return 5; }
    if (!yes) { epr(L"ERROR: this deletes every snapshot on the hidden SnapKit partition. Add --yes.\n"); return 1; }
    auto st = spFindStores(L"");
    if (st.empty()) { spSay(L"No hidden SnapKit snapshot partition was found - nothing to delete.", L"لم يُعثر على قسم لقطات SnapKit المخفي - لا شيء للحذف."); return 3; }
    SpStore s = pick ? *pick : st[0];
    if (!pick) {                                                 // uninstall /delete-snapshots: the store SnapKit uses
        std::vector<std::wstring> g; for (auto& x : st) g.push_back(x.guid);
        std::wstring want = st.size() > 1 ? spPreferredStore(g) : st[0].guid;
        for (auto& x : st) if (x.guid == want) s = x;
    }
    wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH);
    if (!s.letter.empty() && towupper(s.letter[0]) == towupper(win[0])) { epr(L"ERROR: the SNAPSTORE volume is the Windows drive - not deleted.\n"); return 4; }
    // the partition in front of it (or in front of the extended partition it sits in) takes the space back
    uint64_t ref = s.off;
    auto lay = spLayout(s.disk);
    if (lay.empty()) { epr(L"ERROR: cannot read the partition table of disk %d.\n", s.disk); return 4; }
    {   auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data();
        if (s.logical) for (DWORD i = 0; i < L->PartitionCount && i < 4; ++i) {
            auto& e = L->PartitionEntry[i];
            if (spIsContainer(e.Mbr.PartitionType) && (uint64_t)e.StartingOffset.QuadPart <= s.off && s.off < (uint64_t)e.StartingOffset.QuadPart + (uint64_t)e.PartitionLength.QuadPart) ref = (uint64_t)e.StartingOffset.QuadPart;
        }
    }
    std::wstring prevLetter; uint64_t prevEnd = 0;
    for (auto& v : enumVolumes()) {
        if (v.letter.empty() || v.guidPath == s.guid) continue;
        int dk = -1; PARTITION_INFORMATION_EX pi{};
        if (!spVolPart(v.guidPath, dk, pi) || dk != s.disk) continue;
        uint64_t end = (uint64_t)pi.StartingOffset.QuadPart + (uint64_t)pi.PartitionLength.QuadPart;
        if (end <= ref && end > prevEnd) { prevEnd = end; prevLetter = v.letter; }
    }
    // anything (another partition) between that drive and the store?
    {   auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data();
        for (DWORD i = 0; i < L->PartitionCount; ++i) {
            auto& e = L->PartitionEntry[i];
            if (e.PartitionLength.QuadPart <= 0 || (s.mbr && (e.Mbr.PartitionType == 0 || spIsContainer(e.Mbr.PartitionType)))) continue;
            uint64_t o = (uint64_t)e.StartingOffset.QuadPart;
            if (o >= prevEnd && o < ref) { prevLetter.clear(); break; }
        }
    }
    // run 51319103954: diskpart "select volume <letter>" does not see a letter on a HIDDEN partition (type 0x27 / GPT
    // recovery), so the partition is deleted by disk + partition number, after checking that number is still the store
    // (same start offset): PowerShell Remove-Partition first (Windows 8+), diskpart by number as the fallback (Windows 7)
    uint64_t before = prevLetter.empty() ? 0 : spVolSize(prevLetter + L"\\");
    pr(L"Deleting the hidden SnapKit partition (disk %d, partition %lu, %ls, %d snapshot(s))...\n", s.disk, (unsigned long)s.partNo, gb(s.len).c_str(), s.snaps);
    std::string out;
    if (!s.letter.empty()) DeleteVolumeMountPointW((s.letter.substr(0, 2) + L"\\").c_str());
    {   std::wstring ps = L"$p = Get-Partition -DiskNumber " + std::to_wstring(s.disk) + L" -PartitionNumber " + std::to_wstring(s.partNo) +
                          L" -ErrorAction Stop; if ($p.Offset -ne " + std::to_wstring(s.off) + L") { exit 9 }; $p | Remove-Partition -Confirm:$false -ErrorAction Stop";
        runProcess(L"\"" + spSys(L"WindowsPowerShell\\v1.0\\powershell.exe") + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + ps + L"\"", &out);
    }
    if (fileExists(s.guid)) {
        bool same = false; auto l2 = spLayout(s.disk);
        if (!l2.empty()) { auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)l2.data(); for (DWORD i = 0; i < L->PartitionCount; ++i) if (L->PartitionEntry[i].PartitionNumber == s.partNo && (uint64_t)L->PartitionEntry[i].StartingOffset.QuadPart == s.off) same = true; }
        if (same) { out += "\r\n(diskpart)\r\n"; spDiskpart({L"select disk " + std::to_wstring(s.disk), L"select partition " + std::to_wstring(s.partNo), L"delete partition override"}, out); }
    }
    bool gone = !fileExists(s.guid);
    for (int w = 0; w < 10 && !gone; ++w) { Sleep(500); gone = !fileExists(s.guid); }
    if (!gone) {
        epr(L"ERROR: the partition could not be deleted:\n%ls\n", fromUtf8(out).c_str());
        spSay(L"The SnapKit partition was NOT deleted - your snapshots are still there.", L"لم يُحذف قسم SnapKit - لقطاتك ما زالت موجودة.");
        return 4;
    }
    // an extended partition that is empty now goes too (else the drive in front cannot grow into the space)
    if (s.logical) {
        if (!spHasLogical(s.disk)) {
            int prc = spDropEmptyExtended(s.disk);
            pr(L"Empty extended partition %ls.\n", prc == 0 ? L"removed" : L"could not be removed");
        }
    }
    if (!prevLetter.empty()) {
        out.clear();
        spDiskpart({L"select volume " + prevLetter.substr(0, 1), L"extend noerr"}, out);
        uint64_t after = spVolSize(prevLetter + L"\\");
        if (after > before) {
            std::wstring en = L"Done: the SnapKit partition and all its snapshots were deleted. " + prevLetter + L" got the space back (" + gb(before) + L" -> " + gb(after) + L").";
            std::wstring ar = L"تم: حُذف قسم SnapKit وكل لقطاته. استعاد القرص " + prevLetter + L" المساحة (" + gb(before) + L" -> " + gb(after) + L").";
            spSay(en.c_str(), ar.c_str());
            return 0;
        }
    }
    std::wstring en = L"Done: the SnapKit partition and all its snapshots were deleted. The space (" + gb(s.len) + L") is now free space on disk " + std::to_wstring(s.disk) +
                      L"; it could not be added to a drive automatically. Open Disk Management (diskmgmt.msc) to use it.";
    std::wstring ar = L"تم: حُذف قسم SnapKit وكل لقطاته. المساحة (" + gb(s.len) + L") أصبحت غير مستخدمة على القرص " + std::to_wstring(s.disk) +
                      L" ولم يمكن إضافتها إلى قرص تلقائياً. افتح إدارة الأقراص (diskmgmt.msc) لاستخدامها.";
    spSay(en.c_str(), ar.c_str());
    return 0;
}
static int cmdStorePart(const std::vector<std::wstring>& a, bool yes) {
    std::wstring sub = a.empty() ? L"find" : lower(a[0]);
    std::wstring arg1 = a.size() > 1 ? a[1] : L"";
    if (sub == L"find") {
        auto st = spFindStores(arg1.empty() ? L"" : normLetter(arg1));
        if (st.empty()) { if (g_opt.tsv) pr(L"none\n"); else pr(L"No hidden SnapKit store partition on this PC.\n"); return 3; }
        // two stores fix (2026-12-24, gap from New 3): a full reinstall on a PC with TWO SnapKit partitions (a leftover of an
        // earlier install) must reuse the one with the snapshots, not whichever is on the near disk / listed first:
        // the one the SnapKit Restore boot entry uses first, then the one holding the most snapshots (ties keep the old order)
        std::stable_sort(st.begin(), st.end(), [](const SpStore& a, const SpStore& b) {
            bool ab = spIsBootStore(a.guid, a.letter), bb = spIsBootStore(b.guid, b.letter);
            if (ab != bb) return ab;
            return a.snaps > b.snaps;
        });
        auto& s = st[0];
        if (g_opt.tsv) { pr(L"found\t%ls\t%d\t%llu\t%llu\t%d\t%ls\t%lu\n", s.guid.c_str(), s.disk, (unsigned long long)(s.size >> 20), (unsigned long long)(s.freeB >> 20), s.snaps, s.logical ? L"logical" : L"primary", (unsigned long)s.partNo); return 0; }
        pr(L"SnapKit store partition: %ls  disk %d  %ls (%ls free)  %d snapshot(s)%ls\n", s.guid.c_str(), s.disk, gb(s.size).c_str(), gb(s.freeB).c_str(), s.snaps, s.logical ? L"  logical drive" : L"");
        return 0;
    }
    if (sub == L"plan") {
        if (arg1.empty()) { epr(L"usage: snapkit store-part plan <X:>\n"); return 1; }
        int disk = diskNumberOf(normLetter(arg1));
        auto lay = disk < 0 ? std::vector<uint8_t>() : spLayout(disk);
        if (lay.empty()) { pr(L"primary\n"); return 0; }                 // unknown: the old way (primary, then logical)
        auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data();
        if (L->PartitionStyle != PARTITION_STYLE_MBR) { pr(L"primary\n"); return 0; }
        int used = 0; bool ext = false;
        for (DWORD i = 0; i < L->PartitionCount && i < 4; ++i) { BYTE t = L->PartitionEntry[i].Mbr.PartitionType; if (t) { ++used; if (spIsContainer(t)) ext = true; } }
        const wchar_t* r = used < 3 ? L"primary" : (ext ? (used < 4 ? L"primary" : L"logical") : (used == 3 ? L"extended" : L"full"));
        pr(L"%ls\n", r);
        return wcscmp(r, L"full") == 0 ? 7 : 0;
    }
    if (sub == L"kept") {
        auto st = spFindStores(L"");
        if (st.empty()) return 0;
        std::wstring en = L"Your snapshots were KEPT: the hidden SnapKit partition (" + gb(st[0].size) + L", " + std::to_wstring(st[0].snaps) +
            L" snapshot(s)) is still on disk " + std::to_wstring(st[0].disk) + L". Install SnapKit again and it uses them again. To delete them and give the space back to C:, "
            L"run the uninstall again and choose \"Also delete all snapshots\" (or run: uninstall.cmd /delete-snapshots).";
        std::wstring ar = L"تم الاحتفاظ بلقطاتك: قسم SnapKit المخفي (" + gb(st[0].size) + L"، " + std::to_wstring(st[0].snaps) +
            L" لقطة) ما زال على القرص " + std::to_wstring(st[0].disk) + L". عند تثبيت SnapKit من جديد يستخدمها مرة أخرى. لحذفها وإرجاع المساحة إلى C:، "
            L"شغّل إزالة التثبيت مرة أخرى واختر \"احذف أيضاً كل اللقطات\" (أو شغّل: uninstall.cmd /delete-snapshots).";
        spSay(en.c_str(), ar.c_str());
        return 0;
    }
    if (sub == L"ask-uninstall") {
        auto st = spFindStores(L"");
        if (st.empty()) return 0;
        std::wstring hook = skHookEnv(L"SK_TEST_UNINSTALL_ASK");       // TEST builds: keep | delete | delete-no (answer of the 2nd window)
        DWORD m = 0; bool console = GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_CHAR && GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &m);
        if (hook.empty() && !console) return 0;                       // no one to ask (script / scheduled): keep
        std::wstring n = std::to_wstring(st[0].snaps), g = gb(st[0].size);
        std::wstring q1 = L"SnapKit will be removed from this PC.\n\nYour snapshots are KEPT on the hidden SnapKit partition (" + g + L", " + n +
            L" snapshot(s)), so you can use them again if you install SnapKit later.\n\nAlso delete all snapshots and give the space back to C:?\n"
            L"  Yes = delete all snapshots\n  No = keep them (recommended)\n\n"
            L"ستتم إزالة SnapKit من هذا الجهاز.\n\nسيتم الاحتفاظ بلقطاتك على قسم SnapKit المخفي (" + g + L"، " + n +
            L" لقطة)، لتستخدمها مرة أخرى إذا ثبّتّ SnapKit لاحقاً.\n\nهل تريد أيضاً حذف كل اللقطات وإرجاع المساحة إلى C:؟\n"
            L"  نعم = احذف كل اللقطات\n  لا = احتفظ بها (موصى به)";
        std::wstring q2 = L"Delete ALL " + n + L" snapshot(s) for good?\nThey cannot be restored afterwards.\n\nهل تريد حذف كل اللقطات (" + n + L") نهائياً؟\nلا يمكن استعادتها بعد ذلك.";
        pr(L"%ls\n", q1.c_str());
        int a1, a2 = IDNO;
        if (!hook.empty()) a1 = hook == L"keep" ? IDNO : IDYES;
        else a1 = MessageBoxW(nullptr, q1.c_str(), L"SnapKit - uninstall / إزالة التثبيت", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST);
        if (a1 == IDYES) {
            pr(L"%ls\n", q2.c_str());
            if (!hook.empty()) a2 = hook == L"delete" ? IDYES : IDNO;
            else a2 = MessageBoxW(nullptr, q2.c_str(), L"SnapKit - delete snapshots / حذف اللقطات", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST);
        }
        pr(L"Choice: %ls\n", a2 == IDYES ? L"delete all snapshots" : L"keep the snapshots");
        return a2 == IDYES ? 10 : 0;
    }
    if (sub == L"reuse-note") {                                    // install.cmd: EN + AR line when the old store is used again
        auto st = spFindStores(L"");
        if (st.empty()) return 3;
        std::wstring n = std::to_wstring(st[0].snaps);
        spSay((L"Found the SnapKit snapshot store from an earlier install - using it again (" + n + L" snapshots kept). C: is not made smaller.").c_str(),
              (L"تم العثور على مخزن لقطات SnapKit من تثبيت سابق - سيُستخدم مرة أخرى (تم الاحتفاظ بـ " + n + L" لقطة). لن يتم تصغير C:.").c_str());
        uint64_t want = arg1.empty() ? 0 : (uint64_t)_wtoi64(arg1.c_str());
        if (want && (st[0].size >> 30) + 1 < want) {
            std::wstring have = gb(st[0].size), w = std::to_wstring(want);
            spSay((L"  The old store is " + have + L", smaller than the " + w + L" GB you chose - it is used as it is. For a bigger store: uninstall with \"Also delete all snapshots\", then install again.").c_str(),
                  (L"  المخزن القديم حجمه " + have + L"، أصغر من " + w + L" GB التي اخترتها - سيُستخدم كما هو. لمخزن أكبر: أزل التثبيت مع \"احذف أيضاً كل اللقطات\" ثم ثبّت من جديد.").c_str());
        }
        return 0;
    }
    if (sub == L"delete") return cmdStorePartDelete(yes);
    if (sub == L"list") return cmdStorePartList();
    if (sub == L"remove-unused") return cmdStorePartRemoveUnused(yes);
    if (sub == L"ask-unused") return cmdStorePartAskUnused();
    if (sub == L"drop-empty-extended") {                           // install.cmd: an extended partition it made, when the logical drive failed
        if (skPeMode() || !secIsAdmin() || arg1.empty()) return 5;
        int disk = diskNumberOf(normLetter(arg1)); if (disk < 0) return 4;
        return spDropEmptyExtended(disk) == 0 ? 0 : 4;
    }
    epr(L"usage: snapkit store-part find [X:] [--tsv] | plan <X:> | reuse-note [GB] | kept | ask-uninstall | delete --yes | list [--tsv] | ask-unused | remove-unused --yes\n");
    return 1;
}
// GUI "restore the Windows drive": boot once into the SnapKit Restore entry (bcdedit /bootsequence)
static int cmdRestoreAtBoot() {
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring dir = exe; dir = dir.substr(0, dir.find_last_of(L'\\'));
    wchar_t pf[MAX_PATH] = {0}; GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
    std::vector<uint8_t> b;
    if (!readBytes(dir + L"\\bootentry.txt", b) && !readBytes(std::wstring(pf) + L"\\SnapKit\\bootentry.txt", b)) {
        epr(L"ERROR: the SnapKit Restore boot entry is not installed (bootentry.txt missing). Run SnapKitSetup.\n"); return 4;
    }
    std::string g(b.begin(), b.end());
    size_t s0 = g.find('{'), s1 = g.find('}');
    if (s0 == std::string::npos || s1 == std::string::npos || s1 < s0) { epr(L"ERROR: bad bootentry.txt\n"); return 4; }
    std::wstring guid = fromUtf8(g.substr(s0, s1 - s0 + 1));
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::string out;
    int rc = runProcess(L"\"" + std::wstring(sys) + L"\\bcdedit.exe\" /bootsequence " + guid, &out);
    pr(L"%ls", fromUtf8(out).c_str());
    if (rc != 0) { epr(L"ERROR: bcdedit /bootsequence failed (%d).\n", rc); return 4; }
    pr(L"The next start boots once into SnapKit Restore (%ls). Restart the PC to restore the Windows drive.\n", guid.c_str());
    return 0;
}
static int cmdStoreEncrypt(const std::wstring& storeOpt, const std::wstring& onoff) {
    std::wstring dir = resolveStoreDir(storeOpt);
    if (onoff == L"on") {
        SkAuth a;
        if (!loadAuth(a) || !(a.flags & AF_PASSWORD)) { epr(L"ERROR: set a restore password first ('snapkit password set').\n"); return 20; }
        const char t[] = "New snapshots in this store are encrypted (AES-256-GCM).\r\n";
        if (!writeBytes(dir + L"\\encrypt.on", t, sizeof(t) - 1)) die(L"write encrypt.on");
        pr(L"Encryption ON for new snapshots in %ls\n", dir.c_str());
    } else { DeleteFileW((dir + L"\\encrypt.on").c_str()); pr(L"Encryption OFF for new snapshots in %ls\n", dir.c_str()); }
    return 0;
}

// built-in crypto self test (CI): SHA-256, PBKDF2 (CNG vs own), AES-GCM (NIST vectors + tamper), ECDSA, base32
// ---------------------------------------------------------------- 0.5b commands: store map / plan / move, space, NAS
static int diskOfPath(const std::wstring& p) {
    if (isUnc(p)) return -1;
    std::wstring v = volumeOf(p);
    return v.empty() ? -1 : diskNumberOf(v);
}
// canonical form of a store folder: "\\?\volume{guid}\rel" (lower case) or the UNC path
static std::wstring canonDir(const std::wstring& d) {
    if (isUnc(d)) return lower(nasStoreDir(d));
    wchar_t vp[MAX_PATH] = {0};
    std::wstring v = volumeOf(d);
    if (v.empty() || !GetVolumePathNameW(d.c_str(), vp, MAX_PATH)) return lower(d);
    std::wstring rel = d.substr(std::min(d.size(), wcslen(vp)));
    return lower(v + rel);
}
static std::wstring storeArg(const std::wstring& a) {          // "E:" / "E:\x" / UNC / volume path / "default"
    if (_wcsicmp(a.c_str(), L"default") == 0 || _wcsicmp(a.c_str(), L"auto") == 0) return resolveStoreDir(L"auto");
    if (isUnc(a)) return nasStoreDir(a);
    if (a.size() <= 3 && a.size() >= 2 && a[1] == L':') return normLetter(a) + L"\\" + STORE_DIR;
    std::wstring r = a; while (r.size() > 3 && r.back() == L'\\') r.pop_back();
    if (r.rfind(L"\\\\?\\Volume", 0) == 0 && r.find(L'\\', 4) == r.size() - 1) r += STORE_DIR;
    return r;
}
static int cmdStoreMap(const std::vector<std::wstring>& a) {
    auto m = loadStoreMap();
    if (a.size() >= 2) {
        std::wstring d = normLetter(a[0]);
        if (_wcsicmp(a[1].c_str(), L"auto") == 0 || _wcsicmp(a[1].c_str(), L"clear") == 0) { m.erase(d); pr(L"%ls: default store again.\n", d.c_str()); }
        else {
            std::wstring dir = storeArg(a[1]);
            if (!nasReady(dir) || !fileExists(dir + L"\\" + STORE_MARK)) { epr(L"ERROR: %ls is not a SnapKit store (run store-init / nas-add first).\n", dir.c_str()); return 4; }
            std::wstring v = volumeOf(dir);
            m[d] = isUnc(dir) || v.empty() ? dir : canonDir(dir);
            pr(L"Snapshots of %ls go to %ls\n", d.c_str(), m[d].c_str());
        }
        saveStoreMap(m);
        return 0;
    }
    if (m.empty()) pr(L"No per-drive stores: every drive uses the default store.\n");
    for (auto& kv : m) pr(g_opt.tsv ? L"%ls\t%ls\n" : L"%ls -> %ls\n", kv.first.c_str(), kv.second.c_str());
    return 0;
}
// 2-disk PC: C: snapshots on disk 2, D: snapshots on disk 1, so one dead disk never takes its own snapshots
static int cmdStorePlan(std::vector<std::wstring> drives) {
    if (drives.empty()) drives = autoDrives();
    std::vector<std::pair<std::wstring, int>> stores;
    for (auto& s : allStores()) if (!isUnc(s)) stores.push_back({s, diskOfPath(s)});
    std::set<int> protDisks;
    for (auto& d : drives) protDisks.insert(diskNumberOf(normLetter(d)));
    if (g_opt.initStores && protDisks.size() >= 2) {      // setup (cross-store): a store folder on every protected disk that has none yet
        std::set<int> withStore; for (auto& s : stores) withStore.insert(s.second);
        for (auto& dr : drives) {
            std::wstring d = normLetter(dr); int disk = diskNumberOf(d);
            if (disk < 0 || withStore.count(disk)) continue;
            if (cmdStoreInit(d, false) == 0) withStore.insert(disk);
        }
        stores.clear();
        for (auto& s : allStores()) if (!isUnc(s)) stores.push_back({s, diskOfPath(s)});
    }
    auto m = loadStoreMap();
    int missing = 0;
    pr(g_opt.tsv ? L"" : L"Drive  Disk  ->  Store disk  Store\n");
    for (auto& dr : drives) {
        std::wstring d = normLetter(dr); int disk = diskNumberOf(d);
        const std::pair<std::wstring, int>* pick = nullptr; std::wstring mode = L"same-disk";
        for (auto& s : stores) if (s.second != disk && s.second >= 0 && protDisks.count(s.second)) { pick = &s; mode = L"cross"; break; }
        if (!pick) for (auto& s : stores) if (s.second != disk && s.second >= 0) { pick = &s; mode = L"other-disk"; break; }
        if (!pick) for (auto& s : stores) if (s.second == disk) { pick = &s; mode = L"same-disk"; break; }
        if (g_opt.tsv) pr(L"%ls\t%d\t%d\t%ls\t%ls\n", d.c_str(), disk, pick ? pick->second : -1, pick ? pick->first.c_str() : L"", pick ? mode.c_str() : L"none");
        else if (pick) pr(L"%-5ls  %-4d  ->  %-10d  %ls  (%ls)\n", d.c_str(), disk, pick->second, pick->first.c_str(), mode.c_str());
        else { pr(L"%-5ls  %-4d  ->  no store yet: SnapKitSetup creates a hidden store partition on another disk\n", d.c_str(), disk); ++missing; }
        if (g_opt.apply && pick) m[d] = canonDir(pick->first);
    }
    if (protDisks.size() >= 2 && !g_opt.tsv) pr(L"Two or more disks: cross-store is the default (each drive's snapshots live on another disk).\n");
    if (g_opt.apply) { saveStoreMap(m); pr(L"Store plan applied.\n"); }
    return missing ? 4 : 0;
}
static bool verifyOwn(const std::wstring& path, std::wstring& err) {
    Img im;
    if (!openImg(path, im, err, true, true, AM_LENIENT)) return false;   // sec fix 5: a store move copies old / other-PC snapshots as they are
    std::vector<MapEnt> map;
    if (im.H.version == SK_VERSION3 && !loadMap(im, map, err)) return false;
    std::vector<uint8_t> payload(im.H.chunkSize + MAX_STORED_EXTRA), raw(im.H.chunkSize);
    for (size_t q = 0; q < im.recs.size(); ++q) {
        auto& r = im.recs[q];
        SkRecord rec;
        if (!readRec(im, r.second, rec, payload)) { err = L"cannot read a record"; return false; }
        if (const wchar_t* e = recVerify(im, q, rec, payload.data())) { err = e; return false; }
        if (const wchar_t* e = decodeChunk(im.H, im.gcm.get(), rec, payload.data(), raw.data())) { err = e; return false; }
        if (!map.empty() && (xxh64(raw.data(), rec.rawSize) != map[(size_t)rec.index].hash || pCrc(0, raw.data(), rec.rawSize) != map[(size_t)rec.index].crc)) { err = L"fingerprint mismatch"; return false; }
    }
    return true;
}
// copy + verify every snapshot to another disk, switch the default, then free the old store
static int cmdStoreMove(const std::wstring& srcArg, const std::wstring& dstArg) {
    std::wstring src = storeArg(srcArg), dst = storeArg(dstArg);
    if (!nasReady(src) || !fileExists(src)) { epr(L"ERROR: source store %ls not found.\n", src.c_str()); return 4; }
    if (canonDir(src) == canonDir(dst)) { epr(L"ERROR: source and destination are the same store.\n"); return 4; }
    if (!isUnc(dst)) {
        std::wstring root = dst.substr(0, 3);
        if (dst.size() >= 2 && dst[1] == L':') {
            if (!fileExists(root)) { epr(L"ERROR: drive %ls not found.\n", root.c_str()); return 4; }
            wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
            if (towupper(win[0]) == towupper(dst[0])) { epr(L"ERROR: %lc: is the Windows drive. Move the store to another disk.\n", dst[0]); return 4; }
            std::wstring fs = fsOf(root);
            if (_wcsnicmp(fs.c_str(), L"FAT", 3) == 0 || fs.empty()) { epr(L"ERROR: %ls is %ls - format it as NTFS first.\n", root.c_str(), fs.empty() ? L"unformatted" : fs.c_str()); return 4; }
        }
    } else if (!nasReady(dst)) { epr(L"ERROR: cannot reach %ls (add it with nas-add first).\n", dst.c_str()); return 4; }
    if (!writeMarker(dst)) { epr(L"ERROR: cannot write to %ls\n", dst.c_str()); return 4; }
    auto imgs = listImages(src);
    uint64_t total = 0;
    for (auto& e : imgs) { WIN32_FILE_ATTRIBUTE_DATA d; if (GetFileAttributesExW(e.path.c_str(), GetFileExInfoStandard, &d)) total += ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow; }
    if (freeBytesOf(dst) < total + (64ull << 20)) { epr(L"ERROR: %ls has %ls free, the snapshots need %ls.\n", dst.c_str(), gb(freeBytesOf(dst)).c_str(), gb(total).c_str()); return 27; }
    pr(L"Moving %zu snapshot(s) (%ls) from %ls to %ls\n", imgs.size(), gb(total).c_str(), src.c_str(), dst.c_str());
    std::vector<std::wstring> moved;
    for (auto& e : imgs) {
        std::wstring name = nameOf(e.path), part = dst + L"\\" + name + L".part", fin = dst + L"\\" + name;
        pr(L"  copy %ls ... ", name.c_str());
        if (!CopyFileW(e.path.c_str(), part.c_str(), FALSE)) { pr(L"\n"); epr(L"ERROR: copy failed (error %lu). The old store is unchanged.\n", GetLastError()); return 27; }
        std::wstring err;
        if (!verifyOwn(part, err)) { pr(L"\n"); epr(L"ERROR: the copy of %ls does not verify (%ls). The old store is unchanged.\n", name.c_str(), err.c_str()); DeleteFileW(part.c_str()); return 8; }
        if (!MoveFileExW(part.c_str(), fin.c_str(), MOVEFILE_REPLACE_EXISTING)) { epr(L"ERROR: rename failed.\n"); return 27; }
        pr(L"verified\n");
        moved.push_back(e.path);
    }
    for (auto f : {L"auth.dat", L"exclude.txt", L"encrypt.on"}) if (fileExists(src + L"\\" + f)) CopyFileW((src + L"\\" + f).c_str(), (dst + L"\\" + f).c_str(), FALSE);
    authSyncDir(dst);                           // sec fix 3: the new store is registered for the restore system
    // switch: default store and per-drive map entries that pointed to the old store
    std::wstring cs = canonDir(src), cdst = isUnc(dst) ? dst : canonDir(dst);
    std::wstring eff = readDefaultStore();
    bool wasDefault = (!eff.empty() && canonDir(eff) == cs) || (eff.empty() && canonDir(resolveStoreDir(L"auto")) == cs);
    if (wasDefault) { writeDefaultStore(cdst); pr(L"Default store is now %ls\n", cdst.c_str()); }
    auto m = loadStoreMap(); bool mc = false;
    for (auto& kv : m) if (canonDir(kv.second) == cs) { kv.second = cdst; mc = true; pr(L"Snapshots of %ls now go to %ls\n", kv.first.c_str(), cdst.c_str()); }
    if (mc) saveStoreMap(m);
    if (g_opt.keepOld) { pr(L"Done. The old copies were kept (--keep-old).\n"); return 0; }
    uint64_t freed = 0;
    for (auto& p : moved) {
        WIN32_FILE_ATTRIBUTE_DATA d;
        if (GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) {
            if (d.dwFileAttributes & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(p.c_str(), d.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            if (DeleteFileW(p.c_str())) freed += ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
        }
    }
    bool hiddenStore = false;
    for (auto& v : enumVolumes()) if (_wcsicmp(v.label.c_str(), STORE_LABEL) == 0 && canonDir(v.guidPath + STORE_DIR) == cs) hiddenStore = true;
    if (!hiddenStore) { DeleteFileW((src + L"\\" + STORE_MARK).c_str()); for (auto f : {L"auth.dat", L"exclude.txt", L"encrypt.on"}) DeleteFileW((src + L"\\" + f).c_str()); RemoveDirectoryW(src.c_str()); }
    pr(L"Done: %zu snapshot(s) moved and verified, %ls freed on the old store.\n", moved.size(), gb(freed).c_str());
    return 0;
}
static int cmdSpace(const std::wstring& storeOpt) {
    int rc = 0;
    for (auto& d : readStores(storeOpt)) if (checkStoreSpace(d, g_opt.notify, true)) rc = 31;
    return rc;
}
static std::wstring nasPasswordInput() {
    std::wstring p;
    if (envPassword(L"SK_NAS_PASSWORD", p)) return p;
    if (stdinIsConsole() && readHidden(L"Password for the network share: ", p)) return p;
    return L"";
}
static int cmdNasAdd(const std::wstring& uncIn, bool makeDefault, const std::wstring& passArg, bool havePass) {
    std::wstring unc = uncIn; while (unc.size() > 2 && unc.back() == L'\\') unc.pop_back();
    if (!isUnc(unc) || unc.find(L'\\', 2) == std::wstring::npos) { epr(L"ERROR: give the share as \\\\server\\share or \\\\server\\share\\folder\n"); return 1; }
    NasEntry e{unc, g_opt.user, havePass ? passArg : (g_opt.user.empty() ? L"" : nasPasswordInput())};
    DWORD rc = nasConnect(e);
    if (rc) { epr(L"ERROR: cannot connect to %ls (Windows error %lu - check the user name, password and that the share exists).\n", shareRoot(unc).c_str(), rc); return 4; }
    std::wstring dir = nasStoreDir(unc);
    CreateDirectoryW(unc.c_str(), nullptr);
    if (!writeMarker(dir)) { epr(L"ERROR: cannot write to %ls (error %lu) - the user needs write access.\n", dir.c_str(), GetLastError()); return 4; }
    auto all = loadNas();
    all.erase(std::remove_if(all.begin(), all.end(), [&](const NasEntry& x) { return _wcsicmp(x.unc.c_str(), unc.c_str()) == 0; }), all.end());
    all.push_back(e);
    if (!saveNas(all)) { epr(L"ERROR: could not save the credentials (DPAPI).\n"); return 4; }
    SecureZeroMemory(&e.pass[0], e.pass.size() * sizeof(wchar_t));
    copyStoreSideFiles(dir);
    if (makeDefault) { writeDefaultStore(dir); pr(L"Default store for new snapshots: %ls\n", dir.c_str()); }
    if (!g_opt.forDrive.empty()) { auto m = loadStoreMap(); m[normLetter(g_opt.forDrive)] = dir; saveStoreMap(m); pr(L"Snapshots of %ls go to %ls\n", normLetter(g_opt.forDrive).c_str(), dir.c_str()); }
    pr(L"NAS store ready: %ls (%ls free). Credentials saved encrypted (DPAPI, this PC only).\n", dir.c_str(), gb(freeBytesOf(dir)).c_str());
    return 0;
}
static int cmdNasList() {
    auto all = loadNas();
    if (all.empty() && !g_opt.tsv) pr(L"No network stores.\n");
    for (auto& e : all) {
        bool ok = nasReady(nasStoreDir(e.unc));
        pr(g_opt.tsv ? L"%ls\t%ls\t%ls\n" : L"%ls  user %ls  %ls\n", e.unc.c_str(), e.user.empty() ? L"(current)" : e.user.c_str(), ok ? L"reachable" : L"NOT reachable");
    }
    return 0;
}
static int cmdNasRemove(const std::wstring& uncIn) {
    std::wstring unc = uncIn; while (unc.size() > 2 && unc.back() == L'\\') unc.pop_back();
    auto all = loadNas(); size_t n = all.size();
    all.erase(std::remove_if(all.begin(), all.end(), [&](const NasEntry& x) { return _wcsicmp(x.unc.c_str(), unc.c_str()) == 0; }), all.end());
    if (all.size() == n) { epr(L"ERROR: %ls is not a saved network store.\n", unc.c_str()); return 1; }
    if (!saveNas(all)) { epr(L"ERROR: cannot update the saved network stores.\n"); return 4; }
    WNetCancelConnection2W(shareRoot(unc).c_str(), 0, TRUE);
    pr(L"Network store removed (the snapshots on the share were not deleted).\n");
    return 0;
}

// ---------------------------------------------------------------- 0.5b Disk Health Guard (SMART)
static int cmdHealth() {
    int worst = sksmart::OK, disks = 0;
    std::wstring logText;
    for (int i = 0; i < 64; ++i) {
        sksmart::DiskHealth d;
        if (!sksmart::readDisk(i, d)) continue;
        ++disks;
        std::wstring findings;
        for (auto& f : d.findings) { if (!findings.empty()) findings += L"; "; findings += fromUtf8(f.text); }
        std::wstring stName = fromUtf8(sksmart::statusName(d.status)), src = fromUtf8(d.source), note = fromUtf8(d.note);
        if (g_opt.tsv) pr(L"%d\t%ls\t%ls\t%ls\t%d\t%llu\t%ls\n", i, stName.c_str(), src.c_str(), d.model.c_str(), d.tempC,
                          (unsigned long long)d.powerOnHours, d.status == sksmart::UNKNOWN ? note.c_str() : findings.c_str());
        else {
            pr(L"Disk %d  %-28ls %-5ls %-10ls  %-8ls", i, d.model.c_str(), busName(d.bus), gb(d.sizeBytes).c_str(), stName.c_str());
            if (d.status == sksmart::UNKNOWN) pr(L"  %ls\n", note.c_str());
            else {
                if (d.tempC >= 0) pr(L"  temp %d C", d.tempC);
                if (d.powerOnHours) pr(L"  power-on %llu h", (unsigned long long)d.powerOnHours);
                pr(L"  (%ls)\n", src.c_str());
                for (auto& f : d.findings) pr(L"    %ls: %ls\n", f.level >= 2 ? L"FAILING" : L"WARNING", fromUtf8(f.text).c_str());
            }
        }
        if (d.status > worst) worst = d.status;
        logText += L"disk " + std::to_wstring(i) + L" " + fromUtf8(sksmart::statusName(d.status)) + (findings.empty() ? L"" : L" (" + findings + L")") + L"; ";
        if (d.status >= sksmart::WARNING && (g_opt.notify || g_opt.logToFile))
            notifyUser(L"Disk Health Guard: disk " + std::to_wstring(i) + L" (" + d.model + L") is " + fromUtf8(sksmart::statusName(d.status)) + L": " + findings +
                       L". Copy important files now, keep a snapshot on ANOTHER disk (snapkit store-move / store-plan) and replace this disk.", g_opt.notify);
    }
    if (!g_opt.tsv) pr(disks ? L"%d disk(s) checked. SMART is read with Windows' own IOCTLs (no driver).\n" : L"No disks found (run as Administrator).\n", disks);
    if (g_opt.logToFile) {
        SYSTEMTIME st; GetLocalTime(&st); wchar_t ts[40]; swprintf(ts, 40, L"%04u-%02u-%02u %02u:%02u  ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
        HANDLE h = CreateFileW((pdDir() + L"\\health.log").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) { std::string u = toUtf8(ts + logText + L"\r\n"); DWORD w; WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(h); }
    }
    return worst == sksmart::FAILING ? 33 : worst == sksmart::WARNING ? 32 : 0;
}

// ---------------------------------------------------------------- 0.5b scheduled tasks (Task Scheduler XML via schtasks; no service)
static std::wstring xmlEsc(const std::wstring& s) {
    std::wstring r;
    for (wchar_t c : s) { if (c == L'&') r += L"&amp;"; else if (c == L'<') r += L"&lt;"; else if (c == L'>') r += L"&gt;"; else if (c == L'"') r += L"&quot;"; else r += c; }
    return r;
}
static const wchar_t* TASK_NAMES[][2] = { {L"snapshot", L"SnapKit Daily Snapshot"}, {L"verify", L"SnapKit Weekly Verify"}, {L"health", L"SnapKit Health Check"} };
static std::wstring taskName(const std::wstring& kind) { for (auto& t : TASK_NAMES) if (kind == t[0]) return t[1]; return L""; }
// ---- sec fix 18 (audit M7): a SYSTEM task must start SnapKit from a place normal users cannot change.
// SIDs that count as "admin": Administrators, SYSTEM, TrustedInstaller (and OWNER RIGHTS when the owner is one of them).
static bool skAdminSid(PSID s) {
    if (!s || !IsValidSid(s)) return false;
    static BYTE adm[SECURITY_MAX_SID_SIZE], sys[SECURITY_MAX_SID_SIZE]; static PSID ti = nullptr; static bool init = false;
    if (!init) { DWORD n = sizeof(adm); CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm, &n); n = sizeof(sys); CreateWellKnownSid(WinLocalSystemSid, nullptr, sys, &n);
                 ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &ti); init = true; }
    return EqualSid(s, (PSID)adm) || EqualSid(s, (PSID)sys) || (ti && EqualSid(s, ti));
}
// true when someone who is not an admin could change this file / put a file into this folder ("" reason = safe)
static bool skNonAdminCanWrite(const std::wstring& path, bool dir, std::wstring& who) {
    PSID owner = nullptr; PACL dacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS) { who = L"(cannot read permissions)"; return true; }
    auto name = [](PSID s) { wchar_t n[256], d[256]; DWORD a = 256, b = 256; SID_NAME_USE u; std::wstring r;
        if (LookupAccountSidW(nullptr, s, n, &a, d, &b, &u)) r = std::wstring(d) + (d[0] ? L"\\" : L"") + n; else { LPWSTR ss = nullptr; if (ConvertSidToStringSidW(s, &ss)) { r = ss; LocalFree(ss); } }
        return r; };
    bool bad = false;
    if (!dacl) { who = L"Everyone (no permissions set)"; bad = true; }
    else if (!skAdminSid(owner)) { who = L"owner " + name(owner); bad = true; }
    const DWORD wr = dir ? (FILE_ADD_FILE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE | GENERIC_ALL)
                         : (FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE | GENERIC_ALL);
    static BYTE ownRights[SECURITY_MAX_SID_SIZE]; DWORD on = sizeof(ownRights); CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr, ownRights, &on);
    for (DWORD i = 0; !bad && dacl && i < dacl->AceCount; ++i) {
        ACE_HEADER* h = nullptr; if (!GetAce(dacl, i, (LPVOID*)&h) || !h) continue;
        if (h->AceType != ACCESS_ALLOWED_ACE_TYPE || (h->AceFlags & INHERIT_ONLY_ACE)) continue;
        ACCESS_ALLOWED_ACE* a = (ACCESS_ALLOWED_ACE*)h; PSID s = (PSID)&a->SidStart;
        if (!(a->Mask & wr)) continue;
        if (skAdminSid(s) || (EqualSid(s, (PSID)ownRights) && skAdminSid(owner))) continue;
        who = name(s); bad = true;
    }
    if (sd) LocalFree(sd);
    return bad;
}
// the engine a SYSTEM task may run: the installed one in Program Files, or this one when its folder and file are
// admin-only. "" = none (why says what to do).
static std::wstring skTaskExe(std::wstring& why) {
    wchar_t self[MAX_PATH]; GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring me = self, base = me.substr(me.find_last_of(L'\\') + 1), dir = me.substr(0, me.find_last_of(L'\\'));
    for (const wchar_t* ev : { L"ProgramW6432", L"ProgramFiles" }) {
        wchar_t pf[MAX_PATH] = {0}; if (!GetEnvironmentVariableW(ev, pf, MAX_PATH)) continue;
        std::wstring inst = std::wstring(pf) + L"\\SnapKit\\" + base; std::wstring w2;
        if (fileExists(inst) && !skNonAdminCanWrite(inst, false, w2) && !skNonAdminCanWrite(std::wstring(pf) + L"\\SnapKit", true, w2)) return inst;
    }
    std::wstring w1, w2;
    bool d = skNonAdminCanWrite(dir, true, w1), f = skNonAdminCanWrite(me, false, w2);
    if (!d && !f) return me;
    why = L"SnapKit runs here from " + dir + L", a folder that " + (d ? w1 : w2) + L" can change. A SYSTEM task would then start whatever is put there. "
          L"Install SnapKit with SnapKitSetup (it goes to C:\\Program Files\\SnapKit), or run it from a folder only administrators can change.";
    return L"";
}
static int createTask(const std::wstring& name, const std::wstring& trigger, const std::wstring& args, bool forever = false) {
    std::wstring tw, te = skTaskExe(tw);
    if (te.empty()) { epr(L"ERROR: task \"%ls\" not created. %ls\n", name.c_str(), tw.c_str()); auditWrite(L"task", L"fail(9)", name + L" refused: engine folder not admin-only"); return 9; }
    wchar_t exe[MAX_PATH] = {0}; wcsncpy(exe, te.c_str(), MAX_PATH - 1);
    std::wstring x =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <RegistrationInfo><Author>Anis Ansari</Author><Description>SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com</Description></RegistrationInfo>\r\n"
        L"  <Triggers>" + trigger + L"</Triggers>\r\n"
        L"  <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n"
        L"  <Settings>\r\n"
        L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        L"    <DisallowStartIfOnBatteries>" + std::wstring(forever ? L"false" : L"true") + L"</DisallowStartIfOnBatteries>\r\n"
        L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        L"    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
        L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        L"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n"
        L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        L"    <Enabled>true</Enabled>\r\n"
        L"    <Hidden>false</Hidden>\r\n"
        L"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        L"    <WakeToRun>false</WakeToRun>\r\n"
        L"    <ExecutionTimeLimit>" + std::wstring(forever ? L"PT0S" : L"PT12H") + L"</ExecutionTimeLimit>\r\n"
        L"    <Priority>7</Priority>\r\n"
        L"  </Settings>\r\n"
        L"  <Actions Context=\"Author\"><Exec><Command>" + xmlEsc(exe) + L"</Command><Arguments>" + xmlEsc(args) + L"</Arguments></Exec></Actions>\r\n"
        L"</Task>\r\n";
    // sec fix 2 (H1): the task file goes to the admin-only ProgramData folder under a random name (never a fixed name in
    // %TEMP%, which is C:\Windows\Temp for SYSTEM, where a normal user could plant or swap it before schtasks reads it)
    wchar_t tmp[MAX_PATH]; GetTempPathW(MAX_PATH, tmp);
    std::wstring pdt = pdDir();
    std::wstring f = (pdt.empty() ? std::wstring(tmp) : pdt + L"\\") + L"snapkit-task-" + secRandHex(8) + L".xml";
    std::vector<uint8_t> b{0xFF, 0xFE};
    for (wchar_t c : x) { b.push_back((uint8_t)(c & 0xFF)); b.push_back((uint8_t)(c >> 8)); }
    if (!writeBytes(f, b.data(), b.size())) { epr(L"ERROR: cannot write %ls\n", f.c_str()); return 4; }
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::string out;
    int rc = runProcess(L"\"" + std::wstring(sys) + L"\\schtasks.exe\" /create /f /tn \"" + name + L"\" /xml \"" + f + L"\"", &out);
    DeleteFileW(f.c_str());
    if (rc) { epr(L"ERROR: schtasks failed (%d): %ls\n", rc, fromUtf8(out).c_str()); return 4; }
    return 0;
}
static bool parseHHMM(const std::wstring& s, int& h, int& m) { return swscanf(s.c_str(), L"%d:%d", &h, &m) == 2 && h >= 0 && h < 24 && m >= 0 && m < 60; }
static int cmdSchedule(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"list" : lower(a[0]);
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring schtasks = L"\"" + std::wstring(sys) + L"\\schtasks.exe\"";
    if (sub == L"list") {
        for (auto& t : TASK_NAMES) {
            std::string out;
            int rc = runProcess(schtasks + L" /query /tn \"" + t[1] + L"\" /fo LIST", &out);
            std::wstring next;
            if (rc == 0) { size_t p = out.find("Next Run Time:"); if (p != std::string::npos) { size_t e = out.find('\n', p); next = trim(fromUtf8(out.substr(p + 14, e - p - 14))); } }
            pr(g_opt.tsv ? L"%ls\t%ls\t%ls\n" : L"%-9ls %-24ls %ls\n", t[0], t[1], rc == 0 ? (L"on, next run " + next).c_str() : L"off");
        }
        return 0;
    }
    if (sub == L"remove") {
        std::wstring k = a.size() > 1 ? lower(a[1]) : L"all"; int rc = 0;
        for (auto& t : TASK_NAMES) if (k == L"all" || k == t[0]) { std::string o; if (runProcess(schtasks + L" /delete /f /tn \"" + t[1] + L"\"", &o) == 0) pr(L"Removed: %ls\n", t[1]); else if (k != L"all") rc = 1; }
        return rc;
    }
    std::wstring name = taskName(sub);
    if (name.empty() || a.size() < 3) {
        epr(L"usage: snapkit schedule snapshot daily HH:MM | verify weekly MON..SUN HH:MM | health daily HH:MM | list | remove <snapshot|verify|health|all>\n");
        return 1;
    }
    std::wstring how = lower(a[1]), trig;
    int h = 0, m = 0;
    if (how == L"daily") {
        if (!parseHHMM(a[2], h, m)) { epr(L"ERROR: time must be HH:MM\n"); return 1; }
        wchar_t b[64]; swprintf(b, 64, L"2020-01-01T%02d:%02d:00", h, m);
        trig = L"<CalendarTrigger><StartBoundary>" + std::wstring(b) + L"</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>";
    } else if (how == L"weekly" && a.size() >= 4) {
        static const wchar_t* days[][2] = { {L"mon", L"Monday"}, {L"tue", L"Tuesday"}, {L"wed", L"Wednesday"}, {L"thu", L"Thursday"}, {L"fri", L"Friday"}, {L"sat", L"Saturday"}, {L"sun", L"Sunday"} };
        std::wstring day;
        for (auto& d : days) if (lower(a[2]).rfind(d[0], 0) == 0) day = d[1];
        if (day.empty() || !parseHHMM(a[3], h, m)) { epr(L"ERROR: use weekly MON..SUN HH:MM\n"); return 1; }
        wchar_t b[64]; swprintf(b, 64, L"2020-01-05T%02d:%02d:00", h, m);
        trig = L"<CalendarTrigger><StartBoundary>" + std::wstring(b) + L"</StartBoundary><Enabled>true</Enabled><ScheduleByWeek><DaysOfWeek><" + day +
               L" /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek></CalendarTrigger>";
    } else { epr(L"ERROR: use daily HH:MM or weekly DAY HH:MM\n"); return 1; }
    std::wstring args = sub == L"snapshot" ? L"create auto --background --scheduled --skip-if-unchanged --desc \"Daily auto\""
                      : sub == L"verify"   ? L"verify-all --log --background --notify"
                                           : L"check --notify --log";
    if (int rc = createTask(name, trig, args)) return rc;
    pr(L"Scheduled: %ls (%ls %ls%ls%ls). Runs as SYSTEM at low priority, not on battery.\n", name.c_str(), how.c_str(), a[2].c_str(), a.size() > 3 ? L" " : L"", a.size() > 3 ? a[3].c_str() : L"");
    return 0;
}

// ---------------------------------------------------------------- 0.5b verify-all (weekly auto-verify) + log
static void appendLog(const std::wstring& file, const std::wstring& line) {
    CreateDirectoryW(pdDir().c_str(), nullptr);
    HANDLE h = CreateFileW((pdDir() + L"\\" + file).c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    std::string u = toUtf8(line + L"\r\n"); DWORD w; WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(h);
}
static std::wstring nowText() { SYSTEMTIME st; GetLocalTime(&st); wchar_t b[40]; swprintf(b, 40, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute); return b; }
static int cmdVerifyAll(const std::wstring& storeOpt) {
    if (g_opt.background) setBackgroundPriority();
    auto imgs = listImages(readStores(storeOpt));
    int ok = 0, bad = 0; std::wstring badList;
    for (size_t i = 0; i < imgs.size(); ++i) {
        auto& e = imgs[i];
        pr(L"[%zu/%zu] %ls\n", i + 1, imgs.size(), e.path.c_str());
        g_lastErr = 0;
        // sec fix 5: old / other-PC snapshots are checked as far as they can be (LENIENT) and reported as not sealed, not failed
        bool good = e.h.complete && processImage(e.path, INVALID_HANDLE_VALUE, nullptr, false, AM_LENIENT);
        std::wstring sealNote = !good ? L"" : g_procSeal == SS_FOREIGN ? L"  (not sealed: other PC)" : g_procSeal == SS_LEGACY ? L"  (not sealed: older format)" : L"";
        if (!sealNote.empty()) pr(L"%ls\n", sealNote.c_str());
        if (good) ++ok; else { ++bad; badList += L" " + nameOf(e.path); }
        if (g_opt.logToFile) appendLog(L"verify.log", nowText() + (good ? L"  OK    " : L"  FAIL  ") + nameOf(e.path) + L"  " + e.h.sourceLetter + L"  " + e.h.description + sealNote);
    }
    std::wstring sum = L"verify-all: " + std::to_wstring(ok) + L" ok, " + std::to_wstring(bad) + L" failed (" + std::to_wstring(imgs.size()) + L" snapshots)";
    if (g_opt.logToFile) appendLog(L"verify.log", nowText() + L"  " + sum);
    pr(L"%ls\n", sum.c_str());
    if (bad) notifyUser(L"Weekly verify found " + std::to_wstring(bad) + L" damaged snapshot(s):" + badList + L". Take a new snapshot and check the store disk (snapkit health).", g_opt.notify);
    return bad ? 8 : 0;
}
static int cmdVerifyLog(int n) {
    auto l = readLines(pdDir() + L"\\verify.log");
    if (l.empty()) { pr(L"No verify has been logged yet.\n"); return 1; }
    for (size_t i = l.size() > (size_t)n ? l.size() - n : 0; i < l.size(); ++i) pr(L"%ls\n", l[i].c_str());
    return 0;
}

// ---------------------------------------------------------------- 0.5b exclude / config / retention / prune / licenses
static int cmdExclude(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"list" : lower(a[0]);
    bool isDef = false; auto lines = exclLines(&isDef);
    if (sub == L"list") {
        for (auto& l : lines) { ExclRule r; if (!parseRule(l, r)) continue;
            pr(g_opt.tsv ? L"%ls\t%ls%ls\n" : L"  %-5ls %ls%ls\n", r.keep ? L"keep" : L"skip", r.drive.c_str(), r.path.c_str()); }
        if (!g_opt.tsv) pr(isDef ? L"(default list)\n" : L"(%zu rule(s); 'snapkit exclude defaults' restores the default list)\n", lines.size());
        return 0;
    }
    if (sub == L"defaults") { std::vector<std::wstring> v; for (auto s : DEFAULT_EXCLUDES) v.push_back(s); saveExclLines(v); pr(L"Default exclude list restored.\n"); return 0; }
    if (sub == L"clear") { saveExclLines({}); pr(L"Exclude list cleared: everything is saved and restored.\n"); return 0; }
    if ((sub == L"add" || sub == L"remove") && a.size() >= 2) {
        std::wstring p = a[1]; ExclRule test;
        std::wstring line = (g_opt.keepMode ? L"keep " : L"skip ") + p;
        if (!parseRule(line, test)) { epr(L"ERROR: bad path %ls\n", p.c_str()); return 1; }
        std::vector<std::wstring> out; bool found = false;
        for (auto& l : lines) {
            ExclRule r;
            if (parseRule(l, r) && _wcsicmp(r.path.c_str(), test.path.c_str()) == 0 && _wcsicmp(r.drive.c_str(), test.drive.c_str()) == 0) { found = true; continue; }
            out.push_back(l);
        }
        if (sub == L"add") { out.push_back(line); pr(L"Added: %ls\n", line.c_str()); }
        else if (!found) { epr(L"ERROR: %ls is not in the exclude list.\n", p.c_str()); return 1; }
        else pr(L"Removed: %ls\n", p.c_str());
        saveExclLines(out);
        return 0;
    }
    epr(L"usage: snapkit exclude list | add <path> [--keep] | remove <path> | defaults | clear\n");
    return 1;
}
static const wchar_t* CONFIG_KEYS[][3] = {
    {L"level", L"balanced", L"fast | balanced | max (zstd 1 / 7 / 12) or 1..22"},
    {L"incremental", L"on", L"on | off"},
    {L"fullevery", L"30", L"a full snapshot after this many incrementals"},
    {L"retention", L"gfs", L"gfs | keep"},
    {L"gfs", L"7,4,12", L"daily,weekly,monthly"},
    {L"keep", L"0", L"snapshots per drive when retention=keep (0 = no limit)"},
    {L"skipunchanged", L"on", L"daily snapshot skipped when nothing changed (on / off)"},
    {L"notify", L"on", L"on | off (pop-up alerts)"},
    {L"threads", L"0", L"compression threads (0 = automatic)"},
};
static int cmdConfig(const std::vector<std::wstring>& a) {
    if (a.empty()) {
        for (auto& k : CONFIG_KEYS) pr(g_opt.tsv ? L"%ls\t%ls\t%ls\n" : L"  %-12ls = %-10ls  %ls\n", k[0], setting(k[0], k[1]).c_str(), k[2]);
        return 0;
    }
    std::wstring key = lower(a[0]);
    const wchar_t* const* def = nullptr;
    for (auto& k : CONFIG_KEYS) if (key == k[0]) def = k;
    if (!def) { epr(L"ERROR: unknown setting %ls\n", key.c_str()); return 1; }
    if (a.size() < 2) { pr(L"%ls\n", setting(key, def[1]).c_str()); return 0; }
    std::wstring v = lower(a[1]);
    bool ok = true;
    if (key == L"level") ok = v == L"fast" || v == L"balanced" || v == L"max" || (_wtoi(v.c_str()) >= 1 && _wtoi(v.c_str()) <= 22);
    else if (key == L"incremental" || key == L"notify" || key == L"skipunchanged") ok = v == L"on" || v == L"off";
    else if (key == L"retention") ok = v == L"gfs" || v == L"keep";
    else if (key == L"gfs") { int d, w, m; ok = swscanf(v.c_str(), L"%d,%d,%d", &d, &w, &m) == 3 && d >= 0 && w >= 0 && m >= 0; }
    else ok = !v.empty() && iswdigit(v[0]);
    if (!ok) { epr(L"ERROR: bad value for %ls (%ls)\n", key.c_str(), def[2]); return 1; }
    if (!saveSetting(key, v)) die(L"write settings.ini");
    pr(L"%ls = %ls\n", key.c_str(), v.c_str());
    return 0;
}
static int cmdRetention(const std::vector<std::wstring>& a) {
    if (a.empty()) { pr(L"retention = %ls, gfs = %ls, keep = %ls\n", setting(L"retention", L"gfs").c_str(), setting(L"gfs", L"7,4,12").c_str(), setting(L"keep", L"0").c_str()); return 0; }
    std::wstring m = lower(a[0]);
    if (m == L"gfs") {
        std::wstring v = a.size() >= 4 ? a[1] + L"," + a[2] + L"," + a[3] : L"7,4,12";
        if (cmdConfig({L"gfs", v})) return 1;
        return cmdConfig({L"retention", L"gfs"});
    }
    if (m == L"keep" && a.size() >= 2) { if (cmdConfig({L"keep", a[1]})) return 1; return cmdConfig({L"retention", L"keep"}); }
    epr(L"usage: snapkit retention gfs [daily weekly monthly] | keep N\n");
    return 1;
}
static int cmdPrune(const std::wstring& storeOpt) {
    int rc = 0;
    bool gfs = lower(setting(L"retention", L"gfs")) == L"gfs";
    int d = 7, w = 4, m = 12; swscanf(setting(L"gfs", L"7,4,12").c_str(), L"%d,%d,%d", &d, &w, &m);
    int k = _wtoi(setting(L"keep", L"0").c_str());
    for (auto& dir : readStores(storeOpt)) {
        std::set<uint64_t> serials;
        for (auto& e : listImages(dir)) serials.insert(e.h.volumeSerial);
        for (uint64_t s : serials) {
            if (gfs) { if (pruneGfs(dir, s, d, w, m, g_opt.dryRun)) rc = 25; }
            else if (k > 0) {
                std::vector<ImgEntry> mine;
                for (auto& e : listImages(dir)) if (e.h.volumeSerial == s && !(e.h.attrFlags & HF_LOCKED)) mine.push_back(e);
                for (size_t i = 0; i + (size_t)k < mine.size(); ++i) {
                    pr(L"%ls %ls\n", g_opt.dryRun ? L"would remove" : L"removing", nameOf(mine[i].path).c_str());
                    if (!g_opt.dryRun && deleteSnapshot(mine[i].path, false)) rc = 25;
                }
            }
        }
    }
    return rc;
}
static int cmdLicenses() {
    pr(L"SnapKit %ls\n%ls\n\nSnapKit is written from scratch by Anis Ansari, except:\n\n%ls\n\n", SK_VER_SHOW, SK_CREDIT, ZSTD_NOTE);
    pr(L"%ls\n", fromUtf8(ZSTD_LICENSE_TEXT).c_str());
    return 0;
}


// ---------------------------------------------------------------- 0.5c feature 1: audit log (who / when / what, hash chain)
// %ProgramData%\SnapKit\audit.log, one UTF-8 line per action, tab separated:
//   seq  time(UTC)  user  SID  action  result  detail  prevhash  hash
// hash = SHA-256 over "prevhash \t seq \t time \t user \t SID \t action \t result \t detail" (hex). The first line's prevhash
// is 64 zeros. Changing, inserting or removing any line breaks the chain; cutting lines off the END is caught by the
// head anchor (last seq + hash) kept in HKLM\SOFTWARE\SnapKit\AuditHead (admin-only, 64-bit view on every build).
// The file is created by an elevated engine, so ordinary users can read it but not change it (ProgramData ACL).
// Logged: create, restore, delete, lock, unlock, label, password set/clear/reset (and wrong password checks), and every
// settings change (config, retention, exclude, schedule, store-*, nas-*, prune). Read-only commands are not logged.
// Passwords never reach the log (--password / --new / --pass values are written as ***).
#if SKF_AUDIT
static std::wstring g_auditDetail;
static bool g_auditPending = false;
static std::wstring auditPath() { return pdDir() + L"\\audit.log"; }
static std::wstring auditClean(std::wstring s) {
    for (auto& c : s) if (c == L'\t' || c == L'\r' || c == L'\n') c = L' ';
    return s;
}
static std::string hexOf(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef"; std::string s;
    for (size_t i = 0; i < n; ++i) { s += H[p[i] >> 4]; s += H[p[i] & 15]; }
    return s;
}
static std::string auditHash(const std::string& prev, const std::vector<std::string>& f) {   // f = seq..detail (7 fields)
    std::string m = prev; for (auto& x : f) { m += '\t'; m += x; }
    uint8_t h[32]; skc::sha256(m.data(), m.size(), h);
    return hexOf(h, 32);
}
static std::vector<std::string> splitTabA(const std::string& s) {
    std::vector<std::string> v; size_t st = 0;
    while (true) { size_t e = s.find('\t', st); if (e == std::string::npos) { v.push_back(s.substr(st)); break; } v.push_back(s.substr(st, e - st)); st = e + 1; }
    return v;
}
static bool readAuditRaw(std::vector<std::string>& lines) {     // no size cap (readLines stops at 4 MB)
    lines.clear();
    HANDLE h = CreateFileW(auditPath().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::string all; char b[65536]; DWORD n;
    while (ReadFile(h, b, sizeof(b), &n, nullptr) && n) all.append(b, n);
    CloseHandle(h);
    size_t st = 0;
    while (st < all.size()) {
        size_t e = all.find('\n', st); if (e == std::string::npos) e = all.size();
        std::string l = all.substr(st, e - st); if (!l.empty() && l.back() == '\r') l.pop_back();
        if (!l.empty()) lines.push_back(l);
        st = e + 1;
    }
    return true;
}
static bool auditHeadGet(std::string& head) {
    HKEY k; head.clear();
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SnapKit", 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return false;
    wchar_t buf[200] = {0}; DWORD sz = sizeof(buf) - sizeof(wchar_t), type = 0;
    bool ok = RegQueryValueExW(k, L"AuditHead", nullptr, &type, (BYTE*)buf, &sz) == ERROR_SUCCESS && type == REG_SZ;
    RegCloseKey(k);
    if (ok) head = toUtf8(buf);
    return ok;
}
static void auditHeadSet(const std::string& head) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SnapKit", 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) return;
    std::wstring w = fromUtf8(head);
    RegSetValueExW(k, L"AuditHead", 0, REG_SZ, (const BYTE*)w.c_str(), (DWORD)((w.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
}
static void tokenUser(std::wstring& name, std::wstring& sid) {
    name = L"?"; sid = L"?";
    HANDLE t;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return;
    DWORD n = 0; GetTokenInformation(t, TokenUser, nullptr, 0, &n);
    std::vector<uint8_t> b(n ? n : 1);
    if (n && GetTokenInformation(t, TokenUser, b.data(), n, &n)) {
        PSID s = ((TOKEN_USER*)b.data())->User.Sid;
        LPWSTR ss = nullptr; if (ConvertSidToStringSidW(s, &ss)) { sid = ss; LocalFree(ss); }
        wchar_t nm[256], dom[256]; DWORD a = 256, d = 256; SID_NAME_USE use;
        if (LookupAccountSidW(nullptr, s, nm, &a, dom, &d, &use)) name = std::wstring(dom) + L"\\" + nm;
    }
    CloseHandle(t);
}
static std::wstring utcNow() {
    SYSTEMTIME st; GetSystemTime(&st);
    wchar_t b[40]; swprintf(b, 40, L"%04u-%02u-%02uT%02u:%02u:%02uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}
// append one entry (serialized by a machine-wide mutex); false when ProgramData cannot be written (e.g. WinPE read-only)
// sec fix 24 (audit L5): every audit line is also copied to the Windows Event Log (Application log, source "SnapKit",
// event 1000, warning for a failed action). An administrator can still rewrite audit.log and recompute its chain, but the
// copies in the Event Log (and the Event Log's own "log cleared" record) then show it. The source uses the message table
// of Windows' own eventcreate.exe, so Event Viewer shows the text. No Event Log (WinPE): nothing happens.
static void auditToEventLog(uint64_t seq, const std::wstring& user, const std::wstring& action, const std::wstring& result,
                            const std::wstring& detail, const std::string& hash) {
    static bool regDone = false;
    if (!regDone) {
        regDone = true; HKEY k;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\SnapKit", 0, nullptr, 0,
                            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) == ERROR_SUCCESS) {
            DWORD t = 0, sz = 0;
            if (RegQueryValueExW(k, L"EventMessageFile", nullptr, &t, nullptr, &sz) != ERROR_SUCCESS) {
                const wchar_t* mf = L"%SystemRoot%\\System32\\EventCreate.exe"; DWORD types = 7;
                RegSetValueExW(k, L"EventMessageFile", 0, REG_EXPAND_SZ, (const BYTE*)mf, (DWORD)((wcslen(mf) + 1) * sizeof(wchar_t)));
                RegSetValueExW(k, L"TypesSupported", 0, REG_DWORD, (const BYTE*)&types, sizeof(types));
            }
            RegCloseKey(k);
        }
    }
    HANDLE ev = RegisterEventSourceW(nullptr, L"SnapKit");
    if (!ev) return;
    std::wstring msg = L"SnapKit audit #" + std::to_wstring(seq) + L": " + auditClean(action) + L" " + auditClean(result) + L" - " + auditClean(detail)
                     + L" (user " + auditClean(user) + L", hash " + fromUtf8(hash) + L")";
    LPCWSTR strs[1] = { msg.c_str() };
    ReportEventW(ev, result.rfind(L"fail", 0) == 0 ? EVENTLOG_WARNING_TYPE : EVENTLOG_INFORMATION_TYPE, 0, 1000, nullptr, 1, 0, strs, nullptr);
    DeregisterEventSource(ev);
}
static bool auditWrite(const std::wstring& action, const std::wstring& result, const std::wstring& detail) {
    std::wstring pd = pdDir(); if (pd.empty()) return false;
    CreateDirectoryW(pd.c_str(), nullptr);
    HANDLE mx = CreateMutexW(nullptr, FALSE, L"Global\\SnapKitAudit");
    if (mx) WaitForSingleObject(mx, 10000);
    bool ok = false;
    HANDLE h = CreateFileW(auditPath().c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        // last line -> prev hash + seq (read the tail only)
        LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
        std::string prev(64, '0'); uint64_t seq = 1;
        if (sz.QuadPart > 0) {
            LONGLONG back = sz.QuadPart > 8192 ? 8192 : sz.QuadPart;
            LARGE_INTEGER p; p.QuadPart = sz.QuadPart - back; SetFilePointerEx(h, p, nullptr, FILE_BEGIN);
            std::string tail((size_t)back, 0); DWORD n = 0; ReadFile(h, &tail[0], (DWORD)back, &n, nullptr); tail.resize(n);
            while (!tail.empty() && (tail.back() == '\n' || tail.back() == '\r')) tail.pop_back();
            size_t nl = tail.rfind('\n'); std::string last = nl == std::string::npos ? tail : tail.substr(nl + 1);
            auto f = splitTabA(last);
            if (f.size() == 9) { prev = f[8]; seq = _strtoui64(f[0].c_str(), nullptr, 10) + 1; }
        }
        std::wstring user, sid; tokenUser(user, sid);
        std::vector<std::string> f = { std::to_string(seq), toUtf8(utcNow()), toUtf8(auditClean(user)), toUtf8(sid), toUtf8(auditClean(action)),
                                       toUtf8(auditClean(result)), toUtf8(auditClean(detail)) };
        std::string hash = auditHash(prev, f), line;
        for (auto& x : f) { line += x; line += '\t'; }
        line += prev + "\t" + hash + "\r\n";
        LARGE_INTEGER e; e.QuadPart = 0; SetFilePointerEx(h, e, nullptr, FILE_END);
        DWORD w = 0; ok = WriteFile(h, line.data(), (DWORD)line.size(), &w, nullptr) && w == line.size();
        FlushFileBuffers(h); CloseHandle(h);
        if (ok) auditHeadSet(std::to_string(seq) + " " + hash);
        if (ok) auditToEventLog(seq, user, action, result, detail, hash);
    }
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
    return ok;
}
// which commands are audited, and under which action name ("" = not audited)
static std::wstring auditActionOf(const std::wstring& cmd, const std::vector<std::wstring>& a) {
    std::wstring s0 = a.empty() ? L"" : lower(a[0]);
    if (cmd == L"create" || cmd == L"restore" || cmd == L"delete" || cmd == L"lock" || cmd == L"unlock" || cmd == L"label") return cmd;
    if (cmd == L"password") { if (s0 == L"set") return L"password-set"; if (s0 == L"clear") return L"password-clear"; if (s0 == L"check") return L"password-check"; return L""; }
    if (cmd == L"reset-apply") return L"password-reset";
    if (cmd == L"restore-deleted" && !g_opt.preview) return L"restore-deleted";
    if (cmd == L"config" && a.size() >= 2) return L"settings";
    if (cmd == L"retention" && !a.empty()) return L"settings";
    if (cmd == L"exclude" && !a.empty() && s0 != L"list") return L"settings";
    if (cmd == L"schedule" && !a.empty() && s0 != L"list") return L"settings";
    if (cmd == L"store-map" && a.size() >= 2) return L"settings";
    if (cmd == L"store-plan" && g_opt.apply) return L"settings";
    if (cmd == L"store-init" || cmd == L"store-encrypt" || cmd == L"store-move" || cmd == L"nas-add" || cmd == L"nas-remove") return L"settings";
    if (cmd == L"prune" && !g_opt.dryRun) return L"settings";
    for (auto* c : SK_AUDIT_EXTRA) if (cmd == c && !(a.empty() || s0 == L"status" || s0 == L"list" || s0 == L"run" || s0 == L"listen" || s0 == L"test" || s0 == L"send" || s0 == L"alert" || s0 == L"simulate")) return L"settings";
    return L"";
}
static void auditBegin(int argc, wchar_t** argv, const std::wstring& cmd, const std::vector<std::wstring>& a) {
    g_auditAction = auditActionOf(cmd, a);
    if (g_auditAction.empty()) return;
    std::wstring d;
    for (int i = 1; i < argc; ++i) {
        std::wstring x = argv[i];
        if (!d.empty()) d += L' ';
        d += x.find(L' ') != std::wstring::npos ? L"\"" + x + L"\"" : x;
        if ((x == L"--password" || x == L"--new" || x == L"--pass" || x == L"--pin") && i + 1 < argc) { d += L" ***"; ++i; }
    }
    g_auditDetail = d; g_auditPending = true;
}
static void auditFinish(int rc) {
    if (!g_auditPending) return;
    g_auditPending = false;
    if (g_auditAction == L"password-check" && rc == 0) return;   // only wrong password checks are worth a line
    std::wstring det = g_auditDetail;
    if (!g_auditObj.empty()) det += L"  [" + nameOf(g_auditObj) + L"]";
    if (!g_auditTiming.empty()) det += L"  [time:" + g_auditTiming + L"]";   // feature timing
    auditWrite(g_auditAction, rc == 0 ? L"ok" : L"fail(" + std::to_wstring(rc) + L")", det);
    if (SKF_TELEGRAM && g_auditAction == L"create" && rc != 0) tgNotify(L"Snapshot FAILED (code " + std::to_wstring(rc) + L"): " + det);
}
static void auditAtExit(UINT code) { auditFinish((int)code); }

struct AuditCheck { size_t entries = 0; size_t badLine = 0; std::wstring problem; };
static AuditCheck auditVerify(const std::vector<std::string>& lines) {
    AuditCheck c; std::string prev(64, '0'); uint64_t lastSeq = 0;
    for (size_t i = 0; i < lines.size(); ++i) {
        auto f = splitTabA(lines[i]);
        if (f.size() != 9) { c.badLine = i + 1; c.problem = L"line is not a valid audit entry"; return c; }
        uint64_t seq = _strtoui64(f[0].c_str(), nullptr, 10);
        if (seq != lastSeq + 1) { c.badLine = i + 1; c.problem = L"sequence jumps (entry removed or inserted)"; return c; }
        if (f[7] != prev) { c.badLine = i + 1; c.problem = L"previous-hash link broken (entry removed, inserted or reordered)"; return c; }
        std::vector<std::string> body(f.begin(), f.begin() + 7);
        if (auditHash(prev, body) != f[8]) { c.badLine = i + 1; c.problem = L"entry was changed (hash mismatch)"; return c; }
        prev = f[8]; lastSeq = seq; ++c.entries;
    }
    std::string head;
    if (auditHeadGet(head)) {
        std::string want = lines.empty() ? std::string() : std::to_string(lastSeq) + " " + prev;
        if (head != want) { c.badLine = lines.size(); c.problem = L"end of the log does not match the saved head (last entries removed or log replaced; head = " + fromUtf8(head) + L")"; }
    }
    return c;
}
static std::wstring csvQ(const std::wstring& s) {
    std::wstring r = L"\""; for (wchar_t ch : s) { if (ch == L'"') r += L"\"\""; else r += ch; } return r + L"\"";
}
// snapkit audit [list] [N] [--tsv] | verify | export <file> [--csv]
static int cmdAudit(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"list" : lower(a[0]);
    std::vector<std::string> lines;
    bool have = readAuditRaw(lines);
    if (sub == L"verify") {
        if (!have) { std::string head; if (auditHeadGet(head) && !head.empty()) { pr(L"TAMPERED: audit.log is missing but the saved head says %ls\n", fromUtf8(head).c_str()); return 30; }
                     pr(L"Audit log is empty (nothing recorded yet).\n"); return 0; }
        auto c = auditVerify(lines);
        if (!c.problem.empty()) { pr(L"TAMPERED: line %zu: %ls\n", c.badLine, c.problem.c_str()); return 30; }
        pr(L"Audit log OK: %zu entries, hash chain intact, end matches the saved head.\n", c.entries);
        return 0;
    }
    if (sub == L"export") {
        if (a.size() < 2) { epr(L"usage: snapkit audit export <file> [--csv]\n"); return 1; }
        std::wstring lf = lower(a[1]); bool csv = g_opt.csv || (lf.size() > 4 && lf.substr(lf.size() - 4) == L".csv");
        std::string out = csv ? "\xEF\xBB\xBF" : "";
        out += toUtf8(csv ? L"seq,time_utc,user,sid,action,result,detail,hash\r\n"
                          : std::wstring(L"SnapKit audit log - ") + SK_CREDIT + L"\r\n");
        for (auto& l : lines) {
            auto f = splitTabA(l); if (f.size() != 9) continue;
            std::wstring w[9]; for (int i = 0; i < 9; ++i) w[i] = fromUtf8(f[i]);
            std::wstring row = csv ? csvQ(w[0]) + L"," + csvQ(w[1]) + L"," + csvQ(w[2]) + L"," + csvQ(w[3]) + L"," + csvQ(w[4]) + L"," + csvQ(w[5]) + L"," + csvQ(w[6]) + L"," + csvQ(w[8])
                                   : w[0] + L"  " + w[1] + L"  " + w[2] + L"  " + w[4] + L"  " + w[5] + L"  " + w[6];
            out += toUtf8(row) + "\r\n";
        }
        auto c = auditVerify(lines);
        if (!csv) out += toUtf8(c.problem.empty() ? L"Chain: intact (" + std::to_wstring(c.entries) + L" entries)\r\n" : L"Chain: TAMPERED at line " + std::to_wstring(c.badLine) + L"\r\n");
        if (!writeBytes(a[1], out.data(), out.size())) { epr(L"ERROR: cannot write %ls\n", a[1].c_str()); return 1; }
        pr(L"Exported %zu audit entries to %ls\n", lines.size(), a[1].c_str());
        return 0;
    }
    if (sub == L"list" || iswdigit(sub[0])) {
        size_t n = 50;
        if (iswdigit(sub[0])) n = (size_t)_wtoi(sub.c_str()); else if (a.size() >= 2) n = (size_t)_wtoi(a[1].c_str());
        if (n == 0) n = lines.size();
        size_t from = lines.size() > n ? lines.size() - n : 0;
        if (!g_opt.tsv) pr(L"SnapKit audit log (%zu entries, newest last)  -  %ls\n", lines.size(), SK_CREDIT);
        for (size_t i = from; i < lines.size(); ++i) {
            auto f = splitTabA(lines[i]); if (f.size() != 9) continue;
            if (g_opt.tsv) pr(L"%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", fromUtf8(f[0]).c_str(), fromUtf8(f[1]).c_str(), fromUtf8(f[2]).c_str(), fromUtf8(f[3]).c_str(),
                              fromUtf8(f[4]).c_str(), fromUtf8(f[5]).c_str(), fromUtf8(f[6]).c_str());
            else pr(L"%5ls  %ls  %-24ls %-15ls %-9ls %ls\n", fromUtf8(f[0]).c_str(), fromUtf8(f[1]).c_str(), fromUtf8(f[2]).c_str(), fromUtf8(f[4]).c_str(),
                    fromUtf8(f[5]).c_str(), fromUtf8(f[6]).c_str());
        }
        return 0;
    }
    epr(L"usage: snapkit audit [list] [N] [--tsv] | verify | export <file> [--csv]\n");
    return 1;
}
#else
static void auditBegin(int, wchar_t**, const std::wstring&, const std::vector<std::wstring>&) {}
static void auditFinish(int) {}
static void auditAtExit(UINT) {}
static int cmdAudit(const std::vector<std::wstring>&) { return 1; }
static bool auditWrite(const std::wstring&, const std::wstring&, const std::wstring&) { return false; }
#endif

// ---------------------------------------------------------------- 0.5c feature 3: snapshot diff report
// snapkit diff <#old> <#new|live> [path] [--tsv|--csv] [--out <file>] [--deep]
// Both snapshots are opened with the built-in NTFS MFT reader (no mounting, nothing written). Every file and folder
// is listed once by path; a file is CHANGED when its size or last-write time differs (--deep also compares the
// content of files whose size and time are equal). NTFS system files ($MFT ...) and System Volume Information are left out.
// "live" as the second side compares a snapshot with the drive as it is now (used by "restore deleted files only").
#if SKF_DIFF
// sec fix 8 (H7): unsafe = a name in this path is not a safe Windows name (crafted snapshot). Its path is built from the shown
// form (separators / control characters -> '?'), so it can never collide with a real path, and it is never written.
struct DiffEnt { std::wstring path; uint64_t size = 0, mtime = 0; bool dir = false, unsafe = false; uint64_t rec = 0; };
typedef std::map<std::wstring, DiffEnt> DiffMap;    // key = lower-case path
static bool diffSkipName(const std::wstring& parent, const std::wstring& name) {
    if (parent.empty() && (name.empty() || name[0] == L'$')) return true;                  // NTFS metadata at the root
    if (parent.empty() && (_wcsicmp(name.c_str(), L"System Volume Information") == 0 || _wcsicmp(name.c_str(), L"$RECYCLE.BIN") == 0)) return true;
    return name == L"." || name == L"..";
}
static void diffWalkSnap(skntfs::Volume& v, uint64_t rec, const std::wstring& prefix, DiffMap& out, int depth) {
    if (depth > 64) return;
    for (auto& c : v.children(rec)) {
        std::wstring nm = wof(c.name);
        if (diffSkipName(prefix, nm)) continue;
        if (c.unsafe) nm = skShowName(nm) + L" [unsafe name]";
        DiffEnt e; e.path = prefix.empty() ? nm : prefix + L"\\" + nm; e.dir = c.dir; e.size = c.size; e.mtime = c.mtime; e.rec = c.rec; e.unsafe = c.unsafe;
        out[lower(e.path)] = e;
        if (c.dir && !c.reparse && !c.unsafe) diffWalkSnap(v, c.rec, e.path, out, depth + 1);
    }
}
static void diffWalkLive(const std::wstring& root, const std::wstring& prefix, DiffMap& out, int depth) {
    if (depth > 64) return;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((root + (prefix.empty() ? L"" : L"\\" + prefix) + L"\\*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring nm = fd.cFileName;
        if (diffSkipName(prefix, nm)) continue;
        DiffEnt e; e.path = prefix.empty() ? nm : prefix + L"\\" + nm;
        e.dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.size = e.dir ? 0 : ((uint64_t)fd.nFileSizeHigh << 32 | fd.nFileSizeLow);
        e.mtime = (uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32 | fd.ftLastWriteTime.dwLowDateTime;
        out[lower(e.path)] = e;
        if (e.dir && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) diffWalkLive(root, e.path, out, depth + 1);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}
static std::wstring normSub(std::wstring p) {
    for (auto& c : p) if (c == L'/') c = L'\\';
    while (!p.empty() && p[0] == L'\\') p.erase(0, 1);
    if (p.size() >= 2 && p[1] == L':') { p.erase(0, 2); while (!p.empty() && p[0] == L'\\') p.erase(0, 1); }
    while (!p.empty() && p.back() == L'\\') p.pop_back();
    return p;
}
static bool underSub(const std::wstring& keyLower, const std::wstring& subLower) {
    return subLower.empty() || keyLower == subLower || (keyLower.size() > subLower.size() && keyLower.compare(0, subLower.size(), subLower) == 0 && keyLower[subLower.size()] == L'\\');
}
static uint64_t hashSnapFile(skntfs::Volume& v, uint64_t rec, bool& ok) {
    XXH64_state_t* st = XXH64_createState(); XXH64_reset(st, 0); std::string err;
    ok = v.readFile(rec, [&](const uint8_t* p, size_t n) { if (n) XXH64_update(st, p, n); return true; }, err);
    uint64_t h = XXH64_digest(st); XXH64_freeState(st); return h;
}
static uint64_t hashLiveFile(const std::wstring& path, bool& ok) {
    ok = false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    XXH64_state_t* st = XXH64_createState(); XXH64_reset(st, 0);
    std::vector<uint8_t> b(1 << 20); DWORD n; ok = true;
    while (true) { if (!ReadFile(h, b.data(), (DWORD)b.size(), &n, nullptr)) { ok = false; break; } if (!n) break; XXH64_update(st, b.data(), n); }
    CloseHandle(h);
    uint64_t r = XXH64_digest(st); XXH64_freeState(st); return r;
}
// sec fix 8: a path that starts with = + - @ (a crafted name) would run as a formula when the CSV is opened in Excel
static std::wstring csvQName(const std::wstring& s) { return csvQ((!s.empty() && wcschr(L"=+-@", s[0])) ? L"'" + s : s); }
struct DiffRow { wchar_t kind; const DiffEnt* a; const DiffEnt* b; };   // kind: A added, D deleted, M changed
struct DiffSide { ImageReader ir; skntfs::Volume v; bool live = false; std::wstring liveRoot, title; DiffMap m; };
static bool diffOpen(const std::wstring& storeOpt, const std::wstring& sel, DiffSide& s, const std::wstring& liveRootIfLive) {
    if (_wcsicmp(sel.c_str(), L"live") == 0) {
        if (liveRootIfLive.empty()) { epr(L"ERROR: the snapshot's drive is not mounted, 'live' cannot be compared.\n"); return false; }
        s.live = true; s.liveRoot = liveRootIfLive; s.title = L"live drive " + liveRootIfLive;
        diffWalkLive(s.liveRoot, L"", s.m, 0);
        return true;
    }
    if (!openSnapFs(storeOpt, sel, s.ir, s.v)) return false;
    s.title = L"#" + sel + L" " + std::wstring(s.ir.H.sourceLetter) + L" " + fmtTime(s.ir.H.createdFileTime) + L" (" + s.ir.H.description + L")";
    diffWalkSnap(s.v, skntfs::Volume::ROOT, L"", s.m, 0);
    return true;
}
// the live drive that holds a snapshot's volume (by NTFS serial; falls back to the recorded letter)
static std::wstring liveRootOf(const SkHeader& H) {
    for (auto& v : enumVolumes()) {
        if (_wcsicmp(v.fs.c_str(), L"NTFS") != 0) continue;
        HANDLE h = CreateFileW(rawVolumePath(v.guidPath).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        NTFS_VOLUME_DATA_BUFFER d; DWORD br = 0; uint64_t s = 0;
        if (DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &d, sizeof(d), &br, nullptr)) s = (uint64_t)d.VolumeSerialNumber.QuadPart;
        CloseHandle(h);
        if (s == H.volumeSerial) { if (!v.letter.empty()) return v.letter.substr(0, 2); std::wstring g = v.guidPath; if (!g.empty() && g.back() == L'\\') g.pop_back(); return g; }
    }
    std::wstring l = H.sourceLetter;
    return (!l.empty() && fileExists(l + L"\\")) ? l.substr(0, 2) : L"";
}
static std::vector<DiffRow> diffCompute(DiffSide& A, DiffSide& B, const std::wstring& sub, bool deep) {
    std::vector<DiffRow> rows; std::wstring sl = lower(normSub(sub));
    for (auto& kv : A.m) {
        if (!underSub(kv.first, sl)) continue;
        auto it = B.m.find(kv.first);
        if (it == B.m.end()) { rows.push_back({L'D', &kv.second, nullptr}); continue; }
        const DiffEnt &a = kv.second, &b = it->second;
        if (a.dir != b.dir) { rows.push_back({L'D', &a, nullptr}); rows.push_back({L'A', nullptr, &b}); continue; }
        if (a.dir) continue;
        bool changed = a.size != b.size || (a.mtime && b.mtime && a.mtime != b.mtime);
        if (!changed && deep) {
            bool o1 = false, o2 = false;
            uint64_t h1 = A.live ? hashLiveFile(A.liveRoot + L"\\" + a.path, o1) : hashSnapFile(A.v, a.rec, o1);
            uint64_t h2 = B.live ? hashLiveFile(B.liveRoot + L"\\" + b.path, o2) : hashSnapFile(B.v, b.rec, o2);
            changed = !o1 || !o2 || h1 != h2;
        }
        if (changed) rows.push_back({L'M', &a, &b});
    }
    for (auto& kv : B.m) if (underSub(kv.first, sl) && A.m.find(kv.first) == A.m.end()) rows.push_back({L'A', nullptr, &kv.second});
    std::sort(rows.begin(), rows.end(), [](const DiffRow& x, const DiffRow& y) {
        const DiffEnt* ex = x.a ? x.a : x.b; const DiffEnt* ey = y.a ? y.a : y.b;
        int c = _wcsicmp(ex->path.c_str(), ey->path.c_str()); return c ? c < 0 : x.kind < y.kind;
    });
    return rows;
}
static std::wstring ftIso(uint64_t ft) {
    if (!ft) return L"";
    FILETIME f; f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32); SYSTEMTIME st; FileTimeToSystemTime(&f, &st);
    wchar_t b[40]; swprintf(b, 40, L"%04u-%02u-%02uT%02u:%02u:%02uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); return b;
}
static const wchar_t* diffWord(wchar_t k) { return k == L'A' ? L"added" : k == L'D' ? L"deleted" : L"changed"; }
static int cmdDiff(const std::wstring& storeOpt, const std::vector<std::wstring>& a) {
    if (a.size() < 2) { epr(L"usage: snapkit diff <#old> <#new|live> [path] [--tsv|--csv] [--out <file>] [--deep]\n"); return 1; }
    auto A = std::make_unique<DiffSide>(), B = std::make_unique<DiffSide>();
    if (!diffOpen(storeOpt, a[0], *A, L"")) return g_lastErr ? g_lastErr : 23;
    std::wstring liveRoot = _wcsicmp(a[1].c_str(), L"live") == 0 ? liveRootOf(A->ir.H) : L"";
    if (!diffOpen(storeOpt, a[1], *B, liveRoot)) return g_lastErr ? g_lastErr : 23;
    if (!B->live && A->ir.H.volumeSerial != B->ir.H.volumeSerial)
        epr(L"NOTE: the two snapshots are of different drives (%ls / %ls); every path is compared anyway.\n", A->ir.H.sourceLetter, B->ir.H.sourceLetter);
    std::wstring sub = a.size() >= 3 ? a[2] : L"";
    auto rows = diffCompute(*A, *B, sub, g_opt.deep);
    size_t nA = 0, nD = 0, nM = 0, dA = 0, dD = 0;
    for (auto& r : rows) { const DiffEnt* e = r.a ? r.a : r.b; if (r.kind == L'A') (e->dir ? dA : nA)++; else if (r.kind == L'D') (e->dir ? dD : nD)++; else ++nM; }
    std::wstring out;
    bool csv = g_opt.csv || (!g_opt.outFile.empty() && lower(g_opt.outFile).size() > 4 && lower(g_opt.outFile).substr(lower(g_opt.outFile).size() - 4) == L".csv");
    wchar_t sum[200]; swprintf(sum, 200, L"files: %zu added, %zu changed, %zu deleted; folders: %zu added, %zu deleted", nA, nM, nD, dA, dD);
    if (csv) out = L"change,type,path,old_size,new_size,old_modified_utc,new_modified_utc\r\n";
    else if (!g_opt.tsv) out = L"SnapKit snapshot diff  -  " + std::wstring(SK_CREDIT) + L"\r\nOld: " + A->title + L"\r\nNew: " + B->title + L"\r\n" +
                               (sub.empty() ? L"" : L"Path: " + normSub(sub) + L"\r\n") + L"\r\n";
    for (auto& r : rows) {
        const DiffEnt* e = r.a ? r.a : r.b;
        std::wstring os = r.a && !r.a->dir ? std::to_wstring(r.a->size) : L"", ns = r.b && !r.b->dir ? std::to_wstring(r.b->size) : L"";
        if (csv) out += std::wstring(diffWord(r.kind)) + L"," + (e->dir ? L"folder" : L"file") + L"," + csvQName(e->path) + L"," + os + L"," + ns + L"," +
                        (r.a ? ftIso(r.a->mtime) : L"") + L"," + (r.b ? ftIso(r.b->mtime) : L"") + L"\r\n";
        else if (g_opt.tsv) out += std::wstring(1, r.kind) + L"\t" + (e->dir ? L"D" : L"F") + L"\t" + e->path + L"\t" + os + L"\t" + ns + L"\r\n";
        else out += std::wstring(1, r.kind) + L"  " + e->path + (e->dir ? L"\\" : L"") +
                    (r.kind == L'M' ? L"   (" + os + L" -> " + ns + L" bytes)" : (!e->dir ? L"   (" + (r.a ? os : ns) + L" bytes)" : L"")) + L"\r\n";
    }
    if (!csv && !g_opt.tsv) out += L"\r\n" + std::wstring(sum) + L"\r\n";
    if (!g_opt.outFile.empty()) {
        std::string u = (csv ? "\xEF\xBB\xBF" : "") + toUtf8(out);
        if (!writeBytes(g_opt.outFile, u.data(), u.size())) { epr(L"ERROR: cannot write %ls\n", g_opt.outFile.c_str()); return 1; }
        pr(L"Diff written to %ls\n%ls\n", g_opt.outFile.c_str(), sum);
    } else { outW(STD_OUTPUT_HANDLE, out.c_str()); if (csv || g_opt.tsv) epr(L"%ls\n", sum); }
    return 0;
}
#else
static int cmdDiff(const std::wstring&, const std::vector<std::wstring>&) { return 1; }
#endif

// ---------------------------------------------------------------- 0.5c feature 4: restore deleted files only
// snapkit restore-deleted <#> [path] [--preview] [--tsv] [--changed-to <folder>] [--yes]
// Compares the snapshot with its drive as it is now (snapshot diff, "live" side) and copies back ONLY the files and
// folders that are in the snapshot but missing on the drive, to their original paths. Nothing else is touched:
// files that exist are never overwritten (CREATE_NEW), even if a file appeared between preview and copy.
// --changed-to <folder>: the snapshot's version of every CHANGED file is also copied, into that folder (same sub-paths),
// never over the live file. --preview lists what would be done and writes nothing.
#if SKF_RESTDEL
struct RdStats { uint64_t files = 0, dirs = 0, bytes = 0, skipped = 0, existed = 0, refused = 0; };
// sec fix 8 (H7 + M4): written through SkSafeDir: rel = path below the target root, never through a junction / link,
// final path re-checked, CREATE_NEW (an existing file is never touched)
static bool rdCopyFile(skntfs::Volume& v, const DiffEnt& e, SkSafeDir& sd, const std::wstring& rel, RdStats& st) {
    std::wstring dest = sd.full(rel);
    if (e.unsafe) { skRefuse(e.path, L"unsafe name"); ++st.refused; return false; }
    HANDLE h = sd.create(rel, false);
    if (h == INVALID_HANDLE_VALUE) {
        if (sd.existed) { ++st.existed; epr(L"KEPT (exists now, not overwritten): %ls\n", dest.c_str()); }
        else if (sd.refused) { skRefuse(e.path, sd.why); ++st.refused; }
        else { ++st.skipped; epr(L"SKIPPED %ls: %ls\n", dest.c_str(), sd.why.c_str()); }
        return false;
    }
    std::string err; uint64_t n = 0;
    bool ok = v.readFile(e.rec, [&](const uint8_t* p, size_t len) { n += len; return len == 0 || writeAll(h, p, (DWORD)len); }, err);
    if (ok && e.mtime) { FILETIME ft; ft.dwLowDateTime = (DWORD)e.mtime; ft.dwHighDateTime = (DWORD)(e.mtime >> 32); SetFileTime(h, nullptr, nullptr, &ft); }
    if (!ok) skDeleteByHandle(h);
    CloseHandle(h);
    if (!ok) { ++st.skipped; epr(L"SKIPPED %ls: %ls\n", e.path.c_str(), fromUtf8(err).c_str()); return false; }
    ++st.files; st.bytes += n;
    return true;
}
static int cmdRestoreDeleted(const std::wstring& storeOpt, const std::vector<std::wstring>& a, bool yes) {
    if (a.empty()) { epr(L"usage: snapkit restore-deleted <#> [path] [--preview] [--tsv] [--changed-to <folder>] [--yes]\n"); return 1; }
    if (!g_opt.preview) { if (int rc = requirePassword(L"restore")) return rc; }
    auto A = std::make_unique<DiffSide>(), B = std::make_unique<DiffSide>();
    if (!diffOpen(storeOpt, a[0], *A, L"")) return g_lastErr ? g_lastErr : 23;
    std::wstring live = liveRootOf(A->ir.H);
    if (live.empty()) { epr(L"ERROR: the drive of this snapshot (%ls) is not connected.\n", A->ir.H.sourceLetter); return 7; }
    if (!diffOpen(storeOpt, L"live", *B, live)) return 7;
    auto rows = diffCompute(*A, *B, a.size() >= 2 ? a[1] : L"", false);
    std::vector<const DiffEnt*> missing, changed;
    for (auto& r : rows) {
        if (r.kind == L'D') missing.push_back(r.a);
        else if (r.kind == L'M' && !g_opt.changedTo.empty()) changed.push_back(r.a);
    }
    uint64_t mb = 0; size_t nf = 0, nd = 0;
    for (auto* e : missing) { if (e->dir) ++nd; else { ++nf; mb += e->size; } }
    if (g_opt.tsv) {
        for (auto* e : missing) pr(L"D\t%lc\t%ls\t%llu\n", e->dir ? L'D' : L'F', e->path.c_str(), (unsigned long long)e->size);
        for (auto* e : changed) pr(L"M\tF\t%ls\t%llu\n", e->path.c_str(), (unsigned long long)e->size);
    } else {
        pr(L"Restore deleted files only  -  %ls\nSnapshot: %ls\nDrive now: %ls\n\n", SK_CREDIT, A->title.c_str(), live.c_str());
        for (auto* e : missing) pr(L"  + %ls%ls\n", e->path.c_str(), e->dir ? L"\\" : L"");
        for (auto* e : changed) pr(L"  ~ %ls  (changed: snapshot copy goes to %ls)\n", e->path.c_str(), g_opt.changedTo.c_str());
        pr(L"\n%zu missing file(s) (%ls) and %zu missing folder(s) will be copied back to their original place%ls.\n"
           L"Existing files are never overwritten; nothing else on the drive is changed.\n",
           nf, gb(mb).c_str(), nd, changed.empty() ? L"" : (L"; " + std::to_wstring(changed.size()) + L" changed file(s) copied to " + g_opt.changedTo).c_str());
    }
    if (g_opt.preview) return 0;
    if (missing.empty() && changed.empty()) { pr(L"Nothing is missing - nothing to do.\n"); return 0; }
    if (!yes) {
        pr(L"Type YES to copy them back: ");
        wchar_t ans[16] = {0}; fgetws(ans, 16, stdin);
        if (wcsncmp(ans, L"YES", 3) != 0) { pr(L"Cancelled.\n"); return 1; }
    }
    RdStats st;
    SkSafeDir sdLive, sdChanged;                   // sec fix 8: the drive root, and the --changed-to folder
    if (!sdLive.open(live + L"\\", false)) { epr(L"ERROR: %ls\n", sdLive.why.c_str()); return sdLive.refused ? SK_RC_UNSAFE : 7; }
    if (!changed.empty() && !sdChanged.open(g_opt.changedTo, true)) { epr(L"ERROR: --changed-to: %ls\n", sdChanged.why.c_str()); return sdChanged.refused ? SK_RC_UNSAFE : 24; }
    for (auto* e : missing) {                      // sorted by path: a folder comes before its contents
        if (e->unsafe) { skRefuse(e->path, L"unsafe name"); ++st.refused; continue; }
        if (e->dir) {
            std::wstring dest = sdLive.full(e->path);
            bool had = sdLive.check(dest, true, true) == 1;
            if (sdLive.mkdirs(e->path)) { if (!had) ++st.dirs; }
            else if (sdLive.refused) { skRefuse(e->path, sdLive.why); ++st.refused; }
            else { ++st.skipped; epr(L"SKIPPED folder %ls (%ls)\n", dest.c_str(), sdLive.why.c_str()); }
        } else rdCopyFile(A->v, *e, sdLive, e->path, st);
    }
    for (auto* e : changed) rdCopyFile(A->v, *e, sdChanged, e->path, st);
    pr(L"Copied back %llu file(s) (%ls) and %llu folder(s).%ls\n", (unsigned long long)st.files, gb(st.bytes).c_str(), (unsigned long long)st.dirs,
       st.existed ? (L" " + std::to_wstring(st.existed) + L" file(s) existed again and were kept.").c_str() : L"");
    if (st.refused) { pr(L"%llu item(s) REFUSED for safety (unsafe name, or a junction / link on the way) - nothing was written outside %ls.\n", (unsigned long long)st.refused, live.c_str()); return SK_RC_UNSAFE; }
    if (st.skipped) { pr(L"%llu item(s) could not be copied (see above).\n", (unsigned long long)st.skipped); return 24; }
    return 0;
}
#else
static int cmdRestoreDeleted(const std::wstring&, const std::vector<std::wstring>&, bool) { return 1; }
#endif

// ---------------------------------------------------------------- 0.5c feature 5: pre-install / Windows Update auto snapshot
// No driver. A tiny watcher ("snapkit watch run", started at boot by the task "SnapKit Install Watcher", idle priority)
// looks at the process list every 2 s (one Toolhelp snapshot, well under 1 ms of CPU) for installers:
//   msiexec.exe (MSI install), setup*.exe, install*.exe, *installer*.exe, *-setup.exe, *_setup.exe, wusa.exe (.msu),
//   TiWorker.exe / TrustedInstaller.exe (Windows Update + component servicing installing).
// On a hit it freezes the installer (NtSuspendProcess; never Windows Update's own processes) only until the shadow
// copy of every watched drive exists (normally a few seconds, at most 3 minutes), then lets it run on. The snapshot
// image is written afterwards in the background with --tag pre-install. Rate limit: one trigger per "gap" minutes
// (default 60). Settings: watch on|off, watch gap <min>, watch drives <C: D:|auto>, watch store <store|default>.
#if SKF_WATCH
static const wchar_t* WATCH_TASK = L"SnapKit Install Watcher";
typedef LONG (NTAPI *NtSuspendFn)(HANDLE);
static bool watchSuspend(DWORD pid, bool suspend) {
    static NtSuspendFn sus = (NtSuspendFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess");
    static NtSuspendFn res = (NtSuspendFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtResumeProcess");
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) return false;
    LONG st = suspend ? (sus ? sus(h) : -1) : (res ? res(h) : -1);
    CloseHandle(h);
    return st >= 0;
}
static bool globMatchLower(const std::wstring& n, const wchar_t* pat) { return globMatchW(pat, n); }
// 0 = not an installer, 1 = installer (may be paused), 2 = Windows Update / servicing (never paused)
static int installerKind(std::wstring name, DWORD parentPid, const std::map<DWORD, std::wstring>& names) {
    name = lower(name);
    if (name.rfind(L"snapkit", 0) == 0) return 0;                                  // our own setup / engine / GUI
    if (name == L"tiworker.exe" || name == L"trustedinstaller.exe") return 2;
    if (name == L"msiexec.exe") { auto it = names.find(parentPid); std::wstring pn = it != names.end() ? lower(it->second) : L"";
        if (pn == L"msiexec.exe") return 0;     // sec fix 28: custom-action helper of an MSI install already under way
        return pn == L"services.exe" ? 2 : 1; } // the Windows Installer service itself: never paused (service start timeout)
    static const wchar_t* pats[] = { L"setup*.exe", L"install*.exe", L"*installer*.exe", L"*-setup.exe", L"*_setup.exe", L"*setup_*.exe", L"wusa.exe" };
    for (auto* p : pats) if (globMatchLower(name, p)) return 1;
    return 0;
}
static std::wstring watchLogPath() { return pdDir() + L"\\watch.log"; }
static void watchLog(const std::wstring& t) {
    SYSTEMTIME st; GetLocalTime(&st); wchar_t ts[40];
    swprintf(ts, 40, L"%04u-%02u-%02u %02u:%02u:%02u  ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    CreateDirectoryW(pdDir().c_str(), nullptr);
    HANDLE h = CreateFileW(watchLogPath().c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { std::string u = toUtf8(ts + t + L"\r\n"); DWORD w; WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(h); }
    if (!g_opt.quiet) pr(L"%ls%ls\n", ts, t.c_str());
}
static uint64_t nowFt() { FILETIME f; GetSystemTimeAsFileTime(&f); return (uint64_t)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static std::vector<std::wstring> watchDrives() {
    std::wstring d = setting(L"watchdrives", L"auto");
    if (_wcsicmp(d.c_str(), L"auto") == 0) return autoDrives();
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : d + L" ") { if (c == L' ' || c == L',') { if (!cur.empty()) v.push_back(cur); cur.clear(); } else cur += c; }
    return v;
}
// ---- sec fix 25 (audit L6): which installers may be paused, and never left paused
static bool skMicrosoftSigned(const std::wstring& path, std::wstring* signer);   // SEC_shieldwho.cpp
static std::wstring watchImage(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); if (!h) return L"";
    wchar_t p[MAX_PATH * 2] = {0}; DWORD n = MAX_PATH * 2; std::wstring r = QueryFullProcessImageNameW(h, 0, p, &n) ? std::wstring(p) : L"";
    CloseHandle(h); return r;
}
static uint64_t watchProcStart(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); if (!h) return 0;
    FILETIME c{}, e{}, k{}, u{}; uint64_t r = GetProcessTimes(h, &c, &e, &k, &u) ? ((uint64_t)c.dwHighDateTime << 32 | c.dwLowDateTime) : 0;
    CloseHandle(h); return r;
}
// a part of Windows itself (in the Windows system folders, or signed "Microsoft Windows"): snapshot yes, pause never
static bool watchWindowsPart(const std::wstring& path, std::wstring& why) {
    if (path.empty()) return false;
    wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH); std::wstring l = lower(path), w = lower(win);
    for (const wchar_t* sub : { L"\\system32\\", L"\\syswow64\\", L"\\winsxs\\", L"\\servicing\\", L"\\softwaredistribution\\" })
        if (l.rfind(w + sub, 0) == 0) { why = L"a Windows program in " + std::wstring(win) + sub; return true; }
    std::wstring signer;
    if (skMicrosoftSigned(path, &signer) && signer.rfind(L"Microsoft Windows", 0) == 0) { why = L"a Windows program (signed by " + signer + L")"; return true; }
    return false;
}
// sec fix 28: the Windows installer front ends a user (or a deployment tool) starts - msiexec.exe (MSI) and wusa.exe (.msu) -
// in %windir%\\System32 or SysWOW64 ARE paused (max 3 minutes) although they are Windows programs: they only start an
// install, nothing in Windows waits on them. Only these two names, and only the real ones in those two folders.
static bool watchInstallerHost(const std::wstring& path, std::wstring& why) {
    if (path.empty()) return false;
    wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH); std::wstring l = lower(path), w = lower(win);
    for (const wchar_t* sub : { L"\\system32\\", L"\\syswow64\\" })
        for (const wchar_t* exe : { L"msiexec.exe", L"wusa.exe" })
            if (l == w + sub + exe) { why = exe[0] == L'm' ? L"Windows Installer (MSI install)" : L"Windows Update standalone installer (.msu)"; return true; }
    return false;
}
static std::wstring watchPausedPath() { return pdDir() + L"\\watch-paused.txt"; }
static void watchResumeLeftover() {      // a pause left by a watcher that was stopped or crashed in the middle
    std::vector<std::wstring> ls = readLines(watchPausedPath()); if (ls.empty()) return;
    DWORD pid = 0; unsigned long long st = 0;
    if (swscanf(ls[0].c_str(), L"%lu %llu", &pid, &st) == 2 && pid && st && watchProcStart(pid) == st && watchSuspend(pid, false))
        watchLog(L"installer pid " + std::to_wstring(pid) + L" resumed (it was left paused by a watcher that stopped)");
    DeleteFileW(watchPausedPath().c_str());
}
// take the pre-install snapshot(s); returns how long the installer was paused (ms)
static DWORD watchTrigger(DWORD pid, const std::wstring& name, int kind) {
    std::wstring winWhy, hostWhy, img = kind == 1 ? watchImage(pid) : L"";
    bool host = kind == 1 && watchInstallerHost(img, hostWhy);          // sec fix 28: msiexec / wusa are paused again
    if (kind == 1 && !host && watchWindowsPart(img, winWhy)) kind = 3;
    if (kind == 1) { uint64_t st = watchProcStart(pid);   // written BEFORE the pause, removed after the resume
        HANDLE f = CreateFileW(watchPausedPath().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) { std::string t = std::to_string(pid) + " " + std::to_string(st) + "\r\n"; DWORD w; WriteFile(f, t.data(), (DWORD)t.size(), &w, nullptr); CloseHandle(f); } }
    bool paused = kind == 1 && watchSuspend(pid, true);
    if (kind == 1 && !paused) DeleteFileW(watchPausedPath().c_str());
    DWORD t0 = GetTickCount();
    if (kind == 3) watchLog(L"installer detected: " + name + L" (pid " + std::to_wstring(pid) + L") - " + winWhy + L", not paused");
    if (kind != 3) watchLog(L"installer detected: " + name + L" (pid " + std::to_wstring(pid) + L")" + (paused ? (host ? L" - " + hostWhy + L", paused until the shadow copy exists" : std::wstring(L" - paused until the shadow copy exists")) : kind == 2 ? L" - Windows Update / servicing (not paused)" : L" - could not pause"));
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring store = setting(L"watchstore", L"");
    for (auto& d : watchDrives()) {
        std::wstring ev = L"Global\\SnapKitShadow-" + std::to_wstring(pid) + L"-" + std::to_wstring(GetTickCount());
        HANDLE e = CreateEventW(nullptr, TRUE, FALSE, ev.c_str());
        std::wstring cmd = L"\"" + std::wstring(exe) + L"\" create " + d + L" --tag pre-install --background --desc \"before " + name + L"\" --signal " + ev +
                           (store.empty() ? L"" : L" --store \"" + store + L"\"");
        STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS, nullptr, nullptr, &si, &pi)) {
            HANDLE w[2] = { e, pi.hProcess };
            DWORD used = GetTickCount() - t0, left = paused ? (used >= 180000 ? 0 : 180000 - used) : 180000;   // sec fix 25: 3 minutes in all
            DWORD r = WaitForMultipleObjects(2, w, FALSE, left);
            watchLog(L"  " + d + (r == WAIT_OBJECT_0 ? L": shadow copy made, snapshot continues in the background" : r == WAIT_OBJECT_0 + 1 ? L": snapshot process ended early (see snapshot.log)" : L": no shadow copy after 3 minutes - installer released"));
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        } else watchLog(L"  " + d + L": cannot start the snapshot (error " + std::to_wstring(GetLastError()) + L")");
        if (e) CloseHandle(e);
        if (paused && GetTickCount() - t0 >= 180000) {   // sec fix 25: never longer than 3 minutes, whatever the number of drives
            watchSuspend(pid, false); paused = false; DeleteFileW(watchPausedPath().c_str());
            watchLog(L"  installer resumed after the 3-minute limit (the snapshot goes on)");
        }
    }
    DWORD ms = GetTickCount() - t0;
    if (paused) { watchSuspend(pid, false); DeleteFileW(watchPausedPath().c_str()); watchLog(L"  installer resumed after " + std::to_wstring(ms) + L" ms"); }
    return ms;
}
static SECURITY_ATTRIBUTES* adminSa() {     // SYSTEM + Administrators: the GUI / CLI (admin) can see and stop the boot-task watcher (SYSTEM)
    static SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE}; static bool init = false;
    if (!init) { init = true; ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr); }
    return sa.lpSecurityDescriptor ? &sa : nullptr;
}
static int watchRun(int forSeconds) {
    HANDLE mx = CreateMutexW(adminSa(), TRUE, L"Global\\SnapKitWatcher");
    if (mx && GetLastError() == ERROR_ALREADY_EXISTS) { pr(L"The install watcher is already running.\n"); CloseHandle(mx); return 0; }
    HANDLE stop = CreateEventW(adminSa(), TRUE, FALSE, L"Global\\SnapKitWatchStop");
    if (stop) ResetEvent(stop);
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);
    watchResumeLeftover();   // sec fix 25
    watchLog(std::wstring(L"install watcher started (gap ") + setting(L"watchgap", L"60") + L" min) - " + SK_CREDIT);
    std::set<DWORD> seen; bool first = true; DWORD start = GetTickCount();
    while (true) {
        std::map<DWORD, std::wstring> names; std::vector<std::pair<DWORD, DWORD>> procs;   // pid, parent
        HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (sn != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
            for (BOOL ok = Process32FirstW(sn, &pe); ok; ok = Process32NextW(sn, &pe)) { names[pe.th32ProcessID] = pe.szExeFile; procs.push_back({pe.th32ProcessID, pe.th32ParentProcessID}); }
            CloseHandle(sn);
        }
        std::set<DWORD> now;
        for (auto& p : procs) {
            now.insert(p.first);
            if (first || seen.count(p.first)) continue;
            int k = installerKind(names[p.first], p.second, names);
            if (!k) continue;
            uint64_t last = _wcstoui64(setting(L"watchlast", L"0").c_str(), nullptr, 10), gap = (uint64_t)_wtoi(setting(L"watchgap", L"60").c_str());
            if (last && nowFt() - last < gap * 60ull * 10000000ull) { watchLog(L"installer detected: " + names[p.first] + L" - rate-limited (last pre-install snapshot less than " + std::to_wstring(gap) + L" min ago)"); continue; }
            saveSetting(L"watchlast", std::to_wstring(nowFt()));
            watchTrigger(p.first, names[p.first], k);
        }
        seen.swap(now); first = false;
        if (forSeconds > 0 && (GetTickCount() - start) / 1000 >= (DWORD)forSeconds) break;
        if (stop && WaitForSingleObject(stop, 2000) == WAIT_OBJECT_0) break;
        if (!stop) Sleep(2000);
    }
    watchLog(L"install watcher stopped");
    if (stop) CloseHandle(stop);
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
    return 0;
}
static bool watcherRunning() { HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\SnapKitWatcher"); if (m) { CloseHandle(m); return true; } return false; }
static int cmdWatch(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring schtasks = L"\"" + std::wstring(sys) + L"\\schtasks.exe\"";
    if (sub == L"run") return watchRun(a.size() >= 2 ? _wtoi(a[1].c_str()) : 0);
    if (sub == L"on") {
        saveSetting(L"watch", L"on");
        if (int rc = createTask(WATCH_TASK, L"<BootTrigger><Enabled>true</Enabled></BootTrigger>", L"watch run --quiet", true)) return rc;
        std::string out; runProcess(schtasks + L" /run /tn \"" + std::wstring(WATCH_TASK) + L"\"", &out);
        pr(L"Install watcher ON: a pre-install snapshot is taken before installers and Windows Update installs (at most one per %ls min).\n", setting(L"watchgap", L"60").c_str());
        return 0;
    }
    if (sub == L"off") {
        saveSetting(L"watch", L"off");
        HANDLE stop = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Global\\SnapKitWatchStop"); if (stop) { SetEvent(stop); CloseHandle(stop); }
        std::string out; runProcess(schtasks + L" /delete /f /tn \"" + std::wstring(WATCH_TASK) + L"\"", &out);
        for (int i = 0; i < 30 && watcherRunning(); ++i) Sleep(200);
        watchResumeLeftover();   // sec fix 25: nothing stays paused after "watch off"
        pr(L"Install watcher OFF.\n");
        return 0;
    }
    if (sub == L"gap") { if (a.size() < 2 || _wtoi(a[1].c_str()) < 0) { epr(L"usage: snapkit watch gap <minutes>\n"); return 1; } saveSetting(L"watchgap", std::to_wstring(_wtoi(a[1].c_str()))); pr(L"watch gap = %d min\n", _wtoi(a[1].c_str())); return 0; }
    if (sub == L"drives") { std::wstring v; for (size_t i = 1; i < a.size(); ++i) v += (v.empty() ? L"" : L" ") + a[i]; if (v.empty()) v = L"auto"; saveSetting(L"watchdrives", v); pr(L"watch drives = %ls\n", v.c_str()); return 0; }
    if (sub == L"store") { std::wstring v = a.size() >= 2 && _wcsicmp(a[1].c_str(), L"default") != 0 ? a[1] : L""; saveSetting(L"watchstore", v); pr(L"watch store = %ls\n", v.empty() ? L"default" : v.c_str()); return 0; }
    if (sub == L"reset") { saveSetting(L"watchlast", L"0"); pr(L"Rate limit reset.\n"); return 0; }
    if (sub == L"status") {
        bool on = lower(setting(L"watch", L"off")) == L"on";
        std::string out; bool task = runProcess(schtasks + L" /query /tn \"" + std::wstring(WATCH_TASK) + L"\"", &out) == 0;
        uint64_t last = _wcstoui64(setting(L"watchlast", L"0").c_str(), nullptr, 10);
        if (g_opt.tsv) pr(L"%ls\t%d\t%d\t%ls\t%ls\t%ls\n", on ? L"on" : L"off", task ? 1 : 0, watcherRunning() ? 1 : 0, setting(L"watchgap", L"60").c_str(),
                          setting(L"watchdrives", L"auto").c_str(), last ? fmtTime(last).c_str() : L"-");
        else pr(L"Install watcher: %ls  (task %ls, %ls)\nGap: %ls min   Drives: %ls   Store: %ls\nLast pre-install snapshot: %ls\nLog: %ls\n",
                on ? L"ON" : L"OFF", task ? L"installed" : L"not installed", watcherRunning() ? L"running" : L"not running", setting(L"watchgap", L"60").c_str(),
                setting(L"watchdrives", L"auto").c_str(), setting(L"watchstore", L"default").c_str(), last ? fmtTime(last).c_str() : L"never", watchLogPath().c_str());
        return on ? 0 : 1;
    }
    epr(L"usage: snapkit watch on|off|status|gap <min>|drives <C: D:|auto>|store <store|default>|reset|run [seconds]\n");
    return 1;
}
#else
static int cmdWatch(const std::vector<std::wstring>&) { return 1; }
#endif

// ---------------------------------------------------------------- 0.5c features 6 + 7: boot hotkey, boot-fail auto rescue
// Both only change Windows Boot Manager settings with bcdedit (no driver, nothing replaced on disk), work on BIOS and
// UEFI PCs (both use the same Windows Boot Manager), and are undone exactly: the values that were there before are
// saved in %ProgramData%\SnapKit\settings.ini and put back by "off".
//
// boot-key on [--key F11] [--menu N] : a key pressed while the PC starts boots SnapKit Restore
//   ({bootmgr} customactions <key> 0x5400000F + custom:5400000F = SnapKit entry, the OEM "F11 recovery" mechanism);
//   --menu N also shows the boot menu (with SnapKit Restore) for N seconds at every start, for PCs where the key
//   is not seen (fast USB keyboards, UEFI fast boot, Windows Fast Startup).
// rescue on : when Windows fails to start (Boot Manager sees 2 failed starts in a row, so the 3rd start), Windows
//   opens SnapKit Restore instead of Automatic Repair: {default} recoverysequence = SnapKit entry, recoveryenabled yes.
//   The restore menu asks the restore password (if set) before anything is written.
#if SKF_BOOTKEY || SKF_RESCUE
static int bcd(const std::wstring& args, std::string* out = nullptr) {
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::string o; int rc = runProcess(L"\"" + std::wstring(sys) + L"\\bcdedit.exe\" " + args, &o);
    if (out) *out = o;
    return rc;
}
static std::wstring snapkitBootGuid() {
    if (!g_opt.entry.empty()) return g_opt.entry;                       // --entry {guid} (tests, custom entries)
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring dir = exe; dir = dir.substr(0, dir.find_last_of(L'\\'));
    wchar_t pf[MAX_PATH] = {0}; GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
    std::vector<uint8_t> b;
    if (!readBytes(dir + L"\\bootentry.txt", b) && !readBytes(std::wstring(pf) + L"\\SnapKit\\bootentry.txt", b)) return L"";
    std::string g(b.begin(), b.end()); size_t s0 = g.find('{'), s1 = g.find('}');
    return (s0 == std::string::npos || s1 == std::string::npos || s1 < s0) ? L"" : fromUtf8(g.substr(s0, s1 - s0 + 1));
}
static int snapkitBootTextFor(std::wstring& text) {          // extra stores fix: 'bcdedit /enum {SnapKit Restore}' text
    text.clear(); std::wstring g = snapkitBootGuid(); if (g.empty()) return 3;
    std::string o; int rc = runProcess(L"\"" + spSys(L"bcdedit.exe") + L"\" /enum " + g, &o);
    text = fromUtf8(o); return rc;
}
// value of one element in "bcdedit /enum <id> /v" output ("" = not set)
static std::wstring bcdValue(const std::wstring& id, const std::wstring& name) {
    std::string o; if (bcd(L"/enum " + id + L" /v", &o)) return L"";
    std::wstring w = fromUtf8(o), ln = lower(name);
    size_t st = 0;
    while (st < w.size()) {
        size_t e = w.find(L'\n', st); if (e == std::wstring::npos) e = w.size();
        std::wstring l = trim(w.substr(st, e - st)); st = e + 1;
        size_t sp = l.find_first_of(L" \t"); if (sp == std::wstring::npos) continue;
        if (lower(l.substr(0, sp)) == ln) return trim(l.substr(sp));
    }
    return L"";
}
// bcdedit /enum of a missing object can still exit 0 ("no matching objects"), so the entry exists only when its own
// identifier line is printed (/v shows the real GUID, never an alias like {current})
static bool guidExists(const std::wstring& g) {
    std::string o; if (g.empty() || bcd(L"/enum " + g + L" /v", &o) != 0) return false;
    return lower(fromUtf8(o)).find(lower(g)) != std::wstring::npos;
}
#endif

#if SKF_BOOTKEY
// Boot Manager key codes used in customactions (0x10000kk000001): F11 = 0x85 and F12 = 0x86 are the OEM-documented ones
static bool bootKeyCode(const std::wstring& k, std::wstring& code) {
    std::wstring u = lower(k);
    if (u == L"f11") code = L"0x1000085000001"; else if (u == L"f12") code = L"0x1000086000001"; else return false;
    return true;
}
static int cmdBootKey(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    std::wstring guid = snapkitBootGuid();
    if (sub == L"status") {
        std::wstring ca = bcdValue(L"{bootmgr}", L"customactions"), cu = bcdValue(L"{bootmgr}", L"custom:5400000f");
        bool on = !guid.empty() && !ca.empty() && _wcsicmp(cu.c_str(), guid.c_str()) == 0;
        std::wstring key = setting(L"bootkey", L"F11"), menu = bcdValue(L"{bootmgr}", L"displaybootmenu"), to = bcdValue(L"{bootmgr}", L"timeout");
        if (g_opt.tsv) pr(L"%ls\t%ls\t%ls\t%ls\t%ls\n", on ? L"on" : L"off", key.c_str(), guid.c_str(), menu.c_str(), to.c_str());
        else pr(L"Boot hotkey: %ls%ls\nSnapKit Restore entry: %ls\nBoot menu shown: %ls, timeout %ls s\n", on ? L"ON - press " : L"OFF", on ? key.c_str() : L"",
                guid.empty() ? L"(not installed)" : guid.c_str(), menu.empty() ? L"no" : menu.c_str(), to.empty() ? L"-" : to.c_str());
        return on ? 0 : 1;
    }
    if (sub == L"on") {
        if (guid.empty() || !guidExists(guid)) { epr(L"ERROR: the SnapKit Restore boot entry is not installed (run SnapKitSetup).\n"); return 4; }
        std::wstring key = g_opt.key.empty() ? L"F11" : g_opt.key, code;
        if (!bootKeyCode(key, code)) { epr(L"ERROR: --key must be F11 or F12 (the keys Windows Boot Manager documents for this).\n"); return 1; }
        if (setting(L"bootkey_saved", L"") != L"1") {               // remember what was there, once
            saveSetting(L"bootkey_prev_timeout", bcdValue(L"{bootmgr}", L"timeout"));
            saveSetting(L"bootkey_prev_menu", bcdValue(L"{bootmgr}", L"displaybootmenu"));
            saveSetting(L"bootkey_saved", L"1");
        }
        std::string o;
        if (bcd(L"/set {bootmgr} customactions " + code + L" 0x5400000F", &o) || bcd(L"/set {bootmgr} custom:5400000F " + guid, &o)) {
            epr(L"ERROR: bcdedit failed: %ls\n", fromUtf8(o).c_str()); return 4;
        }
        if (g_opt.menuSeconds >= 0) {
            bcd(L"/set {bootmgr} displaybootmenu yes"); bcd(L"/timeout " + std::to_wstring(g_opt.menuSeconds));
            saveSetting(L"bootmenu", std::to_wstring(g_opt.menuSeconds));
        }
        saveSetting(L"bootkey", key);
        pr(L"Boot hotkey ON: press %ls while the PC starts to open SnapKit Restore (%ls).%ls\n", key.c_str(), guid.c_str(),
           g_opt.menuSeconds >= 0 ? (L" The boot menu is also shown for " + std::to_wstring(g_opt.menuSeconds) + L" s.").c_str() : L"");
        pr(L"Note: with Windows Fast Startup or UEFI fast boot the key may not be seen; use --menu N, or the Rescue USB.\n");
        return 0;
    }
    if (sub == L"off") {
        bcd(L"/deletevalue {bootmgr} customactions"); bcd(L"/deletevalue {bootmgr} custom:5400000F");
        if (setting(L"bootkey_saved", L"") == L"1") {
            std::wstring to = setting(L"bootkey_prev_timeout", L""), menu = lower(setting(L"bootkey_prev_menu", L""));
            if (!to.empty()) bcd(L"/timeout " + to);
            if (menu == L"yes") bcd(L"/set {bootmgr} displaybootmenu yes"); else bcd(L"/deletevalue {bootmgr} displaybootmenu");
            saveSetting(L"bootkey_saved", L""); saveSetting(L"bootmenu", L"");
        }
        pr(L"Boot hotkey OFF (boot manager settings put back).\n");
        return 0;
    }
    epr(L"usage: snapkit boot-key on [--key F11|F12] [--menu N] | off | status\n");
    return 1;
}
#else
static int cmdBootKey(const std::vector<std::wstring>&) { return 1; }
#endif

#if SKF_RESCUE
static int cmdRescue(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    std::wstring guid = snapkitBootGuid(), os = g_opt.osEntry.empty() ? L"{default}" : g_opt.osEntry;
    if (sub == L"status") {
        std::wstring rs = bcdValue(os, L"recoverysequence"), re = lower(bcdValue(os, L"recoveryenabled"));
        bool on = !guid.empty() && _wcsicmp(rs.c_str(), guid.c_str()) == 0 && re == L"yes";
        if (g_opt.tsv) pr(L"%ls\t%ls\t%ls\t%ls\n", on ? L"on" : L"off", rs.c_str(), re.c_str(), setting(L"rescue_prev_seq", L"").c_str());
        else pr(L"Boot-fail auto rescue: %ls\nWindows entry %ls: recoverysequence %ls, recoveryenabled %ls\n%ls", on ? L"ON" : L"OFF", os.c_str(),
                rs.empty() ? L"-" : rs.c_str(), re.empty() ? L"-" : re.c_str(),
                on ? L"After 2 failed starts in a row, the next start opens SnapKit Restore (restore password asked if set).\n" : L"");
        return on ? 0 : 1;
    }
    if (sub == L"on") {
        if (guid.empty() || !guidExists(guid)) { epr(L"ERROR: the SnapKit Restore boot entry is not installed (run SnapKitSetup).\n"); return 4; }
        std::wstring prev = bcdValue(os, L"recoverysequence");
        if (setting(L"rescue_saved", L"") != L"1") {
            saveSetting(L"rescue_prev_seq", prev); saveSetting(L"rescue_prev_enabled", bcdValue(os, L"recoveryenabled"));
            saveSetting(L"rescue_prev_policy", bcdValue(os, L"bootstatuspolicy")); saveSetting(L"rescue_saved", L"1");
        }
        std::string o;
        if (bcd(L"/set " + os + L" recoverysequence " + guid, &o) || bcd(L"/set " + os + L" recoveryenabled yes", &o)) { epr(L"ERROR: bcdedit failed: %ls\n", fromUtf8(o).c_str()); return 4; }
        bcd(L"/set " + os + L" bootstatuspolicy DisplayAllFailures");
        pr(L"Boot-fail auto rescue ON: when Windows fails to start twice in a row, the next start opens SnapKit Restore (%ls).\n", guid.c_str());
        if (!prev.empty() && _wcsicmp(prev.c_str(), guid.c_str()) != 0) pr(L"(Windows Recovery %ls is kept and comes back with 'snapkit rescue off'.)\n", prev.c_str());
        return 0;
    }
    if (sub == L"off") {
        if (setting(L"rescue_saved", L"") == L"1") {
            std::wstring prev = setting(L"rescue_prev_seq", L""), en = lower(setting(L"rescue_prev_enabled", L""));
            if (!prev.empty()) bcd(L"/set " + os + L" recoverysequence " + prev); else bcd(L"/deletevalue " + os + L" recoverysequence");
            if (en == L"no") bcd(L"/set " + os + L" recoveryenabled no"); else if (en.empty()) bcd(L"/deletevalue " + os + L" recoveryenabled");
            std::wstring pol = setting(L"rescue_prev_policy", L"");        // e.g. IgnoreAllFailures on some PCs: put back exactly
            if (!pol.empty()) bcd(L"/set " + os + L" bootstatuspolicy " + pol); else bcd(L"/deletevalue " + os + L" bootstatuspolicy");
            saveSetting(L"rescue_saved", L"");
        }
        pr(L"Boot-fail auto rescue OFF (Windows recovery settings put back).\n");
        return 0;
    }
    if (sub == L"simulate") {           // CI: what the boot manager would start after N failed starts (no reboot)
        int fails = a.size() >= 2 ? _wtoi(a[1].c_str()) : 2;
        std::wstring rs = bcdValue(os, L"recoverysequence"), re = lower(bcdValue(os, L"recoveryenabled"));
        bool rec = fails >= 2 && re == L"yes" && !rs.empty();
        std::wstring target = rec ? rs : os;
        bool isSk = !guid.empty() && _wcsicmp(target.c_str(), guid.c_str()) == 0;
        pr(L"After %d failed start(s): Boot Manager starts %ls%ls\n", fails, target.c_str(), isSk ? L" = SnapKit Restore" : rec ? L" (Windows recovery)" : L" (Windows)");
        return isSk ? 0 : 1;
    }
    epr(L"usage: snapkit rescue on | off | status | simulate <failed starts>\n");
    return 1;
}
#else
static int cmdRescue(const std::vector<std::wstring>&) { return 1; }
#endif

// ---------------------------------------------------------------- sec fix 12 (2026-12-17): which program to pause
// The ransomware shield used to pause the process that wrote the most BYTES. On the CI runner that was the Azure agent
// (WaAppAgent.exe), not the program that was encrypting files. Now the suspect is chosen by FILES TOUCHED:
//  - while many files are changing (a quarter of the threshold), the shield starts a short private ETW session on the
//    Windows "Kernel-File" provider (Windows 8 and newer, no driver, user-mode trace) and notes, per process, the names
//    of files on the protected drives that it opened AND then wrote to or renamed (a virus scanner that only reads the
//    changed files is not counted). The session is stopped again when things are quiet, so a normal PC
//    pays nothing for it;
//  - at an alarm each process gets a score = the number of DISTINCT changed files (from the change journal: overwritten,
//    truncated or renamed, old and new names) that it opened. The process with the most is the suspect;
//  - at least 5 files are needed. A program signed by Microsoft (Windows parts, Defender, the Azure / Windows agents,
//    PowerShell ...) is paused only with STRONG evidence: at least max(20, threshold / 4) files AND at least half of all
//    the changed files that any process was seen opening;
//  - core Windows processes (csrss, lsass, services, wininit, smss, winlogon, System) and SnapKit itself are never paused;
//  - Windows 7 has no Kernel-File provider: there the score is the number of write operations (not bytes) since the
//    last check, and a Microsoft-signed program is never paused on that estimate alone.
// The alarm text names the files-touched count, or says plainly why nothing was paused.
#if SKF_SHIELD
#include <evntrace.h>
#include <evntcons.h>
#include <wintrust.h>
#include <mscat.h>
static const GUID SKW_KERNEL_FILE = { 0xEDD08927, 0x9CC4, 0x4E65, { 0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89 } };   // Microsoft-Windows-Kernel-File
static const wchar_t* SKW_SESSION = L"SnapKit Shield Files";
static uint64_t skwKey(size_t vol, const std::wstring& leafLower) {     // FNV-1a over volume index + lower-case file name
    uint64_t h = 1469598103934665603ull ^ (uint64_t)(vol + 1);
    for (wchar_t c : leafLower) { h ^= (uint16_t)c; h *= 1099511628211ull; }
    return h;
}
struct SkWho {
    CRITICAL_SECTION cs; bool csInit = false;
    std::vector<std::wstring> devs;                                     // "\device\harddiskvolume3\" per protected drive
    std::map<DWORD, std::map<uint64_t, DWORD>> opened;                  // pid -> key of a file it wrote / renamed -> tick
    std::map<uint64_t, std::pair<DWORD, uint64_t>> fileObj;             // kernel file object -> (opening pid, file name key)
    std::map<uint64_t, DWORD> pendingWrite;                             // write / rename seen before its create: file object -> tick
    uint64_t events = 0;                                                // Kernel-File create events seen (any drive)
    TRACEHANDLE session = 0, consumer = INVALID_PROCESSTRACE_HANDLE; HANDLE thread = nullptr; DWORD startTick = 0;
    std::vector<uint8_t> props;
};
static SkWho g_who;
static DWORD skwPidOf(PEVENT_RECORD r, size_t tidOff) {               // the issuing process (header, else the issuing thread's)
    DWORD pid = r->EventHeader.ProcessId;
    if (pid > 4 && pid != 0xFFFFFFFF) return pid;
    if (r->UserDataLength < tidOff + 4) return 0;
    DWORD tid = *(const DWORD*)((const uint8_t*)r->UserData + tidOff);
    HANDLE t = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid); if (!t) return 0;
    pid = GetProcessIdOfThread(t); CloseHandle(t); return pid;
}
static void WINAPI skwEvent(PEVENT_RECORD r) {
    if (!IsEqualGUID(r->EventHeader.ProviderId, SKW_KERNEL_FILE) || !r->UserData) return;
    USHORT id = r->EventHeader.EventDescriptor.Id;
    size_t ps = (r->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8, n = r->UserDataLength;
    const uint8_t* d = (const uint8_t*)r->UserData;
    auto ptrAt = [&](size_t off) -> uint64_t { if (off + ps > n) return 0; return ps == 8 ? *(const uint64_t*)(d + off) : *(const uint32_t*)(d + off); };
    if (id == 12 || id == 30) {                                         // Create / CreateNewFile: Irp, FileObject, 4 x uint32, FileName
        EnterCriticalSection(&g_who.cs); ++g_who.events; LeaveCriticalSection(&g_who.cs);
        size_t off = 2 * ps + 16;
        if (n < off + 4) return;
        const wchar_t* w = (const wchar_t*)(d + off);
        size_t maxc = (n - off) / 2, len = 0;
        while (len < maxc && w[len]) ++len;
        if (len < 2 || w[0] != L'\\') return;
        std::wstring p = lower(std::wstring(w, len));
        for (size_t v = 0; v < g_who.devs.size(); ++v) {
            const std::wstring& dv = g_who.devs[v];
            if (p.size() > dv.size() && p.compare(0, dv.size(), dv) == 0) {
                DWORD pid = skwPidOf(r, 2 * ps);
                if (pid <= 4 || pid == GetCurrentProcessId()) return;
                uint64_t k = skwKey(v, p.substr(p.find_last_of(L'\\') + 1)), fo = ptrAt(ps);
                EnterCriticalSection(&g_who.cs);
                if (g_who.fileObj.size() > 100000) g_who.fileObj.clear();   // bounded memory
                g_who.fileObj[fo] = { pid, k };
                auto pw = g_who.pendingWrite.find(fo);                  // its write / rename arrived first (another CPU's buffer)
                if (pw != g_who.pendingWrite.end()) { if (GetTickCount() - pw->second < 5000) g_who.opened[pid][k] = GetTickCount(); g_who.pendingWrite.erase(pw); }
                LeaveCriticalSection(&g_who.cs);
                return;
            }
        }
        return;
    }
    // a file counts as TOUCHED only when the process that opened it writes to it (16 Write: ByteOffset, Irp, FileObject ...)
    // or renames it (27 RenamePath: Irp, FileObject ...); virus scanners and indexers only read, so they are not counted
    uint64_t fo = id == 16 ? ptrAt(8 + ps) : id == 27 ? ptrAt(ps) : 0;
    if (!fo) return;
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_who.cs);
    auto it = g_who.fileObj.find(fo);
    if (it != g_who.fileObj.end()) {
        auto& m = g_who.opened[it->second.first];
        if (m.size() > 50000) m.clear();
        m[it->second.second] = now;
    } else {                                                            // real-time ETW does not sort the CPUs' buffers
        if (g_who.pendingWrite.size() > 20000) g_who.pendingWrite.clear();
        g_who.pendingWrite[fo] = now;
    }
    LeaveCriticalSection(&g_who.cs);
}
static DWORD WINAPI skwThread(LPVOID) { ProcessTrace(&g_who.consumer, 1, nullptr, nullptr); return 0; }
static EVENT_TRACE_PROPERTIES* skwProps() {
    g_who.props.assign(sizeof(EVENT_TRACE_PROPERTIES) + 1024 * sizeof(wchar_t), 0);
    auto* p = (EVENT_TRACE_PROPERTIES*)g_who.props.data();
    p->Wnode.BufferSize = (ULONG)g_who.props.size(); p->Wnode.Flags = WNODE_FLAG_TRACED_GUID; p->Wnode.ClientContext = 1;
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE; p->FlushTimer = 1; p->BufferSize = 64; p->MinimumBuffers = 4; p->MaximumBuffers = 32;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    return p;
}
static bool skwRunning() { return g_who.session != 0; }
static void skwSetDrives(const std::vector<std::wstring>& letters) {   // shield drive order = volume index of the hits
    if (!g_who.csInit) { InitializeCriticalSection(&g_who.cs); g_who.csInit = true; }
    g_who.devs.clear();
    for (auto& l : letters) {
        wchar_t t[1024] = {0}; std::wstring dl = l.substr(0, 2);
        g_who.devs.push_back(QueryDosDeviceW(dl.c_str(), t, 1024) ? lower(std::wstring(t)) + L"\\" : L"?\\");
    }
}
static void skwStop() {
    if (!g_who.session) return;
    ControlTraceW(g_who.session, nullptr, skwProps(), EVENT_TRACE_CONTROL_STOP);
    if (g_who.consumer != INVALID_PROCESSTRACE_HANDLE) CloseTrace(g_who.consumer);
    if (g_who.thread) { WaitForSingleObject(g_who.thread, 5000); CloseHandle(g_who.thread); }
    g_who.session = 0; g_who.consumer = INVALID_PROCESSTRACE_HANDLE; g_who.thread = nullptr;
}
static bool skwStart() {
    if (g_who.session) return true;
    if (!g_who.csInit) { InitializeCriticalSection(&g_who.cs); g_who.csInit = true; }
    ControlTraceW(0, SKW_SESSION, skwProps(), EVENT_TRACE_CONTROL_STOP);   // a left-over session of a killed shield
    TRACEHANDLE h = 0;
    if (StartTraceW(&h, SKW_SESSION, skwProps()) != ERROR_SUCCESS) return false;
    // keywords 0x80 CREATE, 0x200 WRITE, 0x800 RENAME_SETLINK_PATH, 0x1000 CREATE_NEW_FILE; level 4 = information
    if (EnableTraceEx2(h, &SKW_KERNEL_FILE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0x80 | 0x200 | 0x800 | 0x1000, 0, 0, nullptr) != ERROR_SUCCESS) {
        ControlTraceW(h, nullptr, skwProps(), EVENT_TRACE_CONTROL_STOP); return false;
    }
    EVENT_TRACE_LOGFILEW lf{}; lf.LoggerName = (LPWSTR)SKW_SESSION;
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD; lf.EventRecordCallback = skwEvent;
    TRACEHANDLE c = OpenTraceW(&lf);
    if (c == INVALID_PROCESSTRACE_HANDLE) { ControlTraceW(h, nullptr, skwProps(), EVENT_TRACE_CONTROL_STOP); return false; }
    g_who.session = h; g_who.consumer = c; g_who.startTick = GetTickCount();
    g_who.thread = CreateThread(nullptr, 0, skwThread, nullptr, 0, nullptr);
    return true;
}
static void skwCleanLeftover() { ControlTraceW(0, SKW_SESSION, skwProps(), EVENT_TRACE_CONTROL_STOP); }   // a killed shield's session
static void skwPrune(DWORD maxAgeMs) {                                 // forget opens older than maxAgeMs
    if (!g_who.csInit) return;
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_who.cs);
    for (auto it = g_who.opened.begin(); it != g_who.opened.end();) {
        for (auto j = it->second.begin(); j != it->second.end();) { if (now - j->second > maxAgeMs) j = it->second.erase(j); else ++j; }
        if (it->second.empty()) it = g_who.opened.erase(it); else ++it;
    }
    if (!maxAgeMs) { g_who.fileObj.clear(); g_who.pendingWrite.clear(); }
    LeaveCriticalSection(&g_who.cs);
}
// ---- "signed by Microsoft" (embedded Authenticode signature, or a Windows catalog for in-box files); wintrust.dll is
// loaded from System32 by full path only (never from the program's folder)
static std::wstring skSignerOf(const std::wstring& path) {            // "" = not signed / not trusted; else the signer name
    static std::map<std::wstring, std::wstring> cache;
    std::wstring key = lower(path);
    auto ci = cache.find(key); if (ci != cache.end()) return ci->second;
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    static HMODULE wt = LoadLibraryW((std::wstring(sys) + L"\\wintrust.dll").c_str());
    if (!wt) return L"";
    typedef LONG (WINAPI *WVT)(HWND, GUID*, LPVOID);
    typedef CRYPT_PROVIDER_DATA* (WINAPI *PD)(HANDLE);
    typedef CRYPT_PROVIDER_SGNR* (WINAPI *PS)(CRYPT_PROVIDER_DATA*, DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *CA1)(HCATADMIN*, const GUID*, DWORD);
    typedef BOOL (WINAPI *CA2)(HCATADMIN*, const GUID*, const WCHAR*, const CERT_STRONG_SIGN_PARA*, DWORD);
    typedef BOOL (WINAPI *CH1)(HANDLE, DWORD*, BYTE*, DWORD);
    typedef BOOL (WINAPI *CH2)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);
    typedef HCATINFO (WINAPI *CE)(HCATADMIN, BYTE*, DWORD, DWORD, HCATINFO*);
    typedef BOOL (WINAPI *CI)(HCATINFO, CATALOG_INFO*, DWORD);
    typedef BOOL (WINAPI *CRC)(HCATADMIN, HCATINFO, DWORD);
    typedef BOOL (WINAPI *CR)(HCATADMIN, DWORD);
    auto wvt = (WVT)GetProcAddress(wt, "WinVerifyTrust"); auto pd = (PD)GetProcAddress(wt, "WTHelperProvDataFromStateData");
    auto psg = (PS)GetProcAddress(wt, "WTHelperGetProvSignerFromChain");
    auto ca1 = (CA1)GetProcAddress(wt, "CryptCATAdminAcquireContext"); auto ca2 = (CA2)GetProcAddress(wt, "CryptCATAdminAcquireContext2");
    auto ch1 = (CH1)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle"); auto ch2 = (CH2)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle2");
    auto ce = (CE)GetProcAddress(wt, "CryptCATAdminEnumCatalogFromHash"); auto cinf = (CI)GetProcAddress(wt, "CryptCATCatalogInfoFromContext");
    auto crc = (CRC)GetProcAddress(wt, "CryptCATAdminReleaseCatalogContext"); auto cr = (CR)GetProcAddress(wt, "CryptCATAdminReleaseContext");
    if (!wvt || !pd || !psg) return L"";
    GUID act = { 0xaac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x0, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };   // WINTRUST_ACTION_GENERIC_VERIFY_V2
    auto verify = [&](WINTRUST_DATA& wd) -> std::wstring {
        wd.cbStruct = sizeof(wd); wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        LONG st = wvt((HWND)INVALID_HANDLE_VALUE, &act, &wd);
        std::wstring name;
        if (st == 0) {
            if (CRYPT_PROVIDER_DATA* d = pd(wd.hWVTStateData))
                if (CRYPT_PROVIDER_SGNR* s = psg(d, 0, FALSE, 0))
                    if (s->csCertChain && s->pasCertChain && s->pasCertChain[0].pCert) {
                        wchar_t nm[256] = {0};
                        CertGetNameStringW(s->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nm, 256);
                        name = nm; if (name.empty()) name = L"(signed)";
                    }
        }
        wd.dwStateAction = WTD_STATEACTION_CLOSE; wvt((HWND)INVALID_HANDLE_VALUE, &act, &wd);
        return name;
    };
    std::wstring res;
    {   // 1. embedded signature
        WINTRUST_FILE_INFO fi{}; fi.cbStruct = sizeof(fi); fi.pcwszFilePath = path.c_str();
        WINTRUST_DATA wd{}; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
        res = verify(wd);
    }
    if (res.empty() && ce && cinf && crc && cr) {   // 2. catalog (in-box Windows files): SHA-256 catalogs first (Win8+), then SHA-1
        HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            for (int pass = 0; pass < 2 && res.empty(); ++pass) {
                HCATADMIN adm = nullptr; BYTE hash[64]; DWORD hn = sizeof(hash); bool ok = false;
                if (pass == 0) { if (ca2 && ch2 && ca2(&adm, nullptr, L"SHA256", nullptr, 0)) ok = ch2(adm, f, &hn, hash, 0) != 0; }
                else if (ca1 && ch1 && ca1(&adm, nullptr, 0)) ok = ch1(f, &hn, hash, 0) != 0;
                if (ok) {
                    HCATINFO cat = ce(adm, hash, hn, 0, nullptr);
                    if (cat) {
                        CATALOG_INFO inf{}; inf.cbStruct = sizeof(inf);
                        if (cinf(cat, &inf, 0)) {
                            std::wstring tag; wchar_t hx[3];
                            for (DWORD i = 0; i < hn; ++i) { swprintf(hx, 3, L"%02X", hash[i]); tag += hx; }
                            struct CatInfo8 { WINTRUST_CATALOG_INFO base; HCATADMIN adm; } c{};   // Windows 8 layout adds hCatAdmin
                            c.base.cbStruct = pass == 0 ? sizeof(CatInfo8) : sizeof(WINTRUST_CATALOG_INFO);
                            c.base.pcwszCatalogFilePath = inf.wszCatalogFile; c.base.pcwszMemberTag = tag.c_str();
                            c.base.pcwszMemberFilePath = path.c_str(); c.base.hMemberFile = f;
                            c.base.pbCalculatedFileHash = hash; c.base.cbCalculatedFileHash = hn; c.adm = adm;
                            WINTRUST_DATA wd{}; wd.dwUnionChoice = WTD_CHOICE_CATALOG; wd.pCatalog = &c.base;
                            res = verify(wd);
                        }
                        crc(adm, cat, 0);
                    }
                }
                if (adm) cr(adm, 0);
            }
            CloseHandle(f);
        }
    }
    cache[key] = res;
    return res;
}
static bool skMicrosoftSigned(const std::wstring& path, std::wstring* signer = nullptr) {
    if (path.empty()) return false;
    std::wstring s = skSignerOf(path); if (signer) *signer = s;
    return s.rfind(L"Microsoft ", 0) == 0;                             // "Microsoft Corporation", "Microsoft Windows", ...
}
static bool skCriticalProcess(const std::wstring& nameLower) {        // never paused: the PC would hang
    static const wchar_t* crit[] = { L"system", L"registry", L"memory compression", L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe",
                                     L"services.exe", L"lsass.exe", L"lsaiso.exe", L"fontdrvhost.exe", L"dwm.exe" };
    for (auto* c : crit) if (nameLower == c) return true;
    return nameLower.rfind(L"snapkit", 0) == 0;
}
struct SkSuspect { DWORD pid = 0; std::wstring name, path; size_t files = 0; uint64_t writeOps = 0; bool ms = false; };
struct SkVerdict { int pick = -1; std::wstring why; };
// The decision itself (no system calls, unit-tested with "shield decide" in TEST builds).
// haveFiles = file-touch data was collected (Kernel-File events seen); totalMatched = changed files any process opened.
static SkVerdict skDecide(const std::vector<SkSuspect>& c, bool haveFiles, size_t totalMatched, int thr) {
    SkVerdict v; int best = -1, msTop = -1;
    size_t strong = std::max<size_t>(20, (size_t)thr / 4);
    for (size_t i = 0; i < c.size(); ++i) {
        if (skCriticalProcess(lower(c[i].name))) continue;
        if (haveFiles) { if (c[i].files && (best < 0 || c[i].files > c[best].files)) best = (int)i; }
        else if (c[i].writeOps) {                                       // Windows 7 estimate: Microsoft-signed programs are left out
            if (c[i].ms) { if (msTop < 0 || c[i].writeOps > c[msTop].writeOps) msTop = (int)i; }
            else if (best < 0 || c[i].writeOps > c[best].writeOps) best = (int)i;
        }
    }
    if (best < 0 && msTop >= 0) {
        wchar_t b[300]; swprintf(b, 300, L"%ls is signed by Microsoft; without file-touch data (Windows 7) it is never paused", c[msTop].name.c_str()); v.why = b; return v;
    }
    if (best < 0) { v.why = L"no program could be tied to the changed files"; return v; }
    const SkSuspect& s = c[best];
    wchar_t b[400];
    if (haveFiles) {
        if (s.files < 5) { swprintf(b, 400, L"%ls touched only %zu of the changed files (5 needed)", s.name.c_str(), s.files); v.why = b; return v; }
        if (s.ms && !(s.files >= strong && s.files * 2 >= totalMatched)) {
            swprintf(b, 400, L"%ls is signed by Microsoft and touched only %zu of the changed files (%zu and half of them needed)", s.name.c_str(), s.files, strong);
            v.why = b; return v;
        }
        swprintf(b, 400, L"%zu files touched", s.files); v.why = b; v.pick = best; return v;
    }
    if (s.writeOps < (uint64_t)thr) { swprintf(b, 400, L"%ls made only %llu write operations", s.name.c_str(), (unsigned long long)s.writeOps); v.why = b; return v; }
    swprintf(b, 400, L"%llu write operations, no file-touch data on this Windows", (unsigned long long)s.writeOps); v.why = b; v.pick = best; return v;
}
static std::wstring skProcPath(DWORD pid) {
    std::wstring r; HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) { wchar_t p[MAX_PATH * 2]; DWORD n = MAX_PATH * 2; if (QueryFullProcessImageNameW(h, 0, p, &n)) r.assign(p, n); CloseHandle(h); }
    return r;
}
// running processes with their write-operation delta since the previous call (prev: pid -> WriteOperationCount)
static std::vector<SkSuspect> skProcesses(std::map<DWORD, uint64_t>& prev) {
    std::vector<SkSuspect> v; std::map<DWORD, uint64_t> cur;
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (sn == INVALID_HANDLE_VALUE) return v;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe); DWORD self = GetCurrentProcessId();
    for (BOOL ok = Process32FirstW(sn, &pe); ok; ok = Process32NextW(sn, &pe)) {
        if (pe.th32ProcessID <= 4 || pe.th32ProcessID == self) continue;
        SkSuspect s; s.pid = pe.th32ProcessID; s.name = pe.szExeFile;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, s.pid);
        if (h) {
            IO_COUNTERS io{};
            if (GetProcessIoCounters(h, &io)) { cur[s.pid] = io.WriteOperationCount; auto it = prev.find(s.pid); s.writeOps = it == prev.end() ? 0 : io.WriteOperationCount - it->second; }
            CloseHandle(h);
        }
        v.push_back(s);
    }
    CloseHandle(sn);
    prev.swap(cur);
    return v;
}
// Choose the process to pause. hitKeys = name keys of the files changed in the window (journal).
static SkVerdict skFindSuspect(std::map<DWORD, uint64_t>& io, const std::set<uint64_t>& hitKeys, int thr, std::vector<SkSuspect>& c, bool& haveFiles) {
    if (skwRunning() && GetTickCount() - g_who.startTick < 3000) Sleep(3000 - (GetTickCount() - g_who.startTick));   // let a fresh trace collect
    if (skwRunning()) Sleep(1200);                                       // ETW real-time buffers flush every second
    c = skProcesses(io);
    std::set<uint64_t> matched; uint64_t events = 0;
    if (g_who.csInit) {
        EnterCriticalSection(&g_who.cs);
        events = g_who.events;
        for (auto& s : c) {
            auto it = g_who.opened.find(s.pid); if (it == g_who.opened.end()) continue;
            for (auto& kv : it->second) if (hitKeys.count(kv.first)) { ++s.files; matched.insert(kv.first); }
        }
        LeaveCriticalSection(&g_who.cs);
    }
    haveFiles = events > 0;
    // signature only for the few that matter (it reads the file): every process with file evidence, and the top writers
    std::vector<size_t> idx(c.size()); for (size_t i = 0; i < c.size(); ++i) idx[i] = i;
    std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) { return haveFiles ? c[a].files > c[b].files : c[a].writeOps > c[b].writeOps; });
    for (size_t k = 0; k < idx.size() && k < 5; ++k) { SkSuspect& s = c[idx[k]]; if (haveFiles ? s.files : s.writeOps) { s.path = skProcPath(s.pid); s.ms = skMicrosoftSigned(s.path); } }
    return skDecide(c, haveFiles, matched.size(), thr);
}
#endif

// ---------------------------------------------------------------- 0.5c feature 8: ransomware shield
// No driver. "snapkit shield run" (boot task "SnapKit Ransomware Shield", idle priority) every 3 s:
//  1. reads the NTFS change journal (USN) of each protected drive from where it stopped (one FSCTL, no file scan) and
//     counts files whose data was overwritten or that were renamed, in a sliding 30 s window;
//  2. when that count passes the threshold (default 100 files / 30 s) it samples up to 8 of those files (first 4 KB,
//     opened by file id) and computes their entropy: encrypted data is close to 8 bits/byte; it also notices one new
//     extension given to most renamed files (".locked", ".crypt" ...);
//  3. checks the canary files (hidden decoy documents SnapKit puts in the root of each protected drive and in Public
//     Documents): any change, rename or delete of a canary is an alarm at once.
// Alarm: the newest good snapshots of every protected drive (taken before the attack started) are LOCKED, the user is
// warned (popup + alerts.log + audit log; Telegram when set up), and, unless "shield pause off", the process that
// wrote the most data in the last seconds is paused (NtSuspendProcess; resume it with "snapkit shield resume <pid>").
// Store protection: "shield on" also sets the snapshot stores' ACL to SYSTEM + Administrators only (inherited), so
// ordinary (non-admin) processes cannot read, change or delete snapshots.
#if SKF_SHIELD
static const wchar_t* SHIELD_TASK = L"SnapKit Ransomware Shield";
static const char CANARY_TEXT[] = "SnapKit canary file - do not change. Developed by Anis Ansari - anis.ansari1991@gmail.com\r\n"
                                  "If this file is changed, renamed or deleted, SnapKit treats it as ransomware activity.\r\n";
static std::vector<std::wstring> shieldDrives() {
    std::wstring d = setting(L"shielddrives", L"auto");
    if (_wcsicmp(d.c_str(), L"auto") == 0) return autoDrives();
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : d + L" ") { if (c == L' ' || c == L',') { if (!cur.empty()) v.push_back(normLetter(cur)); cur.clear(); } else cur += c; }
    return v;
}
static std::vector<std::wstring> canaryFiles() {
    std::vector<std::wstring> v;
    for (auto& d : shieldDrives()) { v.push_back(d + L"\\$SnapKit-Canary\\!0000-Important-Contract.docx"); v.push_back(d + L"\\$SnapKit-Canary\\~Accounts-2026.xlsx"); }
    wchar_t pub[MAX_PATH] = {0};
    if (GetEnvironmentVariableW(L"PUBLIC", pub, MAX_PATH)) v.push_back(std::wstring(pub) + L"\\Documents\\!0000-SnapKit-Canary.docx");
    return v;
}
static void canaryPlace() {
    for (auto& f : canaryFiles()) {
        std::wstring dir = f.substr(0, f.find_last_of(L'\\'));
        CreateDirectoryW(dir.c_str(), nullptr);
        if (dir.find(L"$SnapKit-Canary") != std::wstring::npos) SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        std::vector<uint8_t> b;
        if (readBytes(f, b) && b.size() == sizeof(CANARY_TEXT) - 1 && memcmp(b.data(), CANARY_TEXT, b.size()) == 0) continue;
        SetFileAttributesW(f.c_str(), FILE_ATTRIBUTE_NORMAL);
        HANDLE h = CreateFileW(f.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
        if (h != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h, CANARY_TEXT, sizeof(CANARY_TEXT) - 1, &w, nullptr); CloseHandle(h); }
    }
}
static std::wstring canaryBroken() {     // "" = all fine, else the first changed / missing canary
    for (auto& f : canaryFiles()) {
        std::vector<uint8_t> b;
        if (!readBytes(f, b)) return f + L" (deleted or renamed)";
        if (b.size() != sizeof(CANARY_TEXT) - 1 || memcmp(b.data(), CANARY_TEXT, b.size()) != 0) return f + L" (changed)";
    }
    return L"";
}
static double entropyOf(const uint8_t* p, size_t n) {
    if (!n) return 0;
    size_t c[256] = {0}; for (size_t i = 0; i < n; ++i) ++c[p[i]];
    double e = 0; for (int i = 0; i < 256; ++i) if (c[i]) { double q = (double)c[i] / n; e -= q * log2(q); }
    return e;
}
struct ShieldVol { std::wstring letter; HANDLE vol = INVALID_HANDLE_VALUE, root = INVALID_HANDLE_VALUE; uint64_t journal = 0; int64_t next = 0; };
struct ShieldHit { DWORD tick; uint64_t frn; std::wstring ext; size_t vol; };
static bool shieldOpen(ShieldVol& v) {
    v.vol = CreateFileW(rawVolumePath(v.letter).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (v.vol == INVALID_HANDLE_VALUE) return false;
    USN_JOURNAL_DATA jd{}; DWORD br = 0;
    if (!DeviceIoControl(v.vol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr)) {
        CREATE_USN_JOURNAL_DATA cj{}; cj.MaximumSize = 32ull << 20; cj.AllocationDelta = 4ull << 20;
        DeviceIoControl(v.vol, FSCTL_CREATE_USN_JOURNAL, &cj, sizeof(cj), nullptr, 0, &br, nullptr);
        if (!DeviceIoControl(v.vol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr)) return false;
    }
    v.journal = jd.UsnJournalID; v.next = jd.NextUsn;
    v.root = CreateFileW((v.letter + L"\\").c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    return true;
}
static double sampleEntropy(ShieldVol& v, uint64_t frn) {
    if (v.root == INVALID_HANDLE_VALUE) return -1;
    FILE_ID_DESCRIPTOR id{}; id.dwSize = sizeof(id); id.Type = FileIdType; id.FileId.QuadPart = (LONGLONG)frn;
    HANDLE h = OpenFileById(v.root, &id, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, FILE_FLAG_SEQUENTIAL_SCAN);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint8_t b[4096]; DWORD n = 0; BOOL ok = ReadFile(h, b, sizeof(b), &n, nullptr); CloseHandle(h);
    return ok && n >= 512 ? entropyOf(b, n) : -1;
}
static int lockNewestGood(uint64_t before) {           // lock the 2 newest complete snapshots per drive taken before 'before'
    int locked = 0;
    auto imgs = listImages(allStores());
    std::map<std::wstring, int> perDrive;
    for (size_t i = imgs.size(); i-- > 0;) {
        auto& e = imgs[i];
        if (!e.h.complete || e.h.createdFileTime >= before) continue;
        std::wstring d = lower(std::wstring(e.h.sourceLetter));
        if (perDrive[d] >= 2) continue;
        ++perDrive[d];
        if (!(e.h.attrFlags & HF_LOCKED) && rewriteHeader(e.path, [](SkHeader& H) { H.attrFlags |= HF_LOCKED; })) { ++locked; }
    }
    return locked;
}
// sec fix 12: the process to pause is chosen by FILES TOUCHED (SEC_shieldwho.cpp), never by bytes written
static void shieldAlarm(const std::wstring& why, std::map<DWORD, uint64_t>& io, uint64_t attackStart, const std::set<uint64_t>& hitKeys, int thr) {
    std::vector<SkSuspect> cand; bool haveFiles = false;
    SkVerdict vd = skFindSuspect(io, hitKeys, thr, cand, haveFiles);
    int locked = lockNewestGood(attackStart);
    std::wstring act;
    if (vd.pick >= 0) {
        const SkSuspect& s = cand[vd.pick]; std::wstring pid = std::to_wstring(s.pid);
        if (lower(setting(L"shieldpause", L"on")) != L"off") {
            bool ok = watchSuspend(s.pid, true);
            act = ok ? L" Paused process " + s.name + L" (pid " + pid + L", " + vd.why + L"); resume with 'snapkit shield resume " + pid + L"'."
                     : L" Could not pause " + s.name + L" (pid " + pid + L", " + vd.why + L").";
            if (ok) saveSetting(L"shieldpaused", pid);
        } else act = L" Suspect: " + s.name + L" (pid " + pid + L", " + vd.why + L"); pausing is off.";
    } else act = L" Nothing was paused: " + vd.why + L".";
    std::wstring text = L"RANSOMWARE SHIELD: " + why + L". " + std::to_wstring(locked) + L" recent good snapshot(s) locked." + act +
                        L" Do not pay; restore from a locked snapshot.";
    watchLog(text);
    notifyUser(text, true);
    auditWrite(L"shield-alarm", L"alarm", text);
}
static int shieldRun(int forSeconds) {
    HANDLE mx = CreateMutexW(adminSa(), TRUE, L"Global\\SnapKitShield");
    if (mx && GetLastError() == ERROR_ALREADY_EXISTS) { pr(L"The ransomware shield is already running.\n"); CloseHandle(mx); return 0; }
    HANDLE stop = CreateEventW(adminSa(), TRUE, FALSE, L"Global\\SnapKitShieldStop"); if (stop) ResetEvent(stop);
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    canaryPlace();
    std::vector<ShieldVol> vols;
    for (auto& d : shieldDrives()) { ShieldVol v; v.letter = d; if (shieldOpen(v)) vols.push_back(v); }
    int thr = _wtoi(setting(L"shieldthreshold", L"100").c_str()); if (thr < 10) thr = 10;
    std::wstring dl; for (auto& v : vols) dl += v.letter + L" ";
    watchLog(L"ransomware shield started: drives " + dl + L"threshold " + std::to_wstring(thr) + L" files / 30 s - " + SK_CREDIT);
    std::deque<ShieldHit> hits; std::map<DWORD, uint64_t> io; skProcesses(io);
    std::deque<std::pair<DWORD, uint64_t>> nameKeys;                // sec fix 12: changed file names (old + new) for the files-touched match
    std::vector<std::wstring> vl; for (auto& v : vols) vl.push_back(v.letter); skwSetDrives(vl);
    DWORD quietSince = GetTickCount();
    if (!skwRunning()) skwCleanLeftover();
    std::vector<uint8_t> buf(64 * 1024);
    DWORD start = GetTickCount(), lastAlarm = 0; uint64_t attackStart = 0;
    while (true) {
        DWORD now = GetTickCount();
        std::wstring cb = canaryBroken();
        bool alarmed = false;
        if (!cb.empty() && (!lastAlarm || now - lastAlarm > 60000)) {
            std::set<uint64_t> ck; for (auto& k : nameKeys) ck.insert(k.second);
            shieldAlarm(L"canary file touched: " + cb, io, nowFt() - 600000000ull, ck, thr);   // snapshots older than 60 s
            lastAlarm = now; alarmed = true; canaryPlace();
        }
        for (size_t vi = 0; vi < vols.size(); ++vi) {
            ShieldVol& v = vols[vi];
            READ_USN_JOURNAL_DATA rq{}; rq.StartUsn = v.next; rq.UsnJournalID = v.journal;
            rq.ReasonMask = USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_RENAME_NEW_NAME | USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME;
            for (int loops = 0; loops < 64; ++loops) {
                DWORD br = 0;
                if (!DeviceIoControl(v.vol, FSCTL_READ_USN_JOURNAL, &rq, sizeof(rq), buf.data(), (DWORD)buf.size(), &br, nullptr) || br <= sizeof(USN)) {
                    if (GetLastError() == ERROR_JOURNAL_ENTRY_DELETED) { USN_JOURNAL_DATA jd{}; DWORD b2; if (DeviceIoControl(v.vol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &b2, nullptr)) { v.next = jd.NextUsn; v.journal = jd.UsnJournalID; } }
                    break;
                }
                USN nextUsn = *(USN*)buf.data();
                for (DWORD off = sizeof(USN); off + sizeof(USN_RECORD) <= br;) {
                    USN_RECORD* r = (USN_RECORD*)(buf.data() + off);
                    if (r->RecordLength == 0) break;
                    if (r->MajorVersion == 2 && !(r->FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                        std::wstring fn(r->FileName, r->FileNameLength / 2), lf = lower(fn);
                        bool skip = lf.find(L"{3808876b-c176-4e48-b7ae-04046e6cc752}") != std::wstring::npos || (lf.size() > 4 && lf.substr(lf.size() - 4) == L".ski") ||
                                    lf.find(L"snapkit-canary") != std::wstring::npos;
                        if (!skip && (r->Reason & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_TRUNCATION | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) && nameKeys.size() < 200000)
                            nameKeys.push_back({now, skwKey(vi, lf)});
                        if (!skip && (r->Reason & (USN_REASON_DATA_OVERWRITE | USN_REASON_RENAME_NEW_NAME))) {
                            size_t dot = lf.find_last_of(L'.');
                            hits.push_back({now, (uint64_t)r->FileReferenceNumber, (r->Reason & USN_REASON_RENAME_NEW_NAME) && dot != std::wstring::npos ? lf.substr(dot) : L"", vi});
                        }
                    }
                    off += r->RecordLength;
                }
                rq.StartUsn = nextUsn; v.next = nextUsn;
                if (br < buf.size() / 2) break;
            }
        }
        while (!hits.empty() && now - hits.front().tick > 30000) hits.pop_front();
        while (!nameKeys.empty() && now - nameKeys.front().first > 30000) nameKeys.pop_front();
        // sec fix 12: note which process opens which file only while many files change (no cost on a quiet PC)
        if (hits.size() >= (size_t)std::max(5, thr / 4)) { quietSince = now; if (!skwRunning() && skwStart()) watchLog(L"shield: many files changing - watching which program opens them"); }
        else if (!hits.empty()) quietSince = now;
        else if (skwRunning() && now - quietSince > 60000) { skwStop(); skwPrune(0); }
        if (skwRunning()) skwPrune(60000);
        if (!alarmed && (!lastAlarm || now - lastAlarm > 60000)) {
            std::set<uint64_t> files; std::map<std::wstring, size_t> exts; size_t renames = 0;
            for (auto& h : hits) { files.insert(h.frn); if (!h.ext.empty()) { ++exts[h.ext]; ++renames; } }
            if ((int)files.size() >= thr) {
                if (!attackStart) attackStart = nowFt() - 300000000ull;      // 30 s back
                double sum = 0; int n = 0; size_t step = std::max<size_t>(1, hits.size() / 8);
                for (size_t k = 0; k < 8 && k * step < hits.size(); ++k) { const ShieldHit& h = hits[hits.size() - 1 - k * step]; double e = sampleEntropy(vols[h.vol], h.frn); if (e >= 0) { sum += e; ++n; } }
                double avg = n ? sum / n : 0;
                size_t topExt = 0; std::wstring ext; for (auto& kv : exts) if (kv.second > topExt) { topExt = kv.second; ext = kv.first; }
                bool extSign = renames >= (size_t)thr / 2 && topExt * 10 >= renames * 6;
                wchar_t why[300]; swprintf(why, 300, L"%zu files overwritten / renamed in 30 s, sampled entropy %.2f bits/byte%ls%ls", files.size(), avg,
                                           extSign ? L", most renamed to " : L"", extSign ? ext.c_str() : L"");
                if (avg >= 7.2 || extSign) { std::set<uint64_t> hk; for (auto& k : nameKeys) hk.insert(k.second); shieldAlarm(why, io, attackStart, hk, thr); lastAlarm = now; hits.clear(); }
                else watchLog(std::wstring(L"shield: mass change but low entropy, not an alarm (") + why + L")");
            } else attackStart = 0;
        }
        if ((now / 3000) % 5 == 0 && !skwRunning()) skProcesses(io);   // Windows 7 estimate: write operations since the last look (~15 s)
        if (forSeconds > 0 && (GetTickCount() - start) / 1000 >= (DWORD)forSeconds) break;
        if (stop && WaitForSingleObject(stop, 3000) == WAIT_OBJECT_0) break;
        if (!stop) Sleep(3000);
    }
    skwStop();
    for (auto& v : vols) { if (v.vol != INVALID_HANDLE_VALUE) CloseHandle(v.vol); if (v.root != INVALID_HANDLE_VALUE) CloseHandle(v.root); }
    watchLog(L"ransomware shield stopped");
    if (stop) CloseHandle(stop);
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
    return 0;
}
static bool protectStoreAcl(const std::wstring& dir) { return secStoreAcl(dir, true, true) == 0; }   // sec fix 1: same lock for every store
static bool shieldRunning() { HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\SnapKitShield"); if (m) { CloseHandle(m); return true; } return false; }
static int cmdShield(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring schtasks = L"\"" + std::wstring(sys) + L"\\schtasks.exe\"";
    if (sub == L"run") return shieldRun(a.size() >= 2 ? _wtoi(a[1].c_str()) : 0);
    if (sub == L"on") {
        saveSetting(L"shield", L"on");
        int n = 0; for (auto& d : allStores()) if (protectStoreAcl(d)) ++n;
        canaryPlace();
        if (int rc = createTask(SHIELD_TASK, L"<BootTrigger><Enabled>true</Enabled></BootTrigger>", L"shield run --quiet", true)) return rc;
        std::string out; runProcess(schtasks + L" /run /tn \"" + std::wstring(SHIELD_TASK) + L"\"", &out);
        pr(L"Ransomware shield ON (%d store(s) closed to non-admin processes, canary files placed).\n", n);
        return 0;
    }
    if (sub == L"off") {
        saveSetting(L"shield", L"off");
        HANDLE stop = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Global\\SnapKitShieldStop"); if (stop) { SetEvent(stop); CloseHandle(stop); }
        std::string out; runProcess(schtasks + L" /delete /f /tn \"" + std::wstring(SHIELD_TASK) + L"\"", &out);
        for (int i = 0; i < 30 && shieldRunning(); ++i) Sleep(200);
        pr(L"Ransomware shield OFF (stores stay closed to non-admin processes).\n");
        return 0;
    }
    if (sub == L"resume") {
        DWORD pid = a.size() >= 2 ? (DWORD)_wtoi(a[1].c_str()) : (DWORD)_wtoi(setting(L"shieldpaused", L"0").c_str());
        if (!pid || !watchSuspend(pid, false)) { epr(L"ERROR: cannot resume process %lu.\n", pid); return 1; }
        saveSetting(L"shieldpaused", L""); pr(L"Process %lu resumed.\n", pid); return 0;
    }
    if (sub == L"pause") { if (a.size() < 2) { epr(L"usage: snapkit shield pause on|off\n"); return 1; } saveSetting(L"shieldpause", lower(a[1]) == L"off" ? L"off" : L"on"); pr(L"shield pause = %ls\n", lower(a[1]) == L"off" ? L"off" : L"on"); return 0; }
    if (sub == L"threshold") { if (a.size() < 2 || _wtoi(a[1].c_str()) < 10) { epr(L"usage: snapkit shield threshold <files per 30 s, >= 10>\n"); return 1; } saveSetting(L"shieldthreshold", a[1]); pr(L"shield threshold = %ls files / 30 s\n", a[1].c_str()); return 0; }
    if (sub == L"drives") { std::wstring v; for (size_t i = 1; i < a.size(); ++i) v += (v.empty() ? L"" : L" ") + a[i]; if (v.empty()) v = L"auto"; saveSetting(L"shielddrives", v); pr(L"shield drives = %ls\n", v.c_str()); return 0; }
    if (sub == L"protect-store") { int n = 0; for (auto& d : allStores()) if (protectStoreAcl(d)) { ++n; pr(L"  %ls: SYSTEM + Administrators only\n", d.c_str()); } pr(L"%d store(s) protected.\n", n); return n ? 0 : 1; }
    if (sub == L"check") {   // sec fix 12: how the shield treats a process: signer, "Microsoft", never-pause list
        if (a.size() < 2) { epr(L"usage: snapkit shield check <pid|exe path>\n"); return 1; }
        std::wstring path = a[1], name;
        bool isPid = !a[1].empty() && a[1].find_first_not_of(L"0123456789") == std::wstring::npos;
        if (isPid) { path = skProcPath((DWORD)_wtoi(a[1].c_str())); if (path.empty()) { epr(L"ERROR: no such process %ls (or no access).\n", a[1].c_str()); return 1; } }
        name = path.substr(path.find_last_of(L"\\/") + 1);
        std::wstring signer; bool ms = skMicrosoftSigned(path, &signer);
        bool crit = skCriticalProcess(lower(name));
        pr(L"%ls\tsigner=%ls\tmicrosoft=%ls\tnever-paused=%ls\t%ls\n", name.c_str(), signer.empty() ? L"(none)" : signer.c_str(), ms ? L"yes" : L"no",
           crit ? L"yes" : L"no", crit ? L"core Windows process / SnapKit" : ms ? L"paused only with strong file evidence" : L"paused when it touched the most changed files (5+)");
        return 0;
    }
#if SK_BUILD_IS_TEST
    if (sub == L"decide") {  // TEST builds only: shield decide <threshold> <haveFiles 0|1> <totalMatched> name:files:ms:writeOps ...
        if (a.size() < 4) { epr(L"usage: snapkit shield decide <thr> <0|1> <matched> name:files:ms:writeops ...\n"); return 1; }
        std::vector<SkSuspect> c;
        for (size_t i = 4; i < a.size(); ++i) {
            std::vector<std::wstring> f; std::wstring cur; for (wchar_t ch : a[i] + L":") { if (ch == L':') { f.push_back(cur); cur.clear(); } else cur += ch; }
            if (f.size() < 4) continue;
            SkSuspect s; s.pid = (DWORD)(1000 + i); s.name = f[0]; s.files = (size_t)_wtoi(f[1].c_str()); s.ms = f[2] == L"1"; s.writeOps = (uint64_t)_wtoi64(f[3].c_str());
            c.push_back(s);
        }
        SkVerdict v = skDecide(c, a[2] == L"1", (size_t)_wtoi(a[3].c_str()), _wtoi(a[1].c_str()));
        pr(L"%ls\t%ls\n", v.pick >= 0 ? c[v.pick].name.c_str() : L"none", v.why.c_str());
        return 0;
    }
#endif
    if (sub == L"status") {
        bool on = lower(setting(L"shield", L"off")) == L"on";
        std::string out; bool task = runProcess(schtasks + L" /query /tn \"" + std::wstring(SHIELD_TASK) + L"\"", &out) == 0;
        std::wstring cb = canaryBroken();
        if (g_opt.tsv) pr(L"%ls\t%d\t%d\t%ls\t%ls\t%ls\n", on ? L"on" : L"off", task ? 1 : 0, shieldRunning() ? 1 : 0, setting(L"shieldthreshold", L"100").c_str(),
                          setting(L"shieldpause", L"on").c_str(), cb.empty() ? L"ok" : L"touched");
        else pr(L"Ransomware shield: %ls  (task %ls, %ls)\nThreshold: %ls files / 30 s   Pause offending process: %ls   Drives: %ls\nCanary files: %ls\n",
                on ? L"ON" : L"OFF", task ? L"installed" : L"not installed", shieldRunning() ? L"running" : L"not running", setting(L"shieldthreshold", L"100").c_str(),
                setting(L"shieldpause", L"on").c_str(), setting(L"shielddrives", L"auto").c_str(), cb.empty() ? L"all fine" : cb.c_str());
        return on ? 0 : 1;
    }
    epr(L"usage: snapkit shield on|off|status|threshold N|pause on|off|drives <C: D:|auto>|protect-store|resume [pid]|check <pid|exe>|run [seconds]\n");
    return 1;
}
#else
static int cmdShield(const std::vector<std::wstring>&) { return 1; }
#endif

// ---------------------------------------------------------------- 0.5c feature 9: Telegram alerts + PIN commands
// The user makes their OWN bot with @BotFather and enters the bot token + their chat id (Settings, or
// "snapkit telegram set --chat <id> [--pin <PIN>]" with the token in SK_TG_TOKEN or typed). Token, chat id and the
// PIN hash are stored DPAPI-encrypted (machine scope) in %ProgramData%\SnapKit\telegram.dat - never in plain text.
// Alerts sent: snapshot failed, low store space, disk health, weekly verify damage, ransomware shield (every alert
// that goes to alerts.log). Commands (only from the configured chat, each needs the PIN): /status <PIN>,
// /snapshot <PIN>. 5 wrong PINs lock the commands for 15 minutes. Listener: boot task "SnapKit Telegram"
// ("telegram listen", long-poll getUpdates, idle priority). HTTPS via WinHTTP (Windows 7+), no third-party code.
// The API address can be changed for tests (telegram api http://127.0.0.1:port - a local mock server on CI).
#if SKF_TELEGRAM
static const wchar_t* TG_TASK = L"SnapKit Telegram";
struct TgCfg { std::string token, chat, pinSalt, pinHash; };
static std::wstring tgPath() { return pdDir() + L"\\telegram.dat"; }
static bool tgLoad(TgCfg& c) {
    std::vector<uint8_t> enc, plain;
    if (!readBytes(tgPath(), enc) || !skc::dpapiUnprotect(enc, plain)) return false;
    std::string s(plain.begin(), plain.end()); std::vector<std::string> f; size_t st = 0;
    while (true) { size_t e = s.find('\n', st); if (e == std::string::npos) { f.push_back(s.substr(st)); break; } f.push_back(s.substr(st, e - st)); st = e + 1; }
    if (f.size() < 4 || f[0].empty()) return false;
    c.token = f[0]; c.chat = f[1]; c.pinSalt = f[2]; c.pinHash = f[3];
    SecureZeroMemory(plain.data(), plain.size());
    return true;
}
static bool tgSave(const TgCfg& c) {
    std::string s = c.token + "\n" + c.chat + "\n" + c.pinSalt + "\n" + c.pinHash;
    std::vector<uint8_t> plain(s.begin(), s.end()), enc;
    bool ok = skc::dpapiProtect(plain, enc) && (CreateDirectoryW(pdDir().c_str(), nullptr), writeBytes(tgPath(), enc.data(), enc.size()));
    SecureZeroMemory(plain.data(), plain.size()); SecureZeroMemory(&s[0], s.size());
    return ok;
}
// sec fix 16 (M5): new PINs use 600,000 PBKDF2 rounds, stored as "i600000:<hash>"; PINs saved by older versions
// (plain hash) are still checked with their 20,000 rounds.
static const uint32_t TG_PIN_ITERS = 600000;
static std::string pinHashOf(const std::string& pin, const std::string& saltHex, uint32_t iters = 20000) {
    uint8_t salt[16] = {0}; for (size_t i = 0; i < 16 && i * 2 + 1 < saltHex.size(); ++i) salt[i] = (uint8_t)strtoul(saltHex.substr(i * 2, 2).c_str(), nullptr, 16);
    uint8_t k[32]; skc::pbkdf2(pin.data(), pin.size(), salt, 16, iters, k, 32);
    return iters == 20000 ? hexOf(k, 32) : "i" + std::to_string(iters) + ":" + hexOf(k, 32);
}
static bool pinMatches(const std::string& pin, const std::string& saltHex, const std::string& stored) {
    uint32_t iters = 20000;
    if (!stored.empty() && stored[0] == 'i') { iters = (uint32_t)strtoul(stored.c_str() + 1, nullptr, 10); if (iters < 1000 || iters > 10000000u) return false; }
    std::string h = pinHashOf(pin, saltHex, iters);
    return h.size() == stored.size() && skc::ctEqual((const uint8_t*)h.data(), (const uint8_t*)stored.data(), h.size());
}
static bool pinOk(const std::wstring& pin) { if (pin.size() < 6) return false; for (wchar_t c : pin) if (c < L'0' || c > L'9') return false; return true; }
static std::string jsonEsc(const std::string& s) {
    std::string r; for (unsigned char c : s) { if (c == '"' || c == '\\') { r += '\\'; r += (char)c; } else if (c == '\n') r += "\\n"; else if (c == '\r') {} else if (c < 0x20) r += ' '; else r += (char)c; }
    return r;
}
// one HTTP(S) request with WinHTTP; returns status code (0 = no connection)
// ---- sec fix 26 (audit L9): Windows 8.1 and newer talk TLS 1.2 / 1.3 only (no TLS 1.0 / 1.1). Windows 7 / 8 keep TLS 1.0 /
// 1.1 as a fallback, because TLS 1.2 there needs update KB3140245; WinHTTP checks the server certificate in every case.
static bool skWin81OrNewer() {
    static int r = -1;
    if (r < 0) { typedef LONG (WINAPI *RGV)(PRTL_OSVERSIONINFOW); RTL_OSVERSIONINFOW v{}; v.dwOSVersionInfoSize = sizeof(v);
                 RGV f = (RGV)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
                 r = (f && f(&v) == 0 && (v.dwMajorVersion > 6 || (v.dwMajorVersion == 6 && v.dwMinorVersion >= 3))) ? 1 : 0; }
    return r == 1;
}
static void skTlsSet(HINTERNET s) {
    DWORD p = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | 0x00002000;   // 0x2000 = TLS 1.3 (Windows 11 / Server 2022)
    if (skWin81OrNewer()) { if (!WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &p, sizeof(p))) { p = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2; WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &p, sizeof(p)); } return; }
    p = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &p, sizeof(p));
}
static int tgHttp(const std::wstring& url, const std::string& body, std::string& resp) {
    resp.clear();
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {0}, path[2048] = {0}; uc.lpszHostName = host; uc.dwHostNameLength = 255; uc.lpszUrlPath = path; uc.dwUrlPathLength = 2047;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return 0;
    HINTERNET s = WinHttpOpen(L"SnapKit/0.5c (Anis Ansari)", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return 0;
    skTlsSet(s);   // sec fix 26
    WinHttpSetTimeouts(s, 10000, 10000, 15000, 40000);
    int code = 0;
    if (HINTERNET c = WinHttpConnect(s, host, uc.nPort, 0)) {
        DWORD fl = uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
        if (HINTERNET r = WinHttpOpenRequest(c, body.empty() ? L"GET" : L"POST", path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, fl)) {
            const wchar_t* hdr = L"Content-Type: application/json\r\n";
            if (WinHttpSendRequest(r, body.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdr, body.empty() ? 0 : (DWORD)-1L, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) &&
                WinHttpReceiveResponse(r, nullptr)) {
                DWORD sc = 0, sz = sizeof(sc);
                WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sz, WINHTTP_NO_HEADER_INDEX);
                code = (int)sc;
                char b[8192]; DWORD n = 0;
                while (WinHttpReadData(r, b, sizeof(b), &n) && n) resp.append(b, n);
            }
            WinHttpCloseHandle(r);
        }
        WinHttpCloseHandle(c);
    }
    WinHttpCloseHandle(s);
    return code;
}
static std::wstring tgApi() { if (!SK_BUILD_IS_TEST) return L"https://api.telegram.org";   // sec fix 19 (M8): release = the real Telegram server only
    std::wstring a = setting(L"telegramapi", L"https://api.telegram.org"); while (!a.empty() && a.back() == L'/') a.pop_back(); return a; }
static bool tgSendWith(const TgCfg& c, const std::wstring& text) {
    std::string resp;
    std::string body = "{\"chat_id\":\"" + jsonEsc(c.chat) + "\",\"text\":\"" + jsonEsc(toUtf8(text)) + "\"}";
    int code = tgHttp(tgApi() + L"/bot" + fromUtf8(c.token) + L"/sendMessage", body, resp);
    return code == 200;
}
// sec fix 22 (audit L1): the message that carried the PIN is deleted from the chat right after it was read (best effort)
static void tgDeleteMsg(const TgCfg& c, long long msgId) {
    if (msgId <= 0) return;
    std::string resp, body = "{\"chat_id\":\"" + jsonEsc(c.chat) + "\",\"message_id\":" + std::to_string(msgId) + "}";
    tgHttp(tgApi() + L"/bot" + fromUtf8(c.token) + L"/deleteMessage", body, resp);
}
static void tgNotify(const std::wstring& text) {      // called for every alert; silent when Telegram is not set up
    TgCfg c; if (!tgLoad(c)) return;
    wchar_t pc[64] = {0}; DWORD n = 64; GetComputerNameW(pc, &n);
    tgSendWith(c, L"SnapKit on " + std::wstring(pc) + L": " + text);
}
// --- tiny JSON helpers for getUpdates (only the fields SnapKit needs)
static bool jsonNum(const std::string& s, size_t from, const char* key, long long& v, size_t* at = nullptr) {
    std::string k = std::string("\"") + key + "\""; size_t p = s.find(k, from); if (p == std::string::npos) return false;
    p = s.find(':', p + k.size()); if (p == std::string::npos) return false; ++p; while (p < s.size() && s[p] == ' ') ++p;
    v = strtoll(s.c_str() + p, nullptr, 10); if (at) *at = p; return true;
}
static bool jsonStr(const std::string& s, size_t from, const char* key, std::string& v) {
    std::string k = std::string("\"") + key + "\""; size_t p = s.find(k, from); if (p == std::string::npos) return false;
    p = s.find(':', p + k.size()); if (p == std::string::npos) return false; p = s.find('"', p); if (p == std::string::npos) return false;
    v.clear();
    for (++p; p < s.size() && s[p] != '"'; ++p) {
        if (s[p] == '\\' && p + 1 < s.size()) { ++p; char e = s[p]; if (e == 'n') v += '\n'; else if (e == 'u' && p + 4 < s.size()) { unsigned cp = strtoul(s.substr(p + 1, 4).c_str(), nullptr, 16); p += 4; if (cp < 0x80) v += (char)cp; else v += '?'; } else v += e; }
        else v += s[p];
    }
    return true;
}
static std::wstring tgStatusText() {
    auto imgs = listImages(allStores());
    std::wstring t = L"SnapKit " + std::wstring(SK_VER) + L" status\n" + std::to_wstring(imgs.size()) + L" snapshot(s)";
    if (!imgs.empty()) { auto& e = imgs.back(); t += L", newest " + fmtTime(e.h.createdFileTime) + L" (" + e.h.sourceLetter + L" " + e.h.description + L")"; }
    for (auto& d : allStores()) { ULARGE_INTEGER fr{}, tot{}; if (GetDiskFreeSpaceExW((d + L"\\").c_str(), &fr, &tot, nullptr)) t += L"\nStore " + d + L": " + gb(fr.QuadPart) + L" free"; }
    t += L"\nShield: " + setting(L"shield", L"off") + L", install watcher: " + setting(L"watch", L"off");
    return t;
}
static int tgHandle(TgCfg& c, const std::string& chat, const std::string& text, long long msgId = 0) {
    if (chat != c.chat) return 0;                                         // other chats are ignored silently
    std::string cmd = text, pin; size_t sp = text.find(' ');
    if (sp != std::string::npos) { cmd = text.substr(0, sp); pin = text.substr(sp + 1); while (!pin.empty() && pin.back() == ' ') pin.pop_back(); }
    size_t at = cmd.find('@'); if (at != std::string::npos) cmd = cmd.substr(0, at);
    if (!pin.empty()) tgDeleteMsg(c, msgId);                              // sec fix 22: the PIN does not stay in the chat
    if (cmd != "/status" && cmd != "/snapshot") { tgSendWith(c, L"SnapKit commands: /status <PIN>, /snapshot <PIN>"); return 0; }
    uint64_t lockUntil = _wcstoui64(setting(L"tglock", L"0").c_str(), nullptr, 10);
    std::wstring lockMin = setting(L"tglockmin", L"15");
    if (lockUntil && nowFt() < lockUntil) { tgSendWith(c, L"Too many wrong PINs - commands are locked for " + lockMin + L" minutes."); return 0; }
    if (c.pinHash.empty() || pin.empty() || !pinMatches(pin, c.pinSalt, c.pinHash)) {
        int bad = _wtoi(setting(L"tgbad", L"0").c_str()) + 1;
        if (bad >= 5) {   // sec fix 22: every new lock lasts twice as long (15, 30, 60 ... minutes, at most 24 hours) until a right PIN
            int locks = _wtoi(setting(L"tglocks", L"0").c_str());
            uint64_t mins = 15ull << (locks > 6 ? 6 : locks); if (mins > 1440) mins = 1440;
            saveSetting(L"tglock", std::to_wstring(nowFt() + mins * 60 * 10000000ull)); saveSetting(L"tgbad", L"0");
            saveSetting(L"tglocks", std::to_wstring(locks + 1)); saveSetting(L"tglockmin", std::to_wstring(mins));
        }
        else saveSetting(L"tgbad", std::to_wstring(bad));
        tgSendWith(c, c.pinHash.empty() ? L"No PIN is set on the PC - commands are off." : L"Wrong PIN.");
        auditWrite(L"telegram", L"fail(pin)", fromUtf8(cmd));
        return 0;
    }
    saveSetting(L"tgbad", L"0"); saveSetting(L"tglocks", L"");
    if (cmd == "/status") { tgSendWith(c, tgStatusText()); auditWrite(L"telegram", L"ok", L"/status"); return 1; }
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring line = L"\"" + std::wstring(exe) + L"\" create auto --tag manual --background --desc \"Telegram\"";
    std::wstring st = setting(L"telegramstore", L""); if (!st.empty()) line += L" --store \"" + st + L"\"";
    std::wstring dr = setting(L"telegramdrives", L""); if (!dr.empty()) { line = L"\"" + std::wstring(exe) + L"\" create " + dr + L" --tag manual --background --desc \"Telegram\"" + (st.empty() ? L"" : L" --store \"" + st + L"\""); }
    tgSendWith(c, L"Snapshot started.");
    auditWrite(L"telegram", L"ok", L"/snapshot");
    int rc = runProcess(line);
    tgSendWith(c, rc == 0 ? L"Snapshot finished OK." : L"Snapshot FAILED (code " + std::to_wstring(rc) + L").");
    return 1;
}
static int tgListen(int forSeconds) {
    HANDLE mx = CreateMutexW(adminSa(), TRUE, L"Global\\SnapKitTelegram");
    if (mx && GetLastError() == ERROR_ALREADY_EXISTS) { pr(L"The Telegram listener is already running.\n"); CloseHandle(mx); return 0; }
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    DWORD start = GetTickCount(); int handled = 0;
    while (!(forSeconds > 0 && (GetTickCount() - start) / 1000 >= (DWORD)forSeconds)) {
        TgCfg c; if (!tgLoad(c)) { Sleep(30000); continue; }
        long long off = _wtoi64(setting(L"tgoffset", L"0").c_str());
        int to = forSeconds > 0 ? 2 : 25;
        std::string resp;
        int code = tgHttp(tgApi() + L"/bot" + fromUtf8(c.token) + L"/getUpdates?timeout=" + std::to_wstring(to) + L"&offset=" + std::to_wstring(off), "", resp);
        if (code != 200) { Sleep(forSeconds > 0 ? 1000 : 30000); continue; }
        // split "result":[ {...}, {...} ] into whole update objects (brace depth, strings skipped), so the key order inside
        // an update does not matter (update_id may come before or after "message")
        size_t rp = resp.find("\"result\""); rp = rp == std::string::npos ? std::string::npos : resp.find('[', rp);
        for (size_t i = rp == std::string::npos ? resp.size() : rp + 1; i < resp.size(); ++i) {
            if (resp[i] == ']') break;
            if (resp[i] != '{') continue;
            size_t b = i; int depth = 0; bool inStr = false;
            for (; i < resp.size(); ++i) {
                char ch = resp[i];
                if (inStr) { if (ch == '\\') ++i; else if (ch == '"') inStr = false; continue; }
                if (ch == '"') inStr = true; else if (ch == '{') ++depth; else if (ch == '}' && --depth == 0) break;
            }
            std::string seg = resp.substr(b, i - b + 1);
            long long uid = 0, chat = 0, from = 0, msgId = 0; std::string text, ctype;
            if (!jsonNum(seg, 0, "update_id", uid)) continue;
            size_t cp = seg.find("\"chat\""), fp = seg.find("\"from\"");
            // sec fix 22 (audit L1): only a PRIVATE chat with the bot, and only when the sender is that chat's owner
            // (in a private chat the chat id is the user id) - group / channel messages are ignored
            if (cp != std::string::npos) jsonStr(seg, cp, "type", ctype);
            if (fp != std::string::npos) jsonNum(seg, fp, "id", from);
            jsonNum(seg, 0, "message_id", msgId);
            if (cp != std::string::npos && jsonNum(seg, cp, "id", chat) && jsonStr(seg, 0, "text", text) && ctype == "private" && from == chat)
                handled += tgHandle(c, std::to_string(chat), text, msgId);
            saveSetting(L"tgoffset", std::to_wstring(uid + 1));
        }
        if (forSeconds > 0) Sleep(500);
    }
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
    pr(L"Telegram listener: %d command(s) handled.\n", handled);
    return 0;
}
static int cmdTelegram(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring schtasks = L"\"" + std::wstring(sys) + L"\\schtasks.exe\"";
    if (sub == L"set") {
        std::wstring tok;
        if (!envPassword(L"SK_TG_TOKEN", tok) && !(stdinIsConsole() && readHidden(L"Bot token: ", tok))) { epr(L"ERROR: give the bot token in SK_TG_TOKEN (or type it).\n"); return 1; }
        if (g_opt.chat.empty()) { epr(L"ERROR: --chat <chat id> is needed.\n"); return 1; }
        {   bool num = g_opt.chat.size() <= 15; for (wchar_t ch : g_opt.chat) if (!iswdigit(ch)) num = false;   // sec fix 22 (L1)
            if (!num) { epr(L"ERROR: the chat id must be YOUR private chat with the bot (a positive number, like 123456789). Group chats are not allowed.\n"); return 1; } }
        std::string t = toUtf8(tok);
        if (t.find(':') == std::string::npos || t.size() < 20) { epr(L"ERROR: that does not look like a bot token (it is like 123456789:AA...).\n"); return 1; }
        TgCfg c; c.token = t; c.chat = toUtf8(g_opt.chat);
        std::wstring pin; if (envPassword(L"SK_TG_PIN", pin) || !g_opt.pin.empty()) {
            if (pin.empty()) pin = g_opt.pin;
            if (!pinOk(pin)) { epr(L"ERROR: the PIN needs at least 6 digits (numbers only).\n"); return 1; }   // sec fix 16
            uint8_t salt[16]; skc::randomBytes(salt, 16); c.pinSalt = hexOf(salt, 16); c.pinHash = pinHashOf(toUtf8(pin), c.pinSalt, TG_PIN_ITERS);
        }
        if (!tgSave(c)) { epr(L"ERROR: cannot save the Telegram settings.\n"); return 1; }
        pr(L"Telegram set up (token + chat id stored encrypted with Windows DPAPI)%ls.\n", c.pinHash.empty() ? L"; no PIN, so commands are off" : L", PIN set");
        return 0;
    }
    if (sub == L"clear") { DeleteFileW(tgPath().c_str()); for (auto* k : {L"tgoffset", L"tglock", L"tgbad"}) saveSetting(k, L""); pr(L"Telegram settings removed.\n"); return 0; }
    if (sub == L"store") { saveSetting(L"telegramstore", a.size() >= 2 && _wcsicmp(a[1].c_str(), L"default") != 0 ? a[1] : L""); pr(L"/snapshot store = %ls\n", setting(L"telegramstore", L"default").c_str()); return 0; }
    if (sub == L"drives") { std::wstring v; for (size_t i = 1; i < a.size(); ++i) v += (v.empty() ? L"" : L" ") + a[i]; if (_wcsicmp(v.c_str(), L"auto") == 0) v.clear(); saveSetting(L"telegramdrives", v); pr(L"/snapshot drives = %ls\n", v.empty() ? L"auto" : v.c_str()); return 0; }
    if (sub == L"unlock") { saveSetting(L"tglock", L""); saveSetting(L"tgbad", L""); saveSetting(L"tglocks", L""); pr(L"Telegram commands unlocked.\n"); return 0; }
    if (sub == L"alert") { if (a.size() < 2) return 1; notifyUser(a[1], false); return 0; }    // sends one alert the normal way (alerts.log + Telegram)
    if (sub == L"api" && !SK_BUILD_IS_TEST) { epr(L"ERROR: the Telegram server cannot be changed in this version (api.telegram.org over https only).\n"); return 1; }   // sec fix 19 (M8)
    if (sub == L"api") { saveSetting(L"telegramapi", a.size() >= 2 ? a[1] : L""); pr(L"Telegram API = %ls\n", tgApi().c_str()); return 0; }
    if (sub == L"test" || sub == L"send") {
        TgCfg c; if (!tgLoad(c)) { epr(L"ERROR: Telegram is not set up ('snapkit telegram set').\n"); return 1; }
        std::wstring t = sub == L"test" ? L"SnapKit test message - " + std::wstring(SK_CREDIT) : (a.size() >= 2 ? a[1] : L"");
        wchar_t pc[64] = {0}; DWORD n = 64; GetComputerNameW(pc, &n);
        bool ok = tgSendWith(c, L"SnapKit on " + std::wstring(pc) + L": " + t);
        pr(ok ? L"Message sent.\n" : L"Sending failed (check the token, the chat id and the internet connection).\n");
        return ok ? 0 : 5;
    }
    if (sub == L"listen") return tgListen(a.size() >= 2 ? _wtoi(a[1].c_str()) : 0);
    if (sub == L"on") {
        TgCfg c; if (!tgLoad(c)) { epr(L"ERROR: set up Telegram first ('snapkit telegram set').\n"); return 1; }
        if (int rc = createTask(TG_TASK, L"<BootTrigger><Enabled>true</Enabled></BootTrigger>", L"telegram listen --quiet", true)) return rc;
        std::string out; runProcess(schtasks + L" /run /tn \"" + std::wstring(TG_TASK) + L"\"", &out);
        saveSetting(L"telegramcmd", L"on"); pr(L"Telegram commands ON (/status, /snapshot with PIN).\n"); return 0;
    }
    if (sub == L"off") { std::string out; runProcess(schtasks + L" /delete /f /tn \"" + std::wstring(TG_TASK) + L"\"", &out); saveSetting(L"telegramcmd", L"off"); pr(L"Telegram commands OFF (alerts still sent while set up).\n"); return 0; }
    if (sub == L"status") {
        TgCfg c; bool set = tgLoad(c);
        std::string masked = set ? c.token.substr(0, c.token.find(':')) + ":***" : "";
        if (g_opt.tsv) pr(L"%ls\t%ls\t%ls\t%ls\n", set ? L"set" : L"not set", set ? fromUtf8(c.chat).c_str() : L"", set && !c.pinHash.empty() ? L"pin" : L"nopin", setting(L"telegramcmd", L"off").c_str());
        else pr(L"Telegram: %ls\n%ls%ls%ls", set ? L"SET UP" : L"not set up", set ? (L"Bot: " + fromUtf8(masked) + L"   Chat: " + fromUtf8(c.chat) + L"\n").c_str() : L"",
                set ? (std::wstring(L"PIN: ") + (c.pinHash.empty() ? L"not set (commands off)" : L"set") + L"\n").c_str() : L"",
                (L"Commands listener: " + setting(L"telegramcmd", L"off") + L"\n").c_str());
        return set ? 0 : 1;
    }
    epr(L"usage: snapkit telegram set --chat <id> [--pin <PIN>] (token in SK_TG_TOKEN) | test | send \"text\" | alert \"text\" | on | off | status | clear | store <s> | drives <C: ..> | unlock | listen [s]\n");
    return 1;
}
#else
static void tgNotify(const std::wstring&) {}
static int cmdTelegram(const std::vector<std::wstring>&) { return 1; }
#endif

// ---------------------------------------------------------------- 0.5c feature 10: one-page health report PDF (EN + AR)
// snapkit report <file.pdf> [--lang en|ar]
// Disk health (SMART / NVMe), snapshots + stores, restore history and the latest audit log entries with the chain
// check, and which protections are on - on ONE A4 page. The PDF is written by SnapKit's own writer (sk_pdf.cpp, no
// library) with Windows' own Arial / Tahoma / Segoe UI embedded, so Arabic is shaped and right-to-left.
#if SKF_REPORT
struct RpLabels { const char *title, *pc, *made, *disks, *disk, *model, *health, *temp, *hours, *snaps, *count, *date, *drive, *size, *type, *label,
                  *stores, *freeTxt, *restores, *noneTxt, *audit, *chainOk, *chainBad, *protect, *on, *off, *watch, *shield, *bootkey, *rescue, *tg, *locked; };
static const RpLabels RP_EN = { "SnapKit Health Report", "PC", "Made", "Disk health", "Disk", "Model", "Health", "Temp", "Hours", "Snapshots", "snapshot(s), total",
    "Date", "Drive", "Size", "Type", "Label", "Stores", "free of", "Restore history", "none", "Audit log (latest)", "chain intact", "CHAIN BROKEN - log was changed",
    "Protection", "on", "off", "Pre-install snapshot", "Ransomware shield", "Boot hotkey", "Boot-fail rescue", "Telegram alerts", "locked" };
static const RpLabels RP_AR = { "\xd8\xaa\xd9\x82\xd8\xb1\xd9\x8a\xd8\xb1 \xd8\xb5\xd8\xad\xd8\xa9 SnapKit",
    "\xd8\xa7\xd9\x84\xd8\xac\xd9\x87\xd8\xa7\xd8\xb2",
    "\xd8\xa3\xd9\x8f\xd9\x86\xd8\xb4\xd8\xa6 \xd9\x81\xd9\x8a",
    "\xd8\xb5\xd8\xad\xd8\xa9 \xd8\xa7\xd9\x84\xd8\xa3\xd9\x82\xd8\xb1\xd8\xa7\xd8\xb5",
    "\xd8\xa7\xd9\x84\xd9\x82\xd8\xb1\xd8\xb5",
    "\xd8\xa7\xd9\x84\xd8\xb7\xd8\xb1\xd8\xa7\xd8\xb2",
    "\xd8\xa7\xd9\x84\xd8\xad\xd8\xa7\xd9\x84\xd8\xa9",
    "\xd8\xa7\xd9\x84\xd8\xad\xd8\xb1\xd8\xa7\xd8\xb1\xd8\xa9",
    "\xd8\xa7\xd9\x84\xd8\xb3\xd8\xa7\xd8\xb9\xd8\xa7\xd8\xaa",
    "\xd8\xa7\xd9\x84\xd9\x84\xd9\x82\xd8\xb7\xd8\xa7\xd8\xaa",
    "\xd9\x84\xd9\x82\xd8\xb7\xd8\xa9\xd8\x8c \xd8\xa7\xd9\x84\xd9\x85\xd8\xac\xd9\x85\xd9\x88\xd8\xb9",
    "\xd8\xa7\xd9\x84\xd8\xaa\xd8\xa7\xd8\xb1\xd9\x8a\xd8\xae",
    "\xd8\xa7\xd9\x84\xd9\x82\xd8\xb1\xd8\xb5",
    "\xd8\xa7\xd9\x84\xd8\xad\xd8\xac\xd9\x85",
    "\xd8\xa7\xd9\x84\xd9\x86\xd9\x88\xd8\xb9",
    "\xd8\xa7\xd9\x84\xd8\xaa\xd8\xb3\xd9\x85\xd9\x8a\xd8\xa9",
    "\xd8\xa7\xd9\x84\xd9\x85\xd8\xae\xd8\xa7\xd8\xb2\xd9\x86",
    "\xd9\x85\xd8\xaa\xd8\xa7\xd8\xad \xd9\x85\xd9\x86",
    "\xd8\xb3\xd8\xac\xd9\x84 \xd8\xa7\xd9\x84\xd8\xa7\xd8\xb3\xd8\xaa\xd8\xb9\xd8\xa7\xd8\xaf\xd8\xa9",
    "\xd9\x84\xd8\xa7 \xd9\x8a\xd9\x88\xd8\xac\xd8\xaf",
    "\xd8\xb3\xd8\xac\xd9\x84 \xd8\xa7\xd9\x84\xd8\xaa\xd8\xaf\xd9\x82\xd9\x8a\xd9\x82 (\xd8\xa7\xd9\x84\xd8\xa3\xd8\xad\xd8\xaf\xd8\xab)",
    "\xd8\xa7\xd9\x84\xd8\xb3\xd9\x84\xd8\xb3\xd9\x84\xd8\xa9 \xd8\xb3\xd9\x84\xd9\x8a\xd9\x85\xd8\xa9",
    "\xd8\xa7\xd9\x84\xd8\xb3\xd9\x84\xd8\xb3\xd9\x84\xd8\xa9 \xd9\x85\xd9\x83\xd8\xb3\xd9\x88\xd8\xb1\xd8\xa9 - \xd8\xaa\xd9\x85 \xd8\xaa\xd8\xba\xd9\x8a\xd9\x8a\xd8\xb1 \xd8\xa7\xd9\x84\xd8\xb3\xd8\xac\xd9\x84",
    "\xd8\xa7\xd9\x84\xd8\xad\xd9\x85\xd8\xa7\xd9\x8a\xd8\xa9",
    "\xd9\x85\xd9\x81\xd8\xb9\xd9\x91\xd9\x84",
    "\xd9\x85\xd8\xaa\xd9\x88\xd9\x82\xd9\x81",
    "\xd9\x84\xd9\x82\xd8\xb7\xd8\xa9 \xd9\x82\xd8\xa8\xd9\x84 \xd8\xa7\xd9\x84\xd8\xaa\xd8\xab\xd8\xa8\xd9\x8a\xd8\xaa",
    "\xd8\xaf\xd8\xb1\xd8\xb9 \xd8\xa8\xd8\xb1\xd8\xa7\xd9\x85\xd8\xac \xd8\xa7\xd9\x84\xd9\x81\xd8\xaf\xd9\x8a\xd8\xa9",
    "\xd9\x85\xd9\x81\xd8\xaa\xd8\xa7\xd8\xad \xd8\xa7\xd9\x84\xd8\xa5\xd9\x82\xd9\x84\xd8\xa7\xd8\xb9",
    "\xd8\xa7\xd9\x84\xd8\xa5\xd9\x86\xd9\x82\xd8\xa7\xd8\xb0 \xd8\xb9\xd9\x86\xd8\xaf \xd9\x81\xd8\xb4\xd9\x84 \xd8\xa7\xd9\x84\xd8\xa5\xd9\x82\xd9\x84\xd8\xa7\xd8\xb9",
    "\xd8\xaa\xd9\x86\xd8\xa8\xd9\x8a\xd9\x87\xd8\xa7\xd8\xaa \xd8\xaa\xd9\x8a\xd9\x84\xd9\x8a\xd8\xac\xd8\xb1\xd8\xa7\xd9\x85",
    "\xd9\x85\xd9\x82\xd9\x81\xd9\x84\xd8\xa9" };
static bool loadReportFont(skpdf::Font& f, std::wstring& which) {
    wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH);
    for (const wchar_t* n : {L"arial.ttf", L"tahoma.ttf", L"segoeui.ttf", L"times.ttf"}) {
        std::vector<uint8_t> b;
        if (readBytes(std::wstring(win) + L"\\Fonts\\" + n, b, 64u << 20) && f.load(b) && f.glyph(0xFEB3) && f.glyph(0x627)) { which = n; return true; }
    }
    return false;
}
static std::vector<std::vector<std::wstring>> tsvOf(const std::wstring& args) {
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::string o; runProcess(L"\"" + std::wstring(exe) + L"\" " + args, &o);
    std::vector<std::vector<std::wstring>> rows; std::wstring w = fromUtf8(o), cur;
    for (wchar_t c : w + L"\n") {
        if (c == L'\n') { if (!cur.empty() && cur.back() == L'\r') cur.pop_back(); if (cur.find(L'\t') != std::wstring::npos) { std::vector<std::wstring> f; std::wstring x; for (wchar_t d : cur + L"\t") { if (d == L'\t') { f.push_back(x); x.clear(); } else x += d; } rows.push_back(f); } cur.clear(); }
        else cur += c;
    }
    return rows;
}
static int cmdReport(const std::vector<std::wstring>& a) {
    if (a.empty()) { epr(L"usage: snapkit report <file.pdf> [--lang en|ar]\n"); return 1; }
    bool ar = lower(g_opt.lang) == L"ar";
    const RpLabels& L = ar ? RP_AR : RP_EN;
    skpdf::Font font; std::wstring fontName;
    bool haveFont = loadReportFont(font, fontName);
    if (ar && !haveFont) { epr(L"ERROR: no Windows font with Arabic letters found (arial / tahoma / segoeui) - use --lang en.\n"); return 1; }
    skpdf::Doc d(haveFont ? &font : nullptr);
    const double X0 = 40, X1 = 555; double y = 800;
    auto put = [&](double x, double yy, double sz, const std::string& t, bool bold = false) {     // mirrored for Arabic
        if (ar) d.text(X1 - (x - X0), yy, sz, t, 1, bold); else d.text(x, yy, sz, t, 0, bold);
    };
    auto fit = [&](std::string t, double maxW, double sz) { while (t.size() > 3 && d.width(t, sz) > maxW) { t.pop_back(); while (!t.empty() && ((unsigned char)t.back() & 0xC0) == 0x80) t.pop_back(); } return t; };
    auto u8 = [](const std::wstring& w) { return toUtf8(w); };
    auto heading = [&](const char* t) { y -= 8; d.box(X0 - 6, y - 4, X1 - X0 + 12, 17, 0.88); put(X0, y, 11.5, t, true); y -= 17; };
    wchar_t pc[64] = {0}; DWORD n = 64; GetComputerNameW(pc, &n);
    SYSTEMTIME st; GetLocalTime(&st); wchar_t now[40]; swprintf(now, 40, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    // header
    d.box(X0 - 6, y - 8, X1 - X0 + 12, 30, 0.80);
    put(X0, y, 17, L.title, true);
    if (ar) d.text(X0, y + 2, 9, "SnapKit " + u8(SK_VER)); else d.text(X1, y + 2, 9, "SnapKit " + u8(SK_VER), 1);
    y -= 24;
    put(X0, y, 9, std::string(L.pc) + ": " + u8(pc) + "    " + L.made + ": " + u8(now)); y -= 12;
    put(X0, y, 9, "Developed by Anis Ansari - anis.ansari1991@gmail.com"); y -= 6;
    // disk health
    heading(L.disks);
    double c1 = X0, c2 = X0 + 40, c3 = X0 + 230, c4 = X0 + 300, c5 = X0 + 350, c6 = X0 + 410;
    put(c1, y, 8.5, L.disk, true); put(c2, y, 8.5, L.model, true); put(c3, y, 8.5, L.health, true); put(c4, y, 8.5, L.temp, true); put(c5, y, 8.5, L.hours, true); y -= 11;
    auto hrows = tsvOf(L"health --tsv"); int shown = 0;
    for (auto& f : hrows) {
        if (f.size() < 7 || shown >= 4) continue;
        ++shown;
        put(c1, y, 8.5, u8(f[0])); put(c2, y, 8.5, fit(u8(f[3]), 180, 8.5)); put(c3, y, 8.5, u8(f[1]));
        put(c4, y, 8.5, f[4] == L"-1" ? "-" : u8(f[4]) + " C"); put(c5, y, 8.5, f[5] == L"0" ? "-" : u8(f[5])); put(c6, y, 8, fit(u8(f[6]), X1 - c6, 8)); y -= 11;
    }
    if (!shown) { put(c1, y, 8.5, L.noneTxt); y -= 11; }
    // snapshots
    heading(L.snaps);
    auto imgs = listImages(allStores()); uint64_t total = 0; for (auto& e : imgs) total += e.h.storedBytes;
    put(X0, y, 9, std::to_string(imgs.size()) + " " + L.count + " " + u8(gb(total))); y -= 12;
    double s1 = X0, s2 = X0 + 95, s3 = X0 + 135, s4 = X0 + 200, s5 = X0 + 250;
    put(s1, y, 8.5, L.date, true); put(s2, y, 8.5, L.drive, true); put(s3, y, 8.5, L.size, true); put(s4, y, 8.5, L.type, true); put(s5, y, 8.5, L.label, true); y -= 11;
    size_t from = imgs.size() > 8 ? imgs.size() - 8 : 0;
    for (size_t i = imgs.size(); i-- > from;) {
        auto& e = imgs[i];
        std::string lab = u8(e.h.description); if (e.h.attrFlags & HF_LOCKED) lab += std::string(" [") + L.locked + "]";
        put(s1, y, 8.5, u8(fmtTime(e.h.createdFileTime))); put(s2, y, 8.5, u8(e.h.sourceLetter)); put(s3, y, 8.5, u8(gb(e.h.storedBytes)));
        put(s4, y, 8.5, u8(kindOf(e.h)) + (e.h.origin ? " / " + u8(originName(e.h.origin)) : std::string(""))); put(s5, y, 8.5, fit(lab, X1 - s5, 8.5)); y -= 11;
    }
    if (imgs.empty()) { put(s1, y, 8.5, L.noneTxt); y -= 11; }
    y -= 2; put(X0, y, 9, std::string(L.stores) + ":", true); y -= 11;
    int ns = 0;
    for (auto& s : allStores()) {
        if (ns++ >= 3) break;
        ULARGE_INTEGER fr{}, tot{}; GetDiskFreeSpaceExW((s + L"\\").c_str(), &fr, &tot, nullptr);
        put(X0 + 10, y, 8.5, fit(u8(s), 300, 8.5) + "   " + u8(gb(fr.QuadPart)) + " " + L.freeTxt + " " + u8(gb(tot.QuadPart))); y -= 11;
    }
    // restore history + audit
    std::vector<std::string> alines; bool haveAudit = false;
#if SKF_AUDIT
    haveAudit = readAuditRaw(alines);
#endif
    heading(L.restores);
    int nr = 0;
    for (size_t i = alines.size(); i-- > 0 && nr < 6;) {
        auto f = splitTabA(alines[i]); if (f.size() != 9) continue;
        if (f[4] != "restore" && f[4] != "restore-deleted") continue;
        ++nr; put(X0, y, 8.5, fit(f[1] + "  " + f[4] + "  " + f[5] + "  " + f[2] + "  " + f[6], X1 - X0, 8.5)); y -= 11;
    }
    if (!nr) { put(X0, y, 8.5, L.noneTxt); y -= 11; }
    heading(L.audit);
#if SKF_AUDIT
    if (haveAudit) { auto c = auditVerify(alines); put(X0, y, 8.5, std::to_string(alines.size()) + " - " + (c.problem.empty() ? L.chainOk : L.chainBad), true); y -= 11; }
#endif
    int na = 0;
    for (size_t i = alines.size(); i-- > 0 && na < 8;) {
        auto f = splitTabA(alines[i]); if (f.size() != 9) continue;
        ++na; put(X0, y, 8, fit(f[1] + "  " + f[4] + "  " + f[5] + "  " + f[6], X1 - X0, 8)); y -= 10;
    }
    if (!na) { put(X0, y, 8.5, L.noneTxt); y -= 11; }
    // protection
    heading(L.protect);
    auto onoff = [&](const std::wstring& key) { return lower(setting(key, L"off")) == L"on" ? L.on : L.off; };
    std::string tgSet = fileExists(pdDir() + L"\\telegram.dat") ? L.on : L.off;
    put(X0, y, 9, std::string(L.watch) + ": " + onoff(L"watch") + "     " + L.shield + ": " + onoff(L"shield") + "     " + L.tg + ": " + tgSet); y -= 12;
    put(X0, y, 9, std::string(L.bootkey) + ": " + (setting(L"bootkey_saved", L"") == L"1" ? L.on : L.off) + "     " + L.rescue + ": " + (setting(L"rescue_saved", L"") == L"1" ? L.on : L.off)); y -= 12;
    // footer
    d.line(X0 - 6, 40, X1 + 6, 40, 0.5, 0.5);
    d.text(X0, 28, 8, "SnapKit " + u8(SK_VER) + " - Developed by Anis Ansari - anis.ansari1991@gmail.com");
    d.text(X1, 28, 8, haveFont ? "Font: " + u8(fontName) : "Font: Helvetica", 1);
    std::string pdf = d.save(ar ? RP_AR.title : RP_EN.title, "Anis Ansari");
    if (!writeBytes(a[0], pdf.data(), pdf.size())) { epr(L"ERROR: cannot write %ls\n", a[0].c_str()); return 1; }
    pr(L"Health report written: %ls (%ls, 1 page, %ls, %llu KB)\n", a[0].c_str(), ar ? L"Arabic" : L"English", haveFont ? fontName.c_str() : L"Helvetica",
       (unsigned long long)(pdf.size() / 1024));
    if (y < 50) epr(L"WARNING: the page is full; some lines may overlap the footer.\n");
    return 0;
}
#else
static int cmdReport(const std::vector<std::wstring>&) { return 1; }
#endif
// ---------------------------------------------------------------- 0.6 feature 2: disk clone (HDD -> SSD), no driver
// snapkit clone <srcdisk> <dstdisk> [--dryrun] [--yes] [--novss]
//  - copies every partition (EFI, MSR, Windows, recovery, data) of the source disk to the target disk, same partition style
//  - NTFS volumes with a drive letter are read from one VSS snapshot set; only clusters in use are copied (volume bitmap)
//  - NTFS without a letter (recovery) is copied used-clusters-only from the live volume; anything else is copied raw
//  - the Windows (or largest NTFS) partition grows to fill a larger target; partitions after it move to the end of the disk
//  - a smaller target works when the used data fits below the new end of that partition; otherwise refused (exit 31 / 32)
//  - target gets new disk / partition ids (both disks can stay connected); boot is rebuilt with bcdboot (UEFI or BIOS),
//    the cloned Windows' MountedDevices entry for its system drive is pointed at the new partition, MBR boot code is copied
//  exit: 0 ok, 1 cancelled, 11 target holds snapshots, 13 disk not found, 14 target holds the running Windows,
//        30 same disk, 31 target too small for the used data, 32 shrink impossible (data near the end), 33 unsupported layout,
//        34 read/write error, 35 data cloned but the boot fix failed
struct ClPart {
    uint64_t off = 0, len = 0, noff = 0, nlen = 0;
    GUID type{}, id{}; uint64_t attrs = 0; std::wstring name;   // GPT
    BYTE mbrType = 0; bool active = false;                      // MBR
    std::wstring vol, letter, fs;                               // live volume (guid path with trailing slash), letter, file system
    bool ntfs = false, windows = false, grow = false, viaVss = false;
    uint32_t bps = 512, cs = 4096; uint64_t ntfsSectors = 0;    // NTFS geometry
    uint64_t used = 0, lastUsedEnd = 0;                         // bytes in use, end of the highest used cluster (NTFS)
    std::vector<uint8_t> bitmap;                                // NTFS volume bitmap used for the copy
    std::wstring readDev;                                       // device the NTFS clusters are read from (shadow or live)
    std::wstring newVol;                                        // target volume after the layout is written
};
static const GUID CL_ESP  = {0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};
static const GUID CL_LDMM = {0x5808C8AA, 0x7E8F, 0x42E0, {0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3}};
static const GUID CL_LDMD = {0xAF9B60A0, 0x1431, 0x4F62, {0xBC, 0x68, 0x33, 0x11, 0x71, 0x4A, 0x69, 0xAD}};
static const GUID CL_MSR  = {0xE3C9E316, 0x0B5C, 0x4DB8, {0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE}};
static const uint64_t CL_MB = 1048576ull;
static uint64_t clDown(uint64_t v, uint64_t a) { return v / a * a; }
static uint64_t clUp(uint64_t v, uint64_t a) { return (v + a - 1) / a * a; }
static std::wstring clMb(uint64_t b) { wchar_t t[32]; swprintf(t, 32, L"%llu MB", (unsigned long long)(b / CL_MB)); return t; }
static std::wstring guidText(const GUID& g) { wchar_t t[64]; StringFromGUID2(g, t, 64); return t; }
static bool clDiskOpen(int n, bool write, HANDLE& h) {
    wchar_t p[64]; swprintf(p, 64, L"\\\\.\\PhysicalDrive%d", n);
    h = CreateFileW(p, GENERIC_READ | (write ? GENERIC_WRITE : 0), FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    write ? (FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH) : 0, nullptr);
    return h != INVALID_HANDLE_VALUE;
}
static std::vector<uint8_t> clLayout(HANDLE h) {
    std::vector<uint8_t> b(256 * 1024); DWORD br = 0;
    if (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, b.data(), (DWORD)b.size(), &br, nullptr)) b.clear();
    return b;
}
static bool clGeometry(HANDLE h, uint64_t& size, uint32_t& bps) {
    DISK_GEOMETRY_EX g{}; DWORD br = 0;
    if (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &g, sizeof(g), &br, nullptr)) return false;
    bps = g.Geometry.BytesPerSector ? g.Geometry.BytesPerSector : 512;
    GET_LENGTH_INFORMATION li{}; size = DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &li, sizeof(li), &br, nullptr) ? (uint64_t)li.Length.QuadPart : (uint64_t)g.DiskSize.QuadPart;
    return true;
}
// volume (guid path with trailing slash) that starts at byte `off` of disk `disk`
static std::wstring clVolumeAt(int disk, uint64_t off) {
    for (auto& v : enumVolumes()) {
        HANDLE h = CreateFileW(rawVolumePath(v.guidPath).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        std::vector<uint8_t> b(4096); DWORD br = 0; bool hit = false;
        if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, b.data(), (DWORD)b.size(), &br, nullptr)) {
            auto* e = (VOLUME_DISK_EXTENTS*)b.data();
            hit = e->NumberOfDiskExtents == 1 && (int)e->Extents[0].DiskNumber == disk && (uint64_t)e->Extents[0].StartingOffset.QuadPart == off;
        }
        CloseHandle(h);
        if (hit) return v.guidPath;
    }
    return L"";
}
static std::wstring clLetterOf(const std::wstring& vol) {
    wchar_t paths[1024]; DWORD len = 0;
    if (!vol.empty() && GetVolumePathNamesForVolumeNameW(vol.c_str(), paths, 1024, &len) && paths[0] && paths[1] == L':') return std::wstring(paths, 2);
    return L"";
}
// NTFS geometry + bitmap of an open volume (live or shadow); false when it is not NTFS
static bool clNtfsScan(HANDLE h, ClPart& p) {
    NTFS_VOLUME_DATA_BUFFER d{}; DWORD br = 0;
    if (!DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &d, sizeof(d), &br, nullptr)) return false;
    p.bps = d.BytesPerSector; p.cs = d.BytesPerCluster; p.ntfsSectors = (uint64_t)d.NumberSectors.QuadPart;
    uint64_t total = (uint64_t)d.TotalClusters.QuadPart;
    p.bitmap = tryVolumeBitmap(h, total);
    if (p.bitmap.empty()) return false;
    uint64_t n = 0, last = 0; bool any = false;
    for (uint64_t c = 0; c < total; ++c) if (p.bitmap[(size_t)(c >> 3)] & (1u << (c & 7))) { ++n; last = c; any = true; }
    p.used = n * p.cs; p.lastUsedEnd = any ? (last + 1) * p.cs : p.cs;
    return true;
}
static bool clReadAt(HANDLE h, uint64_t off, void* buf, DWORD n) { return seekTo(h, off) && readAll(h, buf, n); }
static bool clWriteAt(HANDLE h, uint64_t off, const void* buf, DWORD n) { return seekTo(h, off) && writeAll(h, buf, n); }
static void clPrivileges() {
    HANDLE tok; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (const wchar_t* n : {L"SeBackupPrivilege", L"SeRestorePrivilege"}) {
        TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(nullptr, n, &tp.Privileges[0].Luid)) AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    }
    CloseHandle(tok);
}
// one VSS snapshot set for several drive letters; devices[i] = shadow device of roots[i]
// vss fix: built by vssBuildSetRetry (RAII guard: a failed set is aborted, never left in progress)
static bool clVssSet(const std::vector<std::wstring>& letters, Shadow& s, std::vector<std::wstring>& devices) {
    const wchar_t* step = L"";
    HRESULT hr = vssBuildSetRetry(letters, s, devices, step);
    if (hr == REGDB_E_CLASSNOTREG && !s.bc && wcscmp(step, L"CreateVssBackupComponents") == 0) { epr(L"ERROR: VSS is not available here%ls.\n", isWow64() ? L" (32-bit SnapKit on 64-bit Windows: use snapkit64)" : L""); return false; }
    if (FAILED(hr)) { epr(L"ERROR: VSS %ls failed (HRESULT 0x%08lX)%ls\n", step, (unsigned long)hr, isWow64() ? L" - use snapkit64 on 64-bit Windows" : L""); return false; }
    return true;
}
static wchar_t clFreeLetter(wchar_t after = L'F') {
    DWORD m = GetLogicalDrives();
    for (wchar_t c = L'Z'; c > after; --c) if (!(m & (1u << (c - L'A')))) return c;
    return 0;
}
static std::wstring clMountTemp(const std::wstring& vol, bool& added) {
    added = false; std::wstring l = clLetterOf(vol);
    if (!l.empty()) return l;
    wchar_t c = clFreeLetter(); if (!c) return L"";
    std::wstring mp = std::wstring(1, c) + L":\\";
    if (!SetVolumeMountPointW(mp.c_str(), vol.c_str())) return L"";
    added = true; return mp.substr(0, 2);
}
static int clRun(const std::wstring& cmdline, std::wstring& out) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE}; HANDLE r, w;
    if (!CreatePipe(&r, &w, &sa, 0)) return -1;
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = w; si.hStdError = w; si.hStdInput = nullptr;
    PROCESS_INFORMATION pi{}; std::wstring c = cmdline;
    if (!CreateProcessW(nullptr, &c[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) { CloseHandle(r); CloseHandle(w); return -1; }
    CloseHandle(w);
    std::string acc; char b[4096]; DWORD n;
    while (ReadFile(r, b, sizeof(b), &n, nullptr) && n) acc.append(b, n);
    WaitForSingleObject(pi.hProcess, 300000); DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(r);
    out.clear(); for (char ch : acc) out += (wchar_t)(unsigned char)ch;
    return (int)code;
}
static std::wstring clSysExe(const wchar_t* exe) {   // full path in the real System32 (Sysnative for the 32-bit engine on 64-bit Windows)
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    if (isWow64()) { GetWindowsDirectoryW(sys, MAX_PATH); wcscat(sys, L"\\Sysnative"); }
    return std::wstring(L"\"") + sys + L"\\" + exe + L"\"";
}
static void clClearFile(const std::wstring& f) { SetFileAttributesW(f.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(f.c_str()); }

static int cmdClone(int src, int dst, bool yes) {
    bool dry = g_opt.dryRun;
    pr(L"SnapKit disk clone%ls - %ls\n", dry ? L" (DRY RUN - nothing is written)" : L"", SK_CREDIT);
    if (src < 0 || dst < 0) { epr(L"ERROR: give the source and target disk numbers (see 'snapkit disks').\n"); return 1; }
    if (src == dst) { epr(L"ERROR: source and target are the same disk.\n"); return 30; }
    DiskInfo si, di;
    if (!queryDisk(src, si)) { epr(L"ERROR: disk %d not found.\n", src); return 13; }
    if (!queryDisk(dst, di)) { epr(L"ERROR: disk %d not found.\n", dst); return 13; }
    if (di.windows) { epr(L"ERROR: disk %d holds the running Windows - it cannot be the target.\n", dst); return 14; }
    if (di.store)   { epr(L"ERROR: disk %d holds your snapshots - choose another target disk.\n", dst); return 11; }
    HANDLE hs; if (!clDiskOpen(src, false, hs)) { epr(L"ERROR: cannot open disk %d (run as Administrator).\n", src); return 13; }
    uint64_t ssize = 0, dsize = 0; uint32_t sbps = 512, dbps = 512;
    clGeometry(hs, ssize, sbps);
    { HANDLE hd; if (!clDiskOpen(dst, false, hd)) { CloseHandle(hs); epr(L"ERROR: cannot open disk %d.\n", dst); return 13; } clGeometry(hd, dsize, dbps); CloseHandle(hd); }
    if (sbps != dbps) { CloseHandle(hs); epr(L"ERROR: sector sizes differ (source %u, target %u bytes) - a sector-exact clone is not possible.\n", sbps, dbps); return 33; }
    std::vector<uint8_t> lay = clLayout(hs);
    if (lay.empty()) { CloseHandle(hs); epr(L"ERROR: cannot read the partition table of disk %d.\n", src); return 34; }
    auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data();
    bool gpt = L->PartitionStyle == PARTITION_STYLE_GPT;
    if (L->PartitionStyle != PARTITION_STYLE_GPT && L->PartitionStyle != PARTITION_STYLE_MBR) { CloseHandle(hs); epr(L"ERROR: disk %d has no partition table.\n", src); return 33; }
    std::vector<ClPart> parts;
    for (DWORD i = 0; i < L->PartitionCount; ++i) {
        auto& e = L->PartitionEntry[i];
        if (e.PartitionLength.QuadPart <= 0) continue;
        ClPart p; p.off = (uint64_t)e.StartingOffset.QuadPart; p.len = (uint64_t)e.PartitionLength.QuadPart;
        if (gpt) {
            p.type = e.Gpt.PartitionType; p.id = e.Gpt.PartitionId; p.attrs = e.Gpt.Attributes; p.name = std::wstring(e.Gpt.Name, wcsnlen(e.Gpt.Name, 36));
            if (IsEqualGUID(p.type, CL_LDMM) || IsEqualGUID(p.type, CL_LDMD)) { CloseHandle(hs); epr(L"ERROR: disk %d is a dynamic disk - not supported.\n", src); return 33; }
        } else {
            if (e.Mbr.PartitionType == PARTITION_ENTRY_UNUSED) continue;
            p.mbrType = e.Mbr.PartitionType; p.active = e.Mbr.BootIndicator != 0;
            if (IsContainerPartition(p.mbrType) || p.mbrType == 0x42) { CloseHandle(hs); epr(L"ERROR: disk %d uses %ls - not supported yet (primary partitions only).\n", src, p.mbrType == 0x42 ? L"dynamic disk partitions" : L"an extended partition with logical drives"); return 33; }
        }
        parts.push_back(p);
    }
    std::sort(parts.begin(), parts.end(), [](const ClPart& a, const ClPart& b) { return a.off < b.off; });
    if (parts.empty()) { CloseHandle(hs); epr(L"ERROR: disk %d has no partitions.\n", src); return 33; }
    // volumes, file systems, used space (live estimate; the real copy re-reads it from the snapshot)
    uint8_t* secBuf = (uint8_t*)bigAlloc(65536);
    for (auto& p : parts) {
        p.vol = clVolumeAt(src, p.off); p.letter = clLetterOf(p.vol);
        if (clReadAt(hs, p.off, secBuf, sbps)) {
            if (!memcmp(secBuf + 3, "-FVE-FS-", 8)) { CloseHandle(hs); epr(L"ERROR: partition at %ls is BitLocker-encrypted - suspend/decrypt BitLocker first.\n", clMb(p.off).c_str()); return 33; }
            p.ntfs = !memcmp(secBuf + 3, "NTFS    ", 8);
        }
        if (!p.vol.empty()) { wchar_t fs[64] = {0}; if (GetVolumeInformationW(p.vol.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs, 64)) p.fs = fs; }
        if (p.ntfs && !p.vol.empty()) {
            HANDLE hv = CreateFileW(rawVolumePath(p.vol).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hv == INVALID_HANDLE_VALUE || !clNtfsScan(hv, p)) p.ntfs = false;
            if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
            p.windows = fileExists(p.vol + L"Windows\\System32\\config\\SYSTEM");
        } else p.ntfs = false;              // NTFS that Windows has not mounted: copied raw
        if (!p.ntfs) p.used = p.len;
    }
    // which partition grows / shrinks: the Windows one, else the largest NTFS, else the largest
    int g = -1;
    for (size_t i = 0; i < parts.size(); ++i) if (parts[i].windows) { g = (int)i; break; }
    if (g < 0) for (size_t i = 0; i < parts.size(); ++i) if (parts[i].ntfs && (g < 0 || parts[i].len > parts[(size_t)g].len)) g = (int)i;
    if (g < 0) for (size_t i = 0; i < parts.size(); ++i) if (g < 0 || parts[i].len > parts[(size_t)g].len) g = (int)i;
    parts[(size_t)g].grow = true;
    uint64_t gptTail = clUp(dbps + 16384, dbps);                                      // backup GPT header + entries
    uint64_t dEnd = clDown(dsize > gptTail + CL_MB ? dsize - (gpt ? gptTail : 0) : 0, dbps);
    if (!gpt) dEnd = std::min<uint64_t>(dEnd, clDown(0xFFFFFFFFull * dbps, dbps));   // MBR: 2 TB limit
    auto plan = [&](std::wstring& why) -> int {
        uint64_t need = 0; for (auto& p : parts) need += p.ntfs ? p.used : p.len;
        uint64_t end = dEnd;
        for (size_t i = parts.size(); i-- > (size_t)g + 1;) { auto& p = parts[i]; if (p.len > end) { end = 0; break; } p.noff = clDown(end - p.len, CL_MB); p.nlen = p.len; end = p.noff; }
        for (size_t i = 0; i < (size_t)g; ++i) { parts[i].noff = parts[i].off; parts[i].nlen = parts[i].len; }
        ClPart& G = parts[(size_t)g];
        G.noff = G.off;
        uint64_t before = g > 0 ? parts[(size_t)g - 1].off + parts[(size_t)g - 1].len : 0;
        if (need + parts.front().off + CL_MB > dEnd) { why = L"the target (" + gb(dsize) + L") cannot hold the used data (" + gb(need) + L")"; return 31; }
        if (end <= G.off || end < before) { why = L"the fixed partitions do not fit on the target"; return 31; }
        G.nlen = end - G.off;
        if (parts.size() == (size_t)g + 1) G.nlen = dEnd - G.off;
        if (G.nlen < G.len) {
            if (!G.ntfs) { why = L"the partition that would have to shrink is not NTFS"; return 32; }
            uint64_t newSectors = G.nlen / G.bps - 1, newClusters = newSectors * G.bps / G.cs;
            if (G.lastUsedEnd > newClusters * G.cs) {
                wchar_t t[300]; swprintf(t, 300, L"used data reaches %ls into the partition but only %ls fit - defragment or shrink it in Disk Management first", clMb(G.lastUsedEnd).c_str(), clMb(newClusters * G.cs).c_str());
                why = t; return 32;
            }
        }
        return 0;
    };
    std::wstring why; int prc = plan(why);
    pr(L"Source: disk %d %ls %ls %ls (%ls)   Target: disk %d %ls %ls\n", src, gb(ssize).c_str(), gpt ? L"GPT" : L"MBR", si.model.c_str(), si.letters.c_str(), dst, gb(dsize).c_str(), di.model.c_str());
    pr(L"#  Source offset  Size        Kind               Drive  FS     Used        -> Target offset  Size        Action\n");
    for (size_t i = 0; i < parts.size(); ++i) {
        auto& p = parts[i];
        std::wstring kind = gpt ? (IsEqualGUID(p.type, CL_ESP) ? L"EFI system" : IsEqualGUID(p.type, CL_MSR) ? L"MSR" :
                                   (p.attrs & 0x8000000000000001ull) == 0x8000000000000001ull ? L"recovery/hidden" : p.windows ? L"Windows" : L"data")
                                : (p.windows ? L"Windows" : p.active ? L"active (boot)" : L"primary");
        if (!gpt && p.active && p.windows) kind = L"Windows (active)";
        std::wstring act = !p.ntfs ? L"copy all" : (p.letter.empty() || g_opt.novss ? L"used blocks (live)" : L"used blocks (VSS)");
        if (p.grow && p.nlen > p.len) act += L" + grow"; else if (p.grow && p.nlen && p.nlen < p.len) act += L" + shrink";
        if (p.noff != p.off) act += L" (moved)";
        pr(L"%-2zu %-13ls  %-10ls  %-17ls  %-5ls  %-5ls  %-10ls  -> %-13ls  %-10ls  %ls\n", i + 1, clMb(p.off).c_str(), clMb(p.len).c_str(), kind.c_str(),
           p.letter.empty() ? L"-" : p.letter.c_str(), p.ntfs ? L"NTFS" : (p.fs.empty() ? L"-" : p.fs.c_str()), clMb(p.used).c_str(),
           prc ? L"-" : clMb(p.noff).c_str(), prc ? L"-" : clMb(p.nlen).c_str(), act.c_str());
    }
    bool hasWin = false; for (auto& p : parts) hasWin |= p.windows;
    pr(L"Boot fix: %ls\n", hasWin ? (gpt ? L"bcdboot /f UEFI on the copied EFI partition" : L"bcdboot /f BIOS on the active partition + MBR boot code") : L"none (no Windows on the source)");
    if (prc) { CloseHandle(hs); epr(L"ERROR: cannot clone: %ls.\n", why.c_str()); return prc; }
    if (dry) { CloseHandle(hs); pr(L"DRY RUN: plan OK, nothing was written. Run without --dryrun to clone (disk %d will be ERASED).\n", dst); return 0; }
    if (!yes) {
        pr(L"ALL DATA ON DISK %d WILL BE ERASED. Type ERASE to continue: ", dst);
        char b[64] = {0}; DWORD n = 0; ReadFile(GetStdHandle(STD_INPUT_HANDLE), b, sizeof(b) - 1, &n, nullptr);
        if (_strnicmp(b, "ERASE", 5) != 0) { CloseHandle(hs); pr(L"\nCancelled.\n"); return 1; }
    }
    DWORD t0 = GetTickCount();
    // 1. snapshot every NTFS drive with a letter in one VSS set; others are read live
    Shadow sh; std::vector<std::wstring> devs, lets; std::vector<size_t> who;
    for (size_t i = 0; i < parts.size(); ++i) if (parts[i].ntfs && !parts[i].letter.empty() && !g_opt.novss) { lets.push_back(parts[i].letter); who.push_back(i); }
    if (!lets.empty()) {
        if (!clVssSet(lets, sh, devs)) { CloseHandle(hs); vssDiscard(sh); return 3; }
        for (size_t k = 0; k < who.size(); ++k) { parts[who[k]].readDev = devs[k]; parts[who[k]].viaVss = true; }
    }
    std::vector<HANDLE> locks;
    for (auto& p : parts) if (p.ntfs) {
        if (p.readDev.empty()) {
            p.readDev = rawVolumePath(p.vol);
            if (g_opt.novss && !p.letter.empty()) {     // --novss: the drive must be lockable (not in use) for a consistent copy
                HANDLE hl = CreateFileW(p.readDev.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                DWORD br; if (hl == INVALID_HANDLE_VALUE || !DeviceIoControl(hl, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr)) {
                    if (hl != INVALID_HANDLE_VALUE) CloseHandle(hl);
                    for (auto x : locks) CloseHandle(x); vssDiscard(sh); CloseHandle(hs);
                    epr(L"ERROR: --novss: drive %ls is in use and cannot be locked - run without --novss (VSS).\n", p.letter.c_str()); return 34;
                }
                locks.push_back(hl);
            }
        }                                   // shadow device paths are used as they are
        HANDLE hv = CreateFileW(p.readDev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        bool ok = hv != INVALID_HANDLE_VALUE && clNtfsScan(hv, p);
        if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
        if (!ok) { for (auto x : locks) CloseHandle(x); vssDiscard(sh); CloseHandle(hs); epr(L"ERROR: cannot read the NTFS bitmap of %ls.\n", p.letter.empty() ? p.vol.c_str() : p.letter.c_str()); return 34; }
    }
    if ((prc = plan(why)) != 0) { for (auto x : locks) CloseHandle(x); vssDiscard(sh); CloseHandle(hs); epr(L"ERROR: cannot clone: %ls.\n", why.c_str()); return prc; }
    // 2. take the target offline and give it an empty partition table (data is written before the partitions exist)
    std::vector<HANDLE> dlocks;
    for (auto& v : enumVolumes()) {
        if (diskNumberOf(v.guidPath) != dst) continue;
        HANDLE hv = CreateFileW(rawVolumePath(v.guidPath).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hv == INVALID_HANDLE_VALUE) continue;
        DWORD br; DeviceIoControl(hv, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr); DeviceIoControl(hv, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
        dlocks.push_back(hv);
    }
    HANDLE hd; if (!clDiskOpen(dst, true, hd)) { for (auto x : dlocks) CloseHandle(x); for (auto x : locks) CloseHandle(x); vssDiscard(sh); CloseHandle(hs); epr(L"ERROR: cannot open disk %d for writing.\n", dst); return 34; }
    DWORD br = 0;
    DeviceIoControl(hd, IOCTL_DISK_DELETE_DRIVE_LAYOUT, nullptr, 0, nullptr, 0, &br, nullptr);
    CREATE_DISK cd{}; GUID diskId{}; DWORD sig = 0;
    CoCreateGuid(&diskId); { GUID t; CoCreateGuid(&t); sig = t.Data1 ? t.Data1 : 0x534B4331; }
    if (gpt) { cd.PartitionStyle = PARTITION_STYLE_GPT; cd.Gpt.DiskId = diskId; cd.Gpt.MaxPartitionCount = 128; }
    else { cd.PartitionStyle = PARTITION_STYLE_MBR; cd.Mbr.Signature = sig; }
    auto bail = [&](const wchar_t* what) { DWORD e = GetLastError(); for (auto x : dlocks) CloseHandle(x); for (auto x : locks) CloseHandle(x); CloseHandle(hd); vssDiscard(sh); CloseHandle(hs); epr(L"ERROR: %ls (code %lu).\n", what, e); return 34; };
    if (!DeviceIoControl(hd, IOCTL_DISK_CREATE_DISK, &cd, sizeof(cd), nullptr, 0, &br, nullptr)) return bail(L"cannot initialise the target disk");
    DeviceIoControl(hd, IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, &br, nullptr);
    for (auto x : dlocks) CloseHandle(x); dlocks.clear();
    std::vector<uint8_t> dlay = clLayout(hd);
    uint64_t usableStart = 0, usableLen = 0;
    if (gpt && !dlay.empty()) { auto* DL = (DRIVE_LAYOUT_INFORMATION_EX*)dlay.data(); usableStart = (uint64_t)DL->Gpt.StartingUsableOffset.QuadPart; usableLen = (uint64_t)DL->Gpt.UsableLength.QuadPart; }
    if (gpt && usableLen && parts.back().noff + parts.back().nlen > usableStart + usableLen) return bail(L"layout does not fit the usable GPT area");
    // 3. copy the data
    const DWORD CH = 4u << 20; uint8_t* buf = (uint8_t*)bigAlloc(CH);
    uint64_t total = 0, done = 0, lastPct = 0; for (auto& p : parts) total += p.ntfs ? p.used : p.len;
    auto progress = [&](uint64_t add) { done += add; uint64_t pct = total ? done * 100 / total : 100; if (pct >= lastPct + 10 || done == total) { lastPct = pct; pr(L"  %3llu%%  %ls of %ls\n", (unsigned long long)pct, clMb(done).c_str(), clMb(total).c_str()); } };
    pr(L"Copying %ls ...\n", clMb(total).c_str());
    for (auto& p : parts) {
        if (!p.ntfs) {
            for (uint64_t o = 0; o < p.len; o += CH) {
                DWORD n = (DWORD)std::min<uint64_t>(CH, p.len - o);
                if (!clReadAt(hs, p.off + o, buf, n)) return bail(L"read error on the source disk");
                if (!clWriteAt(hd, p.noff + o, buf, n)) return bail(L"write error on the target disk");
                progress(n);
            }
            continue;
        }
        HANDLE hv = CreateFileW(p.readDev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (hv == INVALID_HANDLE_VALUE) return bail(L"cannot open the source volume");
        uint64_t clusters = p.ntfsSectors * p.bps / p.cs, perChunk = CH / p.cs;
        if (clusters > (uint64_t)p.bitmap.size() * 8) clusters = (uint64_t)p.bitmap.size() * 8;
        auto isUsed = [&](uint64_t c) { return (p.bitmap[(size_t)(c >> 3)] >> (c & 7)) & 1; };
        for (uint64_t c = 0; c < clusters;) {
            if (!isUsed(c)) { ++c; continue; }
            uint64_t e = c; while (e < clusters && isUsed(e) && e - c < perChunk) ++e;
            DWORD n = (DWORD)((e - c) * p.cs);
            if (!clReadAt(hv, c * p.cs, buf, n)) { CloseHandle(hv); return bail(L"read error on the source volume"); }
            if (!clWriteAt(hd, p.noff + c * p.cs, buf, n)) { CloseHandle(hv); return bail(L"write error on the target disk"); }
            progress(n); c = e;
        }
        // boot sector: shrink patches the sector count; the backup copy goes to the last sector of the volume
        if (!clReadAt(hv, 0, secBuf, p.bps)) { CloseHandle(hv); return bail(L"read error (boot sector)"); }
        CloseHandle(hv);
        uint64_t nsec = p.ntfsSectors;
        if (p.grow && p.nlen < p.len) { nsec = p.nlen / p.bps - 1; memcpy(secBuf + 0x28, &nsec, 8); }
        if (!clWriteAt(hd, p.noff, secBuf, p.bps) || !clWriteAt(hd, p.noff + nsec * p.bps, secBuf, p.bps)) return bail(L"write error (boot sector)");
    }
    for (auto x : locks) CloseHandle(x); locks.clear();
    vssFinish(sh);
    // 4. write the partition table (new ids) and, for MBR, the source boot code
    size_t cnt = gpt ? parts.size() : 4;
    std::vector<uint8_t> nl(offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) + cnt * sizeof(PARTITION_INFORMATION_EX), 0);
    auto* N = (DRIVE_LAYOUT_INFORMATION_EX*)nl.data();
    N->PartitionStyle = gpt ? PARTITION_STYLE_GPT : PARTITION_STYLE_MBR; N->PartitionCount = (DWORD)cnt;
    if (gpt) { N->Gpt.DiskId = diskId; N->Gpt.StartingUsableOffset.QuadPart = (LONGLONG)usableStart; N->Gpt.UsableLength.QuadPart = (LONGLONG)usableLen; N->Gpt.MaxPartitionCount = 128; }
    else N->Mbr.Signature = sig;
    for (size_t i = 0; i < cnt; ++i) {
        auto& e = N->PartitionEntry[i]; e.PartitionStyle = (PARTITION_STYLE)N->PartitionStyle; e.RewritePartition = TRUE; e.PartitionNumber = (DWORD)(i + 1);
        if (i >= parts.size()) { e.Mbr.PartitionType = PARTITION_ENTRY_UNUSED; continue; }
        auto& p = parts[i]; e.StartingOffset.QuadPart = (LONGLONG)p.noff; e.PartitionLength.QuadPart = (LONGLONG)p.nlen;
        if (gpt) { e.Gpt.PartitionType = p.type; CoCreateGuid(&e.Gpt.PartitionId); p.id = e.Gpt.PartitionId; e.Gpt.Attributes = p.attrs; wcsncpy(e.Gpt.Name, p.name.c_str(), 35); }
        else { e.Mbr.PartitionType = p.mbrType; e.Mbr.BootIndicator = p.active; e.Mbr.RecognizedPartition = TRUE; e.Mbr.HiddenSectors = (DWORD)(p.noff / dbps); }
    }
    if (!DeviceIoControl(hd, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, nl.data(), (DWORD)nl.size(), nullptr, 0, &br, nullptr)) return bail(L"cannot write the partition table");
    if (!gpt) {
        uint8_t* s0 = buf; uint8_t* d0 = buf + 65536;
        if (clReadAt(hs, 0, s0, dbps) && clReadAt(hd, 0, d0, dbps)) { memcpy(d0, s0, 440); if (clWriteAt(hd, 0, d0, dbps)) pr(L"MBR boot code copied from the source disk.\n"); }
    }
    DeviceIoControl(hd, IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, &br, nullptr);
    CloseHandle(hd); CloseHandle(hs);
    // 5. wait for the new volumes, grow the file system
    int rc = 0;
    for (int t = 0; t < 40; ++t) {
        bool all = true;
        for (auto& p : parts) if ((p.ntfs || p.fs.size()) && p.newVol.empty()) { p.newVol = clVolumeAt(dst, p.noff); if (p.newVol.empty()) all = false; }
        if (all) break;
        Sleep(1000);
    }
    for (auto& p : parts) if (p.grow && p.ntfs && p.nlen > p.len && !p.newVol.empty()) {
        HANDLE hv = CreateFileW(rawVolumePath(p.newVol).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        LONGLONG ns = (LONGLONG)(p.nlen / p.bps) - 1; bool ok = false;   // the last sector keeps the backup boot sector
        for (int k = 0; k < 2 && hv != INVALID_HANDLE_VALUE && !ok; ++k, ++ns) ok = DeviceIoControl(hv, FSCTL_EXTEND_VOLUME, &ns, sizeof(ns), nullptr, 0, &br, nullptr) != 0;
        if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
        pr(ok ? L"File system grown to %ls.\n" : L"WARNING: could not grow the file system to %ls (use Disk Management: Extend Volume).\n", clMb(p.nlen).c_str());
    }
    // a shrunk NTFS still carries the volume bitmap of the bigger size: chkdsk /f rebuilds it for the new size
    for (auto& p : parts) if (p.grow && p.ntfs && p.nlen < p.len && !p.newVol.empty()) {
        bool added = false; std::wstring l = clMountTemp(p.newVol, added), o;
        int c = l.empty() ? -1 : clRun(clSysExe(L"chkdsk.exe") + L" " + l + L" /f /x", o);
        pr(c == 0 || c == 1 ? L"Shrunk file system checked (chkdsk /f: %d).\n" : L"WARNING: chkdsk /f on the shrunk file system returned %d - run 'chkdsk /f' on it.\n", c);
        if (c != 0 && c != 1) pr(L"%ls\n", o.c_str());
        if (added) DeleteVolumeMountPointW((l + L"\\").c_str());
    }
    // 6. boot fix
    ClPart* W = nullptr; ClPart* S = nullptr;
    for (auto& p : parts) { if (p.windows) W = &p; if (gpt ? IsEqualGUID(p.type, CL_ESP) : p.active) if (!S) S = &p; }
    if (W && !W->newVol.empty()) {
        bool aw = false, as = false;
        std::wstring wl = clMountTemp(W->newVol, aw);
        std::wstring sv = S ? (S->newVol.empty() ? clVolumeAt(dst, S->noff) : S->newVol) : L"";
        std::wstring sl = sv.empty() ? L"" : clMountTemp(sv, as);
        if (wl.empty() || sl.empty()) { epr(L"ERROR: boot fix: cannot reach the new %ls partition.\n", wl.empty() ? L"Windows" : (gpt ? L"EFI" : L"active")); rc = 35; }
        else {
            if (gpt) for (const wchar_t* f : {L"BCD", L"BCD.LOG", L"BCD.LOG1", L"BCD.LOG2"}) clClearFile(sl + L"\\EFI\\Microsoft\\Boot\\" + f);
            else for (const wchar_t* f : {L"BCD", L"BCD.LOG", L"BCD.LOG1", L"BCD.LOG2"}) clClearFile(sl + L"\\Boot\\" + f);
            std::wstring bb = clSysExe(L"bcdboot.exe") + L" " + wl + L"\\Windows /s " + sl;
            std::wstring o; int b = -1;
            for (const wchar_t* extra : {gpt ? L" /f UEFI /addlast" : L" /f BIOS", gpt ? L" /f UEFI" : L"", L""}) {
                b = clRun(bb + extra, o);
                pr(L"> bcdboot %ls\\Windows /s %ls%ls -> %d %ls\n", wl.c_str(), sl.c_str(), extra, b, o.c_str());
                if (b == 0) break;
            }
            if (b != 0) { epr(L"ERROR: bcdboot failed - the data is cloned but the disk may not start.\n"); rc = 35; }
            // the cloned Windows must find its system drive on the new partition (new ids)
            clPrivileges();
            std::wstring hive = wl + L"\\Windows\\System32\\config\\SYSTEM";
            if (!W->letter.empty() && RegLoadKeyW(HKEY_LOCAL_MACHINE, L"SnapKitClone", hive.c_str()) == ERROR_SUCCESS) {
                HKEY k; std::wstring name = L"\\DosDevices\\" + W->letter;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SnapKitClone\\MountedDevices", 0, KEY_READ | KEY_WRITE, &k) == ERROR_SUCCESS) {
                    std::vector<uint8_t> v;
                    if (gpt) { const char* m = "DMIO:ID:"; v.assign(m, m + 8); v.insert(v.end(), (uint8_t*)&W->id, (uint8_t*)&W->id + 16); }
                    else { v.resize(12); memcpy(v.data(), &sig, 4); uint64_t o8 = W->noff; memcpy(v.data() + 4, &o8, 8); }
                    LONG e = RegSetValueExW(k, name.c_str(), 0, REG_BINARY, v.data(), (DWORD)v.size());
                    pr(e == ERROR_SUCCESS ? L"Cloned Windows: %ls points to the new partition.\n" : L"WARNING: could not update MountedDevices for %ls.\n", W->letter.c_str());
                    RegCloseKey(k);
                }
                RegUnLoadKeyW(HKEY_LOCAL_MACHINE, L"SnapKitClone");
            }
        }
        if (as) DeleteVolumeMountPointW((sl + L"\\").c_str());
        if (aw) DeleteVolumeMountPointW((wl + L"\\").c_str());
    }
    pr(L"Target disk %d:\n", dst);
    for (size_t i = 0; i < parts.size(); ++i) {
        auto& p = parts[i];
        pr(L"  %zu  %-10ls %-10ls %ls %ls\n", i + 1, clMb(p.noff).c_str(), clMb(p.nlen).c_str(), gpt ? guidText(p.id).c_str() : L"", clLetterOf(p.newVol).c_str());
    }
    pr(L"%ls in %lu s. %ls\n", rc ? L"Clone finished with a boot problem" : L"Clone finished", (GetTickCount() - t0) / 1000, SK_CREDIT);
    return rc;
}
// ---------------------------------------------------------------- 0.6 feature 3: restore to different hardware, no driver
// snapkit hwfix <X:|auto|list> [--drivers <folder>] [--dryrun] [--yes] [--clear-mounts] [--undo]
// Makes a restored (offline) Windows start on a PC with other hardware:
//  - boot-critical inbox storage drivers that this Windows has (AHCI, NVMe, Intel RST, IDE, SAS/RAID, USB storage) get Start=0
//    in every control set of the offline SYSTEM hive; a StartOverride key (Windows 8+) that would switch them off is removed
//  - optional: DISM /Add-Driver /Recurse from a driver folder the user gives (e.g. NVMe / USB 3 / RAID driver for Windows 7)
//  - MountedDevices: the Windows drive letter is pointed at the partition Windows now lives on (other stale entries kept,
//    --clear-mounts removes them so Windows gives the other letters again at first start)
//  - boot files rebuilt with bcdboot (GPT -> UEFI on the EFI partition, MBR -> BIOS on the active partition); old BCD kept as backup
//  - the SYSTEM hive (+ logs) is backed up first (SYSTEM.snapkit-hwfix.bak); --undo puts it (and the old BCD) back
// The dry run reads the hive files with SnapKit's own read-only hive reader: nothing on the drive is opened for writing.
// A restore never changes the Windows version or 32/64-bit; an OEM licence may not move to the new PC.
// exit: 0 ok, 1 cancelled / usage, 40 no offline Windows there, 41 that is the running Windows, 42 SYSTEM hive cannot be loaded or changed,
//       43 driver folder missing or without .inf, 44 DISM add-driver failed, 45 boot files could not be rebuilt,
//       47 several offline Windows found (name one), 48 --undo: no hwfix backup
struct HwDrv { const wchar_t* name; const wchar_t* what; };
static const HwDrv HW_DRIVERS[] = {
    {L"storahci", L"AHCI SATA (Windows 8+)"},      {L"msahci", L"AHCI SATA (Windows 7)"},       {L"stornvme", L"NVMe SSD (Windows 8.1+)"},
    {L"iaStorV", L"Intel RAID / RST"},              {L"iaStorAVC", L"Intel RST / VMD"},          {L"amdsata", L"AMD SATA"},
    {L"amdxata", L"AMD SATA filter"},               {L"nvstor", L"NVIDIA SATA"},                 {L"nvraid", L"NVIDIA RAID"},
    {L"pciide", L"standard IDE"},                   {L"intelide", L"Intel IDE"},                 {L"atapi", L"IDE / ATAPI"},
    {L"LSI_SAS", L"LSI SAS"},                       {L"LSI_SAS2", L"LSI SAS2"},                  {L"LSI_SAS2i", L"LSI SAS2"},
    {L"LSI_SAS3i", L"LSI SAS3"},                    {L"LSI_SCSI", L"LSI SCSI"},                  {L"megasas", L"MegaRAID SAS"},
    {L"megasas2i", L"MegaRAID SAS2"},               {L"megasas35i", L"MegaRAID SAS3"},           {L"megasr", L"MegaRAID software RAID"},
    {L"percsas2i", L"Dell PERC"},                   {L"percsas3i", L"Dell PERC"},                {L"HpSAMD", L"HP Smart Array"},
    {L"arcsas", L"Adaptec SAS"},                    {L"SiSRaid2", L"SiS RAID"},                  {L"SiSRaid4", L"SiS RAID"},
    {L"vsmraid", L"VIA RAID"},                      {L"storvsc", L"Hyper-V virtual disk"},       {L"usbstor", L"USB mass storage"},
    {L"UASPStor", L"USB attached SCSI (UAS)"},
};
// ---- own read-only reader for registry hive files (regf), used for the plan / dry run and for the Windows version
struct Regf {
    HANDLE f = INVALID_HANDLE_VALUE, m = nullptr; const uint8_t* b = nullptr; uint64_t n = 0; bool dirty = false; uint32_t root = 0;
    void close() { if (b) UnmapViewOfFile(b); if (m) CloseHandle(m); if (f != INVALID_HANDLE_VALUE) CloseHandle(f); b = nullptr; m = nullptr; f = INVALID_HANDLE_VALUE; n = 0; }
    ~Regf() { close(); }
    uint16_t u16(const uint8_t* p) const { uint16_t v; memcpy(&v, p, 2); return v; }
    uint32_t u32(const uint8_t* p) const { uint32_t v; memcpy(&v, p, 4); return v; }
    bool open(const std::wstring& path) {
        f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (f == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sz; if (!GetFileSizeEx(f, &sz) || sz.QuadPart < 8192) return false;
        n = (uint64_t)sz.QuadPart;
        if (!(m = CreateFileMappingW(f, nullptr, PAGE_READONLY, 0, 0, nullptr))) return false;
        if (!(b = (const uint8_t*)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0))) return false;
        if (memcmp(b, "regf", 4)) return false;
        dirty = u32(b + 4) != u32(b + 8); root = u32(b + 36);
        return cellOk(root, "nk");
    }
    const uint8_t* cell(uint32_t off, uint32_t& len) const {
        if (off == 0xFFFFFFFFu) return nullptr;
        uint64_t p = 4096ull + off; if (p + 8 > n) return nullptr;
        int32_t s; memcpy(&s, b + p, 4); uint32_t a = s < 0 ? (uint32_t)(-(int64_t)s) : (uint32_t)s;
        if (a < 8 || p + a > n) return nullptr;
        len = a - 4; return b + p + 4;
    }
    bool cellOk(uint32_t off, const char* sig) const { uint32_t l; const uint8_t* c = cell(off, l); return c && l >= 2 && c[0] == sig[0] && c[1] == sig[1]; }
    static std::wstring nameOf(const uint8_t* p, uint32_t nl, bool ascii) {
        std::wstring s;
        if (ascii) for (uint32_t i = 0; i < nl; ++i) s += (wchar_t)p[i];
        else for (uint32_t i = 0; i + 1 < nl; i += 2) s += (wchar_t)(p[i] | (p[i + 1] << 8));
        return s;
    }
    std::wstring keyName(uint32_t off) const {
        uint32_t l; const uint8_t* c = cell(off, l); if (!c || l < 76 || c[0] != 'n' || c[1] != 'k') return L"";
        uint16_t nl = u16(c + 72); if (76u + nl > l) return L"";
        return nameOf(c + 76, nl, (u16(c + 2) & 0x20) != 0);
    }
    void walk(uint32_t list, std::vector<std::pair<std::wstring, uint32_t>>& out, int depth) const {
        uint32_t l; const uint8_t* c = cell(list, l); if (!c || l < 4 || depth > 2) return;
        uint16_t cnt = u16(c + 2);
        if ((c[0] == 'l' && (c[1] == 'f' || c[1] == 'h'))) { for (uint32_t i = 0; i < cnt && 4 + i * 8 + 4 <= l; ++i) { uint32_t o = u32(c + 4 + i * 8); out.push_back({keyName(o), o}); } }
        else if (c[0] == 'l' && c[1] == 'i') { for (uint32_t i = 0; i < cnt && 4 + i * 4 + 4 <= l; ++i) { uint32_t o = u32(c + 4 + i * 4); out.push_back({keyName(o), o}); } }
        else if (c[0] == 'r' && c[1] == 'i') { for (uint32_t i = 0; i < cnt && 4 + i * 4 + 4 <= l; ++i) walk(u32(c + 4 + i * 4), out, depth + 1); }
    }
    std::vector<std::pair<std::wstring, uint32_t>> subkeys(uint32_t nk) const {
        std::vector<std::pair<std::wstring, uint32_t>> out; uint32_t l; const uint8_t* c = cell(nk, l);
        if (c && l >= 76 && c[0] == 'n' && c[1] == 'k' && u32(c + 20)) walk(u32(c + 28), out, 0);
        return out;
    }
    uint32_t key(const std::wstring& path) const {   // "A\B\C" below the root; 0xFFFFFFFF = missing
        uint32_t cur = root; size_t st = 0;
        while (st < path.size()) {
            size_t e = path.find(L'\\', st); if (e == std::wstring::npos) e = path.size();
            std::wstring part = path.substr(st, e - st); st = e + 1; if (part.empty()) continue;
            uint32_t nx = 0xFFFFFFFFu;
            for (auto& s : subkeys(cur)) if (_wcsicmp(s.first.c_str(), part.c_str()) == 0) { nx = s.second; break; }
            if (nx == 0xFFFFFFFFu) return nx;
            cur = nx;
        }
        return cur;
    }
    std::vector<std::pair<std::wstring, uint32_t>> values(uint32_t nk) const {
        std::vector<std::pair<std::wstring, uint32_t>> out; uint32_t l, ll; const uint8_t* c = cell(nk, l);
        if (!c || l < 76 || c[0] != 'n' || c[1] != 'k') return out;
        uint32_t cnt = u32(c + 36); const uint8_t* vl = cnt ? cell(u32(c + 40), ll) : nullptr; if (!vl) return out;
        for (uint32_t i = 0; i < cnt && i * 4 + 4 <= ll; ++i) {
            uint32_t vo = u32(vl + i * 4), vlen; const uint8_t* v = cell(vo, vlen);
            if (!v || vlen < 20 || v[0] != 'v' || v[1] != 'k') continue;
            uint16_t nl = u16(v + 2); if (20u + nl > vlen) continue;
            out.push_back({nameOf(v + 20, nl, (u16(v + 16) & 1) != 0), vo});
        }
        return out;
    }
    bool data(uint32_t vk, DWORD& type, std::vector<uint8_t>& d) const {
        uint32_t l; const uint8_t* v = cell(vk, l); if (!v || l < 20) return false;
        uint32_t ds = u32(v + 4), doff = u32(v + 8); type = u32(v + 12); d.clear();
        if (ds & 0x80000000u) { ds &= 0x7FFFFFFFu; if (ds > 4) ds = 4; d.assign(v + 8, v + 8 + ds); return true; }
        if (!ds) return true;
        uint32_t dl; const uint8_t* dc = cell(doff, dl); if (!dc) return false;
        if (ds > dl && dl >= 8 && dc[0] == 'd' && dc[1] == 'b') {      // big data: list of segments
            uint16_t segs = u16(dc + 2); uint32_t sl; const uint8_t* lst = cell(u32(dc + 4), sl); if (!lst) return false;
            for (uint32_t i = 0; i < segs && i * 4 + 4 <= sl && d.size() < ds; ++i) {
                uint32_t gl; const uint8_t* g = cell(u32(lst + i * 4), gl); if (!g) return false;
                uint32_t take = std::min<uint32_t>(gl, std::min<uint32_t>(16344u, ds - (uint32_t)d.size())); d.insert(d.end(), g, g + take);
            }
            return d.size() == ds;
        }
        if (ds > dl) return false;
        d.assign(dc, dc + ds); return true;
    }
};
// one interface for the offline hive file (read-only, own reader) and the loaded hive (Windows registry API)
struct HwReg {
    virtual ~HwReg() {}
    virtual bool has(const std::wstring& path) = 0;
    virtual bool raw(const std::wstring& path, const std::wstring& name, DWORD& type, std::vector<uint8_t>& d) = 0;
    virtual std::vector<std::wstring> keys(const std::wstring& path) = 0;
    virtual std::vector<std::wstring> vals(const std::wstring& path) = 0;
    bool dword(const std::wstring& p, const std::wstring& n, DWORD& v) { DWORD t; std::vector<uint8_t> d; if (!raw(p, n, t, d) || d.size() < 4) return false; memcpy(&v, d.data(), 4); return true; }
    std::wstring str(const std::wstring& p, const std::wstring& n) {
        DWORD t; std::vector<uint8_t> d; if (!raw(p, n, t, d)) return L"";
        std::wstring s((const wchar_t*)d.data(), d.size() / 2); while (!s.empty() && !s.back()) s.pop_back(); return s;
    }
};
struct HwFileReg : HwReg {
    Regf r;
    bool has(const std::wstring& p) override { return r.key(p) != 0xFFFFFFFFu; }
    bool raw(const std::wstring& p, const std::wstring& n, DWORD& t, std::vector<uint8_t>& d) override {
        uint32_t k = r.key(p); if (k == 0xFFFFFFFFu) return false;
        for (auto& v : r.values(k)) if (_wcsicmp(v.first.c_str(), n.c_str()) == 0) return r.data(v.second, t, d);
        return false;
    }
    std::vector<std::wstring> keys(const std::wstring& p) override { std::vector<std::wstring> o; uint32_t k = r.key(p); if (k != 0xFFFFFFFFu) for (auto& s : r.subkeys(k)) o.push_back(s.first); return o; }
    std::vector<std::wstring> vals(const std::wstring& p) override { std::vector<std::wstring> o; uint32_t k = r.key(p); if (k != 0xFFFFFFFFu) for (auto& s : r.values(k)) o.push_back(s.first); return o; }
};
struct HwApiReg : HwReg {
    std::wstring base;   // e.g. SnapKitHwSys (under HKLM)
    std::wstring full(const std::wstring& p) { return p.empty() ? base : base + L"\\" + p; }
    bool has(const std::wstring& p) override { HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full(p).c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k)) return false; RegCloseKey(k); return true; }
    bool raw(const std::wstring& p, const std::wstring& n, DWORD& t, std::vector<uint8_t>& d) override {
        HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full(p).c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k)) return false;
        DWORD sz = 0; LONG e = RegQueryValueExW(k, n.c_str(), nullptr, &t, nullptr, &sz);
        if (e == ERROR_SUCCESS) { d.resize(sz); e = RegQueryValueExW(k, n.c_str(), nullptr, &t, d.data(), &sz); d.resize(sz); }
        RegCloseKey(k); return e == ERROR_SUCCESS;
    }
    std::vector<std::wstring> keys(const std::wstring& p) override {
        std::vector<std::wstring> o; HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full(p).c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k)) return o;
        wchar_t nm[256]; for (DWORD i = 0;; ++i) { DWORD l = 256; if (RegEnumKeyExW(k, i, nm, &l, nullptr, nullptr, nullptr, nullptr)) break; o.push_back(nm); }
        RegCloseKey(k); return o;
    }
    std::vector<std::wstring> vals(const std::wstring& p) override {
        std::vector<std::wstring> o; HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full(p).c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k)) return o;
        wchar_t nm[512]; for (DWORD i = 0;; ++i) { DWORD l = 512; if (RegEnumValueW(k, i, nm, &l, nullptr, nullptr, nullptr, nullptr)) break; o.push_back(nm); }
        RegCloseKey(k); return o;
    }
};

struct HwWin {
    std::wstring root, product, build, csd, sysLetter = L"C:"; int buildNo = 0, bits = 0; bool versionKnown = false;
    std::wstring name() const {
        std::wstring p = product.empty() ? L"Windows (version unknown)" : product;
        if (buildNo >= 22000 && p.find(L"Windows 10") != std::wstring::npos) p.replace(p.find(L"Windows 10"), 10, L"Windows 11");
        if (!csd.empty()) p += L" " + csd;
        if (buildNo) p += L" (build " + std::to_wstring(buildNo) + L")";
        p += bits == 64 ? L" 64-bit" : bits == 32 ? L" 32-bit" : bits == 1 ? L" ARM64" : L"";
        return p;
    }
};
static std::wstring hwRootOf(const std::wstring& a) {   // "e", "E:", "E:\" -> "E:"
    if (a.empty() || !iswalpha(a[0])) return L"";
    if (a.size() == 1 || (a[1] == L':' && (a.size() == 2 || (a.size() == 3 && (a[2] == L'\\' || a[2] == L'/'))))) return normLetter(a);
    return L"";
}
static bool hwIsRunning(const std::wstring& root) {
    wchar_t w[MAX_PATH] = {0}; GetWindowsDirectoryW(w, MAX_PATH);
    if (_wcsnicmp(w, root.c_str(), 2) == 0) return true;
    wchar_t a[64], b[64]; std::wstring wr = std::wstring(w, 2) + L"\\", rr = root + L"\\";
    return GetVolumeNameForVolumeMountPointW(wr.c_str(), a, 64) && GetVolumeNameForVolumeMountPointW(rr.c_str(), b, 64) && _wcsicmp(a, b) == 0;
}
static int hwPeMachine(const std::wstring& f) {
    HANDLE h = CreateFileW(f.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    uint8_t hd[1024] = {0}; DWORD n = 0; ReadFile(h, hd, sizeof(hd), &n, nullptr); CloseHandle(h);
    if (n < 64 || hd[0] != 'M' || hd[1] != 'Z') return 0;
    uint32_t pe; memcpy(&pe, hd + 60, 4); if (pe + 6 > n || memcmp(hd + pe, "PE\0\0", 4)) return 0;
    uint16_t m; memcpy(&m, hd + pe + 4, 2); return m;
}
static void hwVersion(HwWin& w) {
    std::wstring win = w.root + L"\\Windows";
    int m = hwPeMachine(win + L"\\System32\\ntoskrnl.exe");
    w.bits = m == 0x8664 ? 64 : m == 0x14c ? 32 : m == 0xAA64 ? 1 : 0;
    if (!w.bits) w.bits = fileExists(win + L"\\SysWOW64") ? 64 : 32;
    HwFileReg sw;
    if (!sw.r.open(win + L"\\System32\\config\\SOFTWARE")) return;
    const std::wstring cv = L"Microsoft\\Windows NT\\CurrentVersion";
    w.product = sw.str(cv, L"ProductName"); w.build = sw.str(cv, L"CurrentBuildNumber"); if (w.build.empty()) w.build = sw.str(cv, L"CurrentBuild");
    w.csd = sw.str(cv, L"CSDVersion"); w.buildNo = _wtoi(w.build.c_str()); w.versionKnown = !w.product.empty();
    std::wstring sr = sw.str(cv, L"SystemRoot");
    if (sr.size() >= 2 && sr[1] == L':') w.sysLetter = normLetter(sr);
}
static std::vector<HwWin> hwFindOffline() {
    std::vector<HwWin> out;
    for (auto& v : enumVolumes()) {
        if (v.letter.empty() || hwIsRunning(v.letter)) continue;
        if (!fileExists(v.letter + L"\\Windows\\System32\\config\\SYSTEM")) continue;
        HwWin w; w.root = v.letter; hwVersion(w); out.push_back(w);
    }
    return out;
}
// MountedDevices value for the partition of a volume: GPT "DMIO:ID:"+partition GUID, MBR disk signature + byte offset
static bool hwMountData(const std::wstring& root, std::vector<uint8_t>& v, int& disk, bool& gpt, uint64_t& off) {
    v.clear(); disk = diskNumberOf(root);
    HANDLE h = CreateFileW(rawVolumePath(root).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    PARTITION_INFORMATION_EX pi{}; DWORD br = 0;
    bool ok = DeviceIoControl(h, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0, &pi, sizeof(pi), &br, nullptr) != 0;
    CloseHandle(h);
    if (!ok || disk < 0) return false;
    off = (uint64_t)pi.StartingOffset.QuadPart;
    if (pi.PartitionStyle == PARTITION_STYLE_GPT) {
        gpt = true; const char* m = "DMIO:ID:"; v.assign(m, m + 8); v.insert(v.end(), (uint8_t*)&pi.Gpt.PartitionId, (uint8_t*)&pi.Gpt.PartitionId + 16); return true;
    }
    if (pi.PartitionStyle != PARTITION_STYLE_MBR) return false;
    gpt = false; HANDLE hd; if (!clDiskOpen(disk, false, hd)) return false;
    std::vector<uint8_t> lay = clLayout(hd); CloseHandle(hd);
    if (lay.empty()) return false;
    DWORD sig = ((DRIVE_LAYOUT_INFORMATION_EX*)lay.data())->Mbr.Signature;
    v.resize(12); memcpy(v.data(), &sig, 4); memcpy(v.data() + 4, &off, 8); return true;
}
// EFI system partition (GPT) or active partition (MBR) on the disk; volume guid path or ""
static std::wstring hwSystemVolume(int disk, bool gpt) {
    HANDLE hd; if (!clDiskOpen(disk, false, hd)) return L"";
    std::vector<uint8_t> lay = clLayout(hd); CloseHandle(hd);
    if (lay.empty()) return L"";
    auto* L = (DRIVE_LAYOUT_INFORMATION_EX*)lay.data();
    for (DWORD i = 0; i < L->PartitionCount; ++i) {
        auto& e = L->PartitionEntry[i]; if (e.PartitionLength.QuadPart <= 0) continue;
        bool hit = gpt ? (L->PartitionStyle == PARTITION_STYLE_GPT && IsEqualGUID(e.Gpt.PartitionType, CL_ESP))
                       : (L->PartitionStyle == PARTITION_STYLE_MBR && e.Mbr.BootIndicator);
        if (hit) return clVolumeAt(disk, (uint64_t)e.StartingOffset.QuadPart);
    }
    return L"";
}
static std::wstring hwHex(const std::vector<uint8_t>& v) {
    bool text = v.size() > 8 && !memcmp(v.data(), "DMIO:ID:", 8);
    if (text && v.size() == 24) { GUID g; memcpy(&g, v.data() + 8, 16); return L"DMIO:ID:" + guidText(g); }
    std::wstring s; wchar_t t[4]; for (auto c : v) { swprintf(t, 4, L"%02X", c); s += t; } return s.empty() ? L"(none)" : s;
}
static std::wstring hwFileOfService(HwReg& r, const std::wstring& key, const wchar_t* svc) {
    std::wstring ip = r.str(key, L"ImagePath"), f = std::wstring(svc) + L".sys";
    if (!ip.empty()) { size_t p = ip.find_last_of(L"\\/"); f = p == std::wstring::npos ? ip : ip.substr(p + 1); }
    return f;
}
static int hwCountInf(const std::wstring& dir, std::vector<std::wstring>& names, int depth = 0) {
    int n = 0; WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        std::wstring nm = fd.cFileName; if (nm == L"." || nm == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (depth < 8) n += hwCountInf(dir + L"\\" + nm, names, depth + 1); }
        else if (nm.size() > 4 && _wcsicmp(nm.c_str() + nm.size() - 4, L".inf") == 0) { ++n; if (names.size() < 8) names.push_back(nm); }
    } while (FindNextFileW(h, &fd));
    FindClose(h); return n;
}
static bool hwCopyIf(const std::wstring& a, const std::wstring& b) { if (!fileExists(a)) return false; SetFileAttributesW(b.c_str(), FILE_ATTRIBUTE_NORMAL); return CopyFileW(a.c_str(), b.c_str(), FALSE) != 0; }

static int cmdHwfix(const std::wstring& arg, bool yes) {
    bool dry = g_opt.dryRun;
    pr(L"SnapKit - fix Windows for new hardware%ls - %ls\n", dry ? L" (DRY RUN - nothing is written)" : L"", SK_CREDIT);
    if (arg == L"list") {
        auto all = hwFindOffline();
        if (all.empty()) { pr(L"No offline Windows found (the running Windows is never listed).\n"); return 40; }
        for (auto& w : all) pr(L"  %ls  %ls\n", w.root.c_str(), w.name().c_str());
        return 0;
    }
    HwWin w;
    if (_wcsicmp(arg.c_str(), L"auto") == 0) {
        auto all = hwFindOffline();
        if (all.empty()) { epr(L"ERROR: no offline Windows found - restore the snapshot first, or give its drive letter.\n"); return 40; }
        if (all.size() > 1) { epr(L"ERROR: several offline Windows found - name one:\n"); for (auto& x : all) epr(L"  %ls  %ls\n", x.root.c_str(), x.name().c_str()); return 47; }
        w = all[0];
    } else {
        w.root = hwRootOf(arg);
        if (w.root.empty()) { epr(L"ERROR: give the drive letter of the restored Windows (e.g. E:), 'auto' or 'list'.\n"); return 1; }
        if (hwIsRunning(w.root)) { epr(L"ERROR: %ls is the Windows that is running now - hwfix is for a restored Windows: run it from the SnapKit Restore menu (WinPE) or with the disk attached to another PC.\n", w.root.c_str()); return 41; }
        if (!fileExists(w.root + L"\\Windows\\System32\\config\\SYSTEM")) { epr(L"ERROR: no Windows on %ls (\\Windows\\System32\\config\\SYSTEM not found).\n", w.root.c_str()); return 40; }
        hwVersion(w);
    }
    const std::wstring win = w.root + L"\\Windows", cfg = win + L"\\System32\\config", hive = cfg + L"\\SYSTEM", bak = hive + L".snapkit-hwfix.bak";
    const std::wstring drvDir = win + L"\\System32\\drivers";
    pr(L"Windows: %ls on %ls\n", w.name().c_str(), w.root.c_str());

    // ---- partition of this Windows, its disk and the system (EFI / active) partition for the boot files
    std::vector<uint8_t> want; int disk = -1; bool gpt = false; uint64_t off = 0;
    bool haveMount = hwMountData(w.root, want, disk, gpt, off);
    std::wstring sysVol = haveMount ? hwSystemVolume(disk, gpt) : L"";

    if (g_opt.undo) {
        if (!fileExists(bak)) { epr(L"ERROR: no hwfix backup on %ls (%ls) - nothing to undo.\n", w.root.c_str(), bak.c_str()); return 48; }
        pr(L"Undo: SYSTEM hive%ls will be put back from the backup taken before the first hwfix.\n", sysVol.empty() ? L"" : L" and boot files (BCD)");
        if (dry) { pr(L"DRY RUN: nothing was written.\n"); return 0; }
        bool ok = hwCopyIf(bak, hive);
        for (const wchar_t* lg : {L".LOG1", L".LOG2"}) {
            std::wstring b2 = bak + lg, cur = hive + lg;
            if (fileExists(b2)) ok = hwCopyIf(b2, cur) && ok; else { SetFileAttributesW(cur.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(cur.c_str()); }
            SetFileAttributesW(b2.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(b2.c_str());
        }
        if (!ok) { epr(L"ERROR: could not put the SYSTEM hive back (code %lu).\n", GetLastError()); return 42; }
        SetFileAttributesW(bak.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(bak.c_str());
        if (!sysVol.empty()) {
            bool as = false; std::wstring sl = clMountTemp(sysVol, as);
            std::wstring bcd = sl + (gpt ? L"\\EFI\\Microsoft\\Boot\\BCD" : L"\\Boot\\BCD");
            if (!sl.empty() && fileExists(bcd + L".snapkit-hwfix.bak")) {
                clClearFile(bcd); MoveFileExW((bcd + L".snapkit-hwfix.bak").c_str(), bcd.c_str(), MOVEFILE_REPLACE_EXISTING);
                pr(L"Old boot configuration (BCD) put back.\n");
            }
            if (as) DeleteVolumeMountPointW((sl + L"\\").c_str());
        }
        pr(L"Undo done: %ls is as it was before hwfix. %ls\n", w.root.c_str(), SK_CREDIT);
        return 0;
    }

    // ---- read the plan from the hive file itself (own read-only reader)
    HwFileReg fr;
    if (!fr.r.open(hive)) { epr(L"ERROR: cannot read the SYSTEM hive %ls (code %lu).\n", hive.c_str(), GetLastError()); return 42; }
    DWORD cur = 1; fr.dword(L"Select", L"Current", cur);
    wchar_t csb[32]; swprintf(csb, 32, L"ControlSet%03lu", cur); std::wstring cs = csb;
    std::vector<std::wstring> sets; for (auto& k : fr.keys(L"")) if (_wcsnicmp(k.c_str(), L"ControlSet", 10) == 0) sets.push_back(k);
    if (!fr.has(cs) && !sets.empty()) cs = sets[0];
    if (fr.r.dirty) pr(L"Note: the hive has changes still in its log files; the plan shows the saved state (the fix itself uses the full hive).\n");
    pr(L"Control sets: %zu (current %ls)\n", sets.size(), cs.c_str());
    pr(L"Boot-critical disk drivers (Start 0 = loaded at boot):\n");
    int toChange = 0;
    for (auto& d : HW_DRIVERS) {
        std::wstring k = cs + L"\\Services\\" + d.name;
        if (!fr.has(k)) continue;                                    // not part of this Windows
        std::wstring file = hwFileOfService(fr, k, d.name);
        bool present = fileExists(drvDir + L"\\" + file);
        DWORD st = 99; bool hasSt = fr.dword(k, L"Start", st); bool ovr = fr.has(k + L"\\StartOverride");
        std::wstring act;
        if (!present) act = L"skipped (driver file " + file + L" missing)";
        else if (hasSt && st == 0 && !ovr) act = L"already 0";
        else { act = L"Start " + (hasSt ? std::to_wstring(st) : std::wstring(L"?")) + L" -> 0" + (ovr ? L" + remove StartOverride" : L""); ++toChange; }
        pr(L"  %-11ls %-26ls %ls\n", d.name, d.what, act.c_str());
    }
    // ---- MountedDevices
    std::wstring dosName = L"\\DosDevices\\" + w.sysLetter;
    std::vector<uint8_t> old; DWORD vt = 0; bool hadOld = fr.raw(L"MountedDevices", dosName, vt, old);
    std::vector<std::wstring> mdDel;
    for (auto& n : fr.vals(L"MountedDevices")) {
        if (_wcsicmp(n.c_str(), dosName.c_str()) == 0) continue;
        std::vector<uint8_t> x; DWORD t2;
        if (g_opt.clearMounts) mdDel.push_back(n);
        else if (haveMount && n.rfind(L"\\DosDevices\\", 0) == 0 && fr.raw(L"MountedDevices", n, t2, x) && x == want) mdDel.push_back(n);
    }
    bool mdSet = haveMount && (!hadOld || old != want);
    if (!haveMount) pr(L"MountedDevices: cannot read the partition of %ls - left as it is.\n", w.root.c_str());
    else {
        pr(L"MountedDevices: %ls %ls\n", dosName.c_str(), mdSet ? (L"-> this partition " + hwHex(want) + L" (was " + (hadOld ? hwHex(old) : std::wstring(L"none")) + L")").c_str() : L"already points to this partition");
        if (!mdDel.empty()) pr(L"MountedDevices: %zu other entr%ls removed%ls (Windows gives those letters again at first start)\n", mdDel.size(), mdDel.size() == 1 ? L"y" : L"ies", g_opt.clearMounts ? L" (--clear-mounts)" : L" (same partition twice)");
    }
    // ---- driver folder (DISM)
    int infs = 0; std::vector<std::wstring> infNames;
    if (!g_opt.drivers.empty()) {
        while (g_opt.drivers.size() > 3 && (g_opt.drivers.back() == L'\\' || g_opt.drivers.back() == L'/')) g_opt.drivers.pop_back();
        DWORD a = GetFileAttributesW(g_opt.drivers.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { epr(L"ERROR: driver folder %ls not found.\n", g_opt.drivers.c_str()); return 43; }
        infs = hwCountInf(g_opt.drivers, infNames);
        if (!infs) { epr(L"ERROR: driver folder %ls has no .inf driver files (unpack the driver first; setup .exe files cannot be added).\n", g_opt.drivers.c_str()); return 43; }
        std::wstring nm; for (auto& x : infNames) nm += (nm.empty() ? L"" : L", ") + x;
        pr(L"Drivers: %d driver package(s) in %ls (%ls%ls) -> DISM /Image:%ls\\ /Add-Driver /Recurse\n", infs, g_opt.drivers.c_str(), nm.c_str(), infs > (int)infNames.size() ? L", ..." : L"", w.root.c_str());
    } else pr(L"Drivers: no driver folder given (--drivers <folder> adds drivers with DISM)\n");
    // ---- boot files
    bool bootOk = !sysVol.empty();
    if (!haveMount) pr(L"Boot files: cannot find the disk of %ls.\n", w.root.c_str());
    else if (!bootOk) pr(L"Boot files: no %ls partition on disk %d - %ls\n", gpt ? L"EFI system" : L"active", disk, gpt ? L"create a 100 MB FAT32 EFI partition first" : L"mark the boot partition active (diskpart: active) first");
    else pr(L"Boot files: bcdboot %ls\\Windows /s <%ls partition on disk %d> /f %ls (old BCD kept as BCD.snapkit-hwfix.bak)\n", w.root.c_str(), gpt ? L"EFI" : L"active", disk, gpt ? L"UEFI" : L"BIOS");
    // ---- facts the user must know
    pr(L"\nGood to know:\n");
    pr(L"  - The Windows version and 32/64-bit stay as they are (%ls): a restore never changes them.\n", w.name().c_str());
    pr(L"  - Licence: an OEM licence of the old PC may not move to the new PC - Windows may ask to be activated again.\n");
    bool noNvme = !fileExists(drvDir + L"\\stornvme.sys"), noUsb3 = !fileExists(drvDir + L"\\USBXHCI.SYS");
    if (noNvme) pr(L"  - This Windows has no built-in NVMe driver (Windows 7 / 8): if the new PC starts from an NVMe SSD, %ls.\n", g_opt.drivers.empty() ? L"give the NVMe driver folder with --drivers <folder>" : L"make sure the driver folder has the NVMe driver");
    if (noUsb3) pr(L"  - No built-in USB 3 driver (Windows 7): a PC with only USB 3 ports may have no keyboard/mouse - %ls.\n", g_opt.drivers.empty() ? L"give the USB 3 (xHCI) driver folder with --drivers <folder>" : L"make sure the driver folder has the USB 3 driver");
    pr(L"  - Intel RST / VMD RAID PCs: give the vendor's storage driver, or set the disk mode to AHCI in the BIOS.\n");
    if (gpt && w.bits == 32) pr(L"  - WARNING: 32-bit Windows cannot start from a GPT (UEFI) disk on normal PCs - use an MBR disk with BIOS/CSM boot.\n");
    if (gpt && w.buildNo && w.buildNo < 9200) pr(L"  - Windows 7 on a UEFI PC needs CSM / legacy video support switched on in the firmware.\n");
    pr(L"  - Other device drivers (graphics, network, sound) are found by Windows after the first start or from the PC maker's site.\n\n");
    if (dry) {
        pr(L"DRY RUN: %d driver(s) to switch on%ls%ls, nothing was written.\n", toChange, mdSet ? L", drive letter to fix" : L"", infs ? L", drivers to add" : L"");
        return bootOk ? 0 : 45;
    }
    if (!yes) {
        pr(L"Apply these changes to %ls? (Y/N): ", w.root.c_str());
        char b[16] = {0}; DWORD n = 0; ReadFile(GetStdHandle(STD_INPUT_HANDLE), b, sizeof(b) - 1, &n, nullptr);
        if (b[0] != 'Y' && b[0] != 'y') { pr(L"\nCancelled - nothing was changed.\n"); return 1; }
    }
    fr.r.close();                                          // the hive file must not be open when Windows loads it
    DWORD t0 = GetTickCount(); int rc = 0;
    // ---- 1. back up the hive (only the state before the FIRST hwfix is kept)
    if (!fileExists(bak)) {
        bool ok = hwCopyIf(hive, bak);
        for (const wchar_t* lg : {L".LOG1", L".LOG2"}) hwCopyIf(hive + lg, bak + lg);
        if (!ok) { epr(L"ERROR: cannot back up the SYSTEM hive (code %lu) - nothing was changed.\n", GetLastError()); return 42; }
        pr(L"Backup: %ls\n", bak.c_str());
    } else pr(L"Backup: kept the earlier one (%ls)\n", bak.c_str());
    // ---- 2. load the hive and switch the drivers on in every control set
    clPrivileges();
    const wchar_t* MP = L"SnapKitHwSys";
    RegUnLoadKeyW(HKEY_LOCAL_MACHINE, MP);                 // left over from an interrupted run
    LONG le = RegLoadKeyW(HKEY_LOCAL_MACHINE, MP, hive.c_str());
    if (le != ERROR_SUCCESS) { epr(L"ERROR: cannot load the SYSTEM hive (code %ld) - run as Administrator; is the drive read-only or BitLocker-locked?\n", le); return 42; }
    HwApiReg ar; ar.base = MP;
    int changed = 0, setsTouched = 0; bool fail = false;
    std::vector<std::wstring> asets; for (auto& k : ar.keys(L"")) if (_wcsnicmp(k.c_str(), L"ControlSet", 10) == 0) asets.push_back(k);
    for (auto& s : asets) {
        int before = changed;
        for (auto& d : HW_DRIVERS) {
            std::wstring k = s + L"\\Services\\" + d.name;
            if (!ar.has(k) || !fileExists(drvDir + L"\\" + hwFileOfService(ar, k, d.name))) continue;
            HKEY hk; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ar.full(k).c_str(), 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) { fail = true; continue; }
            DWORD st = 99, sz = 4, t = 0; bool hasSt = RegQueryValueExW(hk, L"Start", nullptr, &t, (BYTE*)&st, &sz) == ERROR_SUCCESS;
            if (!hasSt || st != 0) { DWORD z = 0; if (RegSetValueExW(hk, L"Start", 0, REG_DWORD, (const BYTE*)&z, 4) == ERROR_SUCCESS) ++changed; else fail = true; }
            HKEY ok2; if (RegOpenKeyExW(hk, L"StartOverride", 0, KEY_READ | KEY_WOW64_64KEY, &ok2) == ERROR_SUCCESS) {
                RegCloseKey(ok2); RegDeleteTreeW(hk, L"StartOverride"); RegDeleteKeyW(hk, L"StartOverride");
                if (RegOpenKeyExW(hk, L"StartOverride", 0, KEY_READ | KEY_WOW64_64KEY, &ok2) == ERROR_SUCCESS) { RegCloseKey(ok2); fail = true; } else ++changed;
            }
            RegCloseKey(hk);
        }
        if (changed > before) ++setsTouched;
    }
    pr(L"Drivers switched on: %d change(s) in %d of %zu control set(s).\n", changed, setsTouched, asets.size());
    if (haveMount) {
        HKEY mk;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, ar.full(L"MountedDevices").c_str(), 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &mk, nullptr) == ERROR_SUCCESS) {
            std::vector<uint8_t> o2; DWORD t3; bool had = ar.raw(L"MountedDevices", dosName, t3, o2);
            for (auto& n : ar.vals(L"MountedDevices")) {
                if (_wcsicmp(n.c_str(), dosName.c_str()) == 0) continue;
                std::vector<uint8_t> x; DWORD t2;
                if (g_opt.clearMounts || (n.rfind(L"\\DosDevices\\", 0) == 0 && ar.raw(L"MountedDevices", n, t2, x) && x == want)) RegDeleteValueW(mk, n.c_str());
            }
            if (!had || o2 != want) {
                if (RegSetValueExW(mk, dosName.c_str(), 0, REG_BINARY, want.data(), (DWORD)want.size()) == ERROR_SUCCESS) pr(L"MountedDevices: %ls now points to this partition.\n", dosName.c_str());
                else fail = true;
            } else pr(L"MountedDevices: %ls already correct.\n", dosName.c_str());
            RegCloseKey(mk);
        } else fail = true;
    }
    LONG ue = RegUnLoadKeyW(HKEY_LOCAL_MACHINE, MP);
    for (int i = 0; ue != ERROR_SUCCESS && i < 10; ++i) { Sleep(500); ue = RegUnLoadKeyW(HKEY_LOCAL_MACHINE, MP); }
    if (ue != ERROR_SUCCESS || fail) { epr(L"ERROR: the SYSTEM hive could not be fully changed / saved (code %ld) - 'snapkit hwfix %ls --undo' puts the backup back.\n", ue, w.root.c_str()); rc = 42; }
    // ---- 3. drivers from the user's folder (DISM, after the hive is unloaded)
    if (infs && !rc) {
        std::wstring scratch = w.root + L"\\SnapKitDismScratch"; CreateDirectoryW(scratch.c_str(), nullptr);
        std::wstring cmd = clSysExe(L"dism.exe") + L" /English /Image:" + w.root + L"\\ /Add-Driver /Driver:\"" + g_opt.drivers + L"\" /Recurse /ScratchDir:\"" + scratch + L"\"";
        std::wstring o; pr(L"> dism /Image:%ls\\ /Add-Driver /Driver:\"%ls\" /Recurse ...\n", w.root.c_str(), g_opt.drivers.c_str());
        int d = clRun(cmd, o);
        RemoveDirectoryW(scratch.c_str());
        // keep the useful part of DISM's output
        size_t p = o.find(L"Searching"); pr(L"%ls\n", (p == std::wstring::npos ? o : o.substr(p)).c_str());
        if (d != 0) { epr(L"ERROR: DISM could not add the drivers (exit %d) - check that they are for %ls.\n", d, w.name().c_str()); rc = 44; }
        else pr(L"Drivers added with DISM.\n");
    }
    // ---- 4. boot files
    if (!bootOk) { epr(L"ERROR: boot files not rebuilt: no %ls partition on disk %d.\n", gpt ? L"EFI system" : L"active", disk); if (!rc) rc = 45; }
    else {
        bool as = false; std::wstring sl = clMountTemp(sysVol, as);
        if (sl.empty()) { epr(L"ERROR: cannot reach the %ls partition.\n", gpt ? L"EFI" : L"active"); if (!rc) rc = 45; }
        else {
            std::wstring bcd = sl + (gpt ? L"\\EFI\\Microsoft\\Boot\\BCD" : L"\\Boot\\BCD");
            if (fileExists(bcd)) {
                SetFileAttributesW(bcd.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (!fileExists(bcd + L".snapkit-hwfix.bak")) MoveFileExW(bcd.c_str(), (bcd + L".snapkit-hwfix.bak").c_str(), MOVEFILE_REPLACE_EXISTING);
                else clClearFile(bcd);
            }
            for (const wchar_t* f : {L".LOG", L".LOG1", L".LOG2"}) clClearFile(bcd + f);
            std::wstring bb = clSysExe(L"bcdboot.exe") + L" " + win + L" /s " + sl, o; int b = -1;
            for (const wchar_t* extra : {gpt ? L" /f UEFI /addlast" : L" /f BIOS", gpt ? L" /f UEFI" : L"", L""}) {
                b = clRun(bb + extra, o);
                pr(L"> bcdboot %ls /s %ls%ls -> %d %ls\n", win.c_str(), sl.c_str(), extra, b, o.c_str());
                if (b == 0) break;
            }
            if (b != 0) { epr(L"ERROR: bcdboot failed - drivers are switched on, but the boot files are not rebuilt.\n"); if (!rc) rc = 45; }
            if (as) DeleteVolumeMountPointW((sl + L"\\").c_str());
        }
    }
    pr(L"%ls in %lu s. Undo with: snapkit hwfix %ls --undo   %ls\n", rc ? L"hwfix finished with a problem" : L"hwfix finished - move the disk to the new PC (or restart) and start Windows",
       (GetTickCount() - t0) / 1000, w.root.c_str(), SK_CREDIT);
    return rc;
}
// ---------------------------------------------------------------- 0.6 feature 4: Data shift wizard, no driver
// snapkit datashift <source> [--user old=new ...] [--to <X:|folder>] [--no-appdata] [--replace-appdata] [--report <file>]
//                            [--dryrun] [--yes] | --list-apps [--tsv] | --winget [--dryrun] [--yes]
// <source> = a snapshot (# or number, or an image file) or an OLD Windows drive / folder (E:, D:\old-pc, C:\Windows.old).
// Moves USER DATA to a new Windows 10/11: profile folders (Desktop, Documents, Downloads, Pictures, Music, Videos,
// Favorites, Contacts, Links, Saved Games, also when the old Windows had them moved inside the profile, e.g. OneDrive),
// app data (Chrome / Edge / Firefox / Thunderbird profiles, Outlook .pst + signatures + stationery + .nk2, Office templates)
// and Tally data folders (tally.ini Data= path or the default Data folders), old user -> new user.
// Rules: an existing file is NEVER overwritten. Same file (size + time) = already there; newer file on the new Windows =
// kept (skipped, reported); older or different file on the new Windows = the old one is saved next to it as
// "name (old PC).ext" (reported). Browser / mail profiles and Tally companies are copied as a whole (mixing files of two
// profiles would break them): if the app is already used on the new Windows, the old profile goes to
// <new profile>\SnapKit Data Shift\<app> (or, with --replace-appdata, the new one is renamed *.before-datashift first).
// --list-apps: programs of the old Windows from its offline SOFTWARE hive (64-bit + 32-bit Uninstall keys) and each
// user's NTUSER.DAT, with the winget id of free apps SnapKit knows. --winget: installs those free apps with winget
// (Windows 10 1809+ / 11; on Windows 7 / 8 / older Windows 10 without winget only the list is shown).
// Windows itself and installed programs do NOT move: the new Windows keeps its own version and 32/64-bit.
// exit: 0 ok, 1 cancelled / usage, 50 source not found / no Windows user data in it, 51 source is the running Windows or the
//       same as the target, 52 no user to copy to (new user has no profile yet), 53 some files could not be copied,
//       54 some winget installs failed, 55 snapshot cannot be opened, 56 not enough free space, 57 --user: old user not
//       in the source, 58 no SOFTWARE hive in the source (software list)
#if SKF_DATASHIFT
static const uint64_t DS_2S = 20000000ull;    // 2 s in FILETIME units (FAT time resolution)
static std::wstring dsLong(const std::wstring& p) {   // \\?\ form so deep browser / Outlook paths work past MAX_PATH
    if (p.rfind(L"\\\\?\\", 0) == 0) return p;
    if (p.rfind(L"\\\\", 0) == 0) return L"\\\\?\\UNC\\" + p.substr(2);
    if (p.size() >= 2 && p[1] == L':') return L"\\\\?\\" + p;
    return p;
}
static std::wstring dsJoin(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    return (a.back() == L'\\' ? a : a + L"\\") + b;
}
static bool dsIsDir(const std::wstring& abs) { DWORD a = GetFileAttributesW(dsLong(abs).c_str()); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
// sec fix 8 (H7 + M4): every folder / file data shift writes is below the current safe target g_dsSd (the new user's
// profile, or the target Windows drive for Tally data) and goes through SkSafeDir: no junction / link in the way (the new
// user may have planted one in their own profile), final path re-checked, names checked.
static SkSafeDir* g_dsSd = nullptr;
static bool dsRel(const SkSafeDir& sd, const std::wstring& abs, std::wstring& rel) {
    const std::wstring& r = sd.root;
    if (skNoCaseEq(abs, r)) { rel.clear(); return true; }
    size_t n = r.back() == L'\\' ? r.size() : r.size() + 1;
    if (abs.size() <= n || !skNoCaseEq(abs.substr(0, r.size()), r) || (r.back() != L'\\' && abs[r.size()] != L'\\')) return false;
    rel = abs.substr(n); return true;
}
static bool dsMkdirs(const std::wstring& abs) {
    std::wstring rel;
    if (!g_dsSd || !dsRel(*g_dsSd, abs, rel)) return false;
    return g_dsSd->mkdirs(rel);
}
static bool dsSrcRelOk(const std::wstring& rel) {   // a source path (from the old Windows' registry) never climbs with ".."
    size_t i = 0;
    while (i <= rel.size()) { size_t j = rel.find_first_of(L"\\/", i); if (j == std::wstring::npos) j = rel.size(); if (rel.compare(i, j - i, L"..") == 0 && j - i == 2) return false; i = j + 1; }
    return true;
}
static bool dsDirEmpty(const std::wstring& abs) {
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(dsLong(abs + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool empty = true;
    do { std::wstring n = fd.cFileName; if (n != L"." && n != L"..") { empty = false; break; } } while (FindNextFileW(h, &fd));
    FindClose(h); return empty;
}

// ---- source: an old Windows drive / folder, or a snapshot read with the built-in NTFS reader (nothing mounted)
struct DsEnt { std::wstring name; bool dir = false, reparse = false, unsafe = false; uint64_t size = 0, mtime = 0, ctime = 0; DWORD attr = 0; uint64_t rec = 0; };
struct DsSrc {
    std::wstring title; bool snapshot = false;
    virtual ~DsSrc() {}
    virtual bool stat(const std::wstring& rel, DsEnt& e) = 0;
    virtual bool list(const std::wstring& rel, std::vector<DsEnt>& out) = 0;
    virtual bool read(const std::wstring& rel, const DsEnt& e, const std::function<bool(const uint8_t*, size_t)>& sink, std::wstring& err) = 0;
    bool isDir(const std::wstring& rel) { DsEnt e; return stat(rel, e) && e.dir && !e.reparse; }
    bool isFile(const std::wstring& rel) { DsEnt e; return stat(rel, e) && !e.dir; }
    // copy one file (or its first maxBytes) to a temp file, for the hive reader
    bool toTemp(const std::wstring& rel, std::wstring& tmp, size_t maxBytes = 0) {
        DsEnt e; if (!stat(rel, e) || e.dir) return false;
        wchar_t d[MAX_PATH], f[MAX_PATH]; GetTempPathW(MAX_PATH, d); if (!GetTempFileNameW(d, L"skd", 0, f)) return false;
        tmp = f;
        HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        size_t got = 0; std::wstring err;
        bool ok = read(rel, e, [&](const uint8_t* p, size_t n) {
            if (!n) return true;
            size_t take = maxBytes && got + n > maxBytes ? maxBytes - got : n;
            if (take && !writeAll(h, p, (DWORD)take)) return false;
            got += take; return !(maxBytes && got >= maxBytes);
        }, err);
        CloseHandle(h);
        if (!ok && !(maxBytes && got >= maxBytes)) { DeleteFileW(f); return false; }
        return true;
    }
};
struct DsFolderSrc : DsSrc {
    std::wstring root;   // "E:" or "D:\old-pc" (no trailing backslash)
    std::wstring abs(const std::wstring& rel) { return rel.empty() ? root + L"\\" : root + L"\\" + rel; }
    bool stat(const std::wstring& rel, DsEnt& e) override {
        if (!dsSrcRelOk(rel)) return false;
        WIN32_FILE_ATTRIBUTE_DATA a; if (!GetFileAttributesExW(dsLong(abs(rel)).c_str(), GetFileExInfoStandard, &a)) return false;
        size_t p = rel.find_last_of(L'\\'); e.name = p == std::wstring::npos ? rel : rel.substr(p + 1);
        e.attr = a.dwFileAttributes; e.dir = (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.reparse = !rel.empty() && (a.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        e.size = e.dir ? 0 : ((uint64_t)a.nFileSizeHigh << 32 | a.nFileSizeLow);
        e.mtime = (uint64_t)a.ftLastWriteTime.dwHighDateTime << 32 | a.ftLastWriteTime.dwLowDateTime;
        e.ctime = (uint64_t)a.ftCreationTime.dwHighDateTime << 32 | a.ftCreationTime.dwLowDateTime;
        return true;
    }
    bool list(const std::wstring& rel, std::vector<DsEnt>& out) override {
        if (!dsSrcRelOk(rel)) return false;
        WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(dsLong(dsJoin(abs(rel), L"*")).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return false;
        do {
            std::wstring n = fd.cFileName; if (n == L"." || n == L"..") continue;
            DsEnt e; e.name = n; e.unsafe = !skSafeNameW(n); e.attr = fd.dwFileAttributes; e.dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            e.reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            e.size = e.dir ? 0 : ((uint64_t)fd.nFileSizeHigh << 32 | fd.nFileSizeLow);
            e.mtime = (uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32 | fd.ftLastWriteTime.dwLowDateTime;
            e.ctime = (uint64_t)fd.ftCreationTime.dwHighDateTime << 32 | fd.ftCreationTime.dwLowDateTime;
            if (!e.dir) {   // the folder listing can carry an older copy of the times: take them from the file itself
                WIN32_FILE_ATTRIBUTE_DATA a;
                if (GetFileAttributesExW(dsLong(dsJoin(abs(rel), n)).c_str(), GetFileExInfoStandard, &a)) {
                    e.mtime = (uint64_t)a.ftLastWriteTime.dwHighDateTime << 32 | a.ftLastWriteTime.dwLowDateTime;
                    e.ctime = (uint64_t)a.ftCreationTime.dwHighDateTime << 32 | a.ftCreationTime.dwLowDateTime;
                    e.size = (uint64_t)a.nFileSizeHigh << 32 | a.nFileSizeLow;
                }
            }
            out.push_back(e);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        std::sort(out.begin(), out.end(), [](const DsEnt& a, const DsEnt& b) { return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0; });
        return true;
    }
    bool read(const std::wstring& rel, const DsEnt&, const std::function<bool(const uint8_t*, size_t)>& sink, std::wstring& err) override {
        if (!dsSrcRelOk(rel)) { err = L"'..' in the path"; return false; }
        HANDLE h = CreateFileW(dsLong(abs(rel)).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                               FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE) { err = L"cannot open (error " + std::to_wstring(GetLastError()) + L")"; return false; }
        std::vector<uint8_t> b(1 << 20); DWORD n = 0; bool ok = true;
        while (true) {
            if (!ReadFile(h, b.data(), (DWORD)b.size(), &n, nullptr)) { err = L"read error " + std::to_wstring(GetLastError()); ok = false; break; }
            if (!n) break;
            if (!sink(b.data(), n)) { ok = false; err = L"write failed"; break; }
        }
        CloseHandle(h); return ok;
    }
};
struct DsSnapSrc : DsSrc {
    std::unique_ptr<ImageReader> ir{new ImageReader()}; skntfs::Volume v;
    bool find(const std::wstring& rel, uint64_t& rec) { std::string err; return v.lookup(u16of(rel), rec, err); }
    bool stat(const std::wstring& rel, DsEnt& e) override {
        uint64_t rec; if (!find(rel, rec)) return false;
        skntfs::Entry x; if (!v.info(rec, x)) return false;
        size_t p = rel.find_last_of(L'\\'); e.name = p == std::wstring::npos ? rel : rel.substr(p + 1);
        e.dir = x.dir; e.reparse = !rel.empty() && x.reparse; e.size = x.size; e.mtime = e.ctime = x.mtime; e.rec = rec; e.attr = 0;
        return true;
    }
    bool list(const std::wstring& rel, std::vector<DsEnt>& out) override {
        uint64_t rec; if (!find(rel, rec)) return false;
        for (auto& c : v.children(rec)) {
            DsEnt e; e.name = wof(c.name); e.unsafe = c.unsafe; e.dir = c.dir; e.reparse = c.reparse; e.size = c.size; e.mtime = e.ctime = c.mtime; e.rec = c.rec;
            if (e.name == L"." || e.name == L"..") continue;
            out.push_back(e);
        }
        std::sort(out.begin(), out.end(), [](const DsEnt& a, const DsEnt& b) { return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0; });
        return true;
    }
    bool read(const std::wstring& rel, const DsEnt& e, const std::function<bool(const uint8_t*, size_t)>& sink, std::wstring& err) override {
        uint64_t rec = e.rec; if (!rec && !find(rel, rec)) { err = L"not found"; return false; }
        std::string e8; bool ok = v.readFile(rec, sink, e8);
        if (!ok) err = fromUtf8(e8);
        return ok;
    }
};

// ---- copy engine (dry run = same walk, nothing written)
struct DsStats { uint64_t files = 0, bytes = 0, same = 0, newer = 0, renamed = 0, failed = 0, dirs = 0, links = 0, side = 0, refused = 0; };
struct DsCtx {
    DsSrc* src = nullptr; bool dry = true; DsStats st;
    std::vector<std::wstring> detail;          // one line per kept / renamed / failed item (report file)
    bool appUnit = false;                      // browser / mail profile: caches and lock files left out
};
static void dsNote(DsCtx& c, const std::wstring& s) { c.detail.push_back(s); }
static bool dsSkipName(const DsCtx& c, const DsEnt& e) {
    static const wchar_t* CACHE[] = { L"Cache", L"Code Cache", L"GPUCache", L"CacheStorage", L"ScriptCache", L"DawnCache", L"DawnGraphiteCache",
        L"DawnWebGPUCache", L"GrShaderCache", L"GraphiteDawnCache", L"ShaderCache", L"Crashpad", L"component_crx_cache", L"optimization_guide_model_store",
        L"cache2", L"startupCache", L"thumbnails", L"Crash Reports", L"minidumps" };
    static const wchar_t* LOCKS[] = { L"lockfile", L"SingletonLock", L"SingletonCookie", L"SingletonSocket", L"parent.lock", L"lock", L".parentlock" };
    if (!c.appUnit) return false;
    if (e.dir) { for (auto n : CACHE) if (_wcsicmp(e.name.c_str(), n) == 0) return true; return false; }
    for (auto n : LOCKS) if (_wcsicmp(e.name.c_str(), n) == 0) return true;
    return false;
}
static std::wstring dsAltCandidate(const std::wstring& dst, int i) {   // "a\b\name.ext" -> "a\b\name (old PC).ext", then (old PC 2) ...
    size_t sl = dst.find_last_of(L'\\'), dot = dst.find_last_of(L'.');
    if (dot == std::wstring::npos || (sl != std::wstring::npos && dot < sl) || dot == sl + 1) dot = dst.size();
    return dst.substr(0, dot) + (i == 1 ? L" (old PC)" : L" (old PC " + std::to_wstring(i) + L")") + dst.substr(dot);
}
static bool dsWriteFile(DsCtx& c, const std::wstring& rel, const DsEnt& e, const std::wstring& dst) {
    std::wstring tr;
    if (!g_dsSd || !dsRel(*g_dsSd, dst, tr)) { ++c.st.refused; dsNote(c, L"REFUSED  " + skShowName(dst) + L"  (outside the target folder)"); return false; }
    HANDLE h = g_dsSd->create(tr, false);
    if (h == INVALID_HANDLE_VALUE) {
        if (g_dsSd->refused) { ++c.st.refused; dsNote(c, L"REFUSED  " + skShowName(dst) + L"  (" + g_dsSd->why + L")"); }
        else { ++c.st.failed; dsNote(c, L"FAILED   " + dst + L"  (cannot create: " + g_dsSd->why + L")"); }
        return false;
    }
    std::wstring err; uint64_t n = 0;
    bool ok = c.src->read(rel, e, [&](const uint8_t* p, size_t len) { n += len; return len == 0 || writeAll(h, p, (DWORD)len); }, err);
    if (ok) {
        FILETIME m, cr; m.dwLowDateTime = (DWORD)e.mtime; m.dwHighDateTime = (DWORD)(e.mtime >> 32);
        cr.dwLowDateTime = (DWORD)e.ctime; cr.dwHighDateTime = (DWORD)(e.ctime >> 32);
        SetFileTime(h, e.ctime ? &cr : nullptr, nullptr, e.mtime ? &m : nullptr);
    }
    DWORD keep = e.attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE);
    if (ok && keep) { FILE_BASIC_INFO bi{}; bi.FileAttributes = keep; SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof(bi)); }   // by handle, not by path
    if (!ok) skDeleteByHandle(h);
    CloseHandle(h);
    if (!ok) { ++c.st.failed; dsNote(c, L"FAILED   " + rel + L"  (" + err + L")"); return false; }
    c.st.bytes += n; ++c.st.files;
    return true;
}
// one file: never overwrite. 0 copied / would copy, 1 already there, 2 newer kept, 3 saved as "(old PC)", -1 failed
static int dsFile(DsCtx& c, const std::wstring& rel, const DsEnt& e, const std::wstring& dst) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(dsLong(dst).c_str(), GetFileExInfoStandard, &a)) {
        if (c.dry) { ++c.st.files; c.st.bytes += e.size; return 0; }
        return dsWriteFile(c, rel, e, dst) ? 0 : -1;
    }
    bool isDirT = (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    uint64_t ts = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow, tm = ((uint64_t)a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime;
    if (!isDirT) {
        bool sameTime = (tm > e.mtime ? tm - e.mtime : e.mtime - tm) <= DS_2S;
        if (sameTime && ts == e.size) { ++c.st.same; return 1; }
        if (_wcsicmp(e.name.c_str(), L"desktop.ini") == 0 || _wcsicmp(e.name.c_str(), L"thumbs.db") == 0) { ++c.st.same; return 1; }   // folder look: keep the new one
        if (tm > e.mtime + DS_2S) { ++c.st.newer; dsNote(c, L"KEPT     " + dst + L"  (newer on this Windows, old copy not taken)"); return 2; }
    }
    std::wstring alt;                              // first free "(old PC)" name - or that copy is there already (second run)
    for (int i = 1; i < 1000 && alt.empty(); ++i) {
        std::wstring t = dsAltCandidate(dst, i); WIN32_FILE_ATTRIBUTE_DATA b;
        if (!GetFileAttributesExW(dsLong(t).c_str(), GetFileExInfoStandard, &b)) { alt = t; break; }
        uint64_t bs = ((uint64_t)b.nFileSizeHigh << 32) | b.nFileSizeLow, bm = ((uint64_t)b.ftLastWriteTime.dwHighDateTime << 32) | b.ftLastWriteTime.dwLowDateTime;
        if (!(b.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && bs == e.size && (bm > e.mtime ? bm - e.mtime : e.mtime - bm) <= DS_2S) { ++c.st.same; return 1; }
    }
    ++c.st.renamed;
    if (c.dry) { dsNote(c, L"RENAMED  " + dst + L"  -> " + (alt.empty() ? L"?" : alt) + L"  (older / different file on this Windows, both kept)"); c.st.bytes += e.size; return 3; }
    if (alt.empty()) { ++c.st.failed; dsNote(c, L"FAILED   " + dst + L"  (no free name)"); return -1; }
    dsNote(c, L"RENAMED  " + dst + L"  -> " + alt + L"  (older / different file on this Windows, both kept)");
    if (!dsWriteFile(c, rel, e, alt)) return -1;
    c.st.files--;                                  // counted as renamed, not as a plain copy
    return 3;
}
static void dsTree(DsCtx& c, const std::wstring& rel, const std::wstring& dst, int depth, const wchar_t* onlyExt = nullptr) {
    if (depth > 48) return;
    std::vector<DsEnt> items;
    if (!c.src->list(rel, items)) { ++c.st.failed; dsNote(c, L"FAILED   " + rel + L"  (folder cannot be read)"); return; }
    if (!c.dry) {
        bool had = dsIsDir(dst);
        if (!dsMkdirs(dst)) {
            if (g_dsSd && g_dsSd->refused) { ++c.st.refused; dsNote(c, L"REFUSED  " + skShowName(dst) + L"  (" + g_dsSd->why + L")"); }
            else { ++c.st.failed; dsNote(c, L"FAILED   " + dst + L"  (folder cannot be created" + (g_dsSd ? L": " + g_dsSd->why : std::wstring()) + L")"); }
            return;
        }
        if (!had) ++c.st.dirs;
    }
    for (auto& e : items) {
        if (e.unsafe) { ++c.st.refused; dsNote(c, L"REFUSED  " + rel + L"\\" + skShowName(e.name) + L"  (unsafe name in the source - not copied)"); continue; }
        if (dsSkipName(c, e)) continue;
        std::wstring r = dsJoin(rel, e.name), d = dsJoin(dst, e.name);
        if (e.reparse) { ++c.st.links; continue; }   // junctions like "My Music" inside Documents: the real folder is copied on its own
        if (e.dir) { if (!onlyExt) dsTree(c, r, d, depth + 1); continue; }
        if (onlyExt) { size_t L = wcslen(onlyExt); if (e.name.size() <= L || _wcsicmp(e.name.c_str() + e.name.size() - L, onlyExt) != 0) continue; }
        dsFile(c, r, e, d);
    }
}
static uint64_t dsCount(DsSrc& s, const std::wstring& rel, const wchar_t* ext, int depth = 0) {   // number of files with that extension
    std::vector<DsEnt> v; uint64_t n = 0; if (depth > 8 || !s.list(rel, v)) return 0;
    for (auto& e : v) {
        if (e.reparse) continue;
        if (e.dir) n += dsCount(s, dsJoin(rel, e.name), ext, depth + 1);
        else { size_t L = wcslen(ext); if (e.name.size() > L && _wcsicmp(e.name.c_str() + e.name.size() - L, ext) == 0) ++n; }
    }
    return n;
}

// ---- what is moved
struct DsFolder { const wchar_t* name; const wchar_t* shellValue; };
static const DsFolder DS_FOLDERS[] = {
    {L"Desktop", L"Desktop"}, {L"Documents", L"Personal"}, {L"Downloads", L"{374DE290-123F-4565-9164-39C4925E467B}"}, {L"Pictures", L"My Pictures"},
    {L"Music", L"My Music"}, {L"Videos", L"My Video"}, {L"Favorites", L"Favorites"}, {L"Contacts", nullptr}, {L"Links", nullptr}, {L"Saved Games", nullptr},
};
struct DsAppDef { const wchar_t* name; const wchar_t* rel; int mode; const wchar_t* ext; };   // mode 0 whole profile, 1 merge files, 2 only *.ext in that folder
static const DsAppDef DS_APPS[] = {
    {L"Google Chrome", L"AppData\\Local\\Google\\Chrome\\User Data", 0, nullptr},
    {L"Microsoft Edge", L"AppData\\Local\\Microsoft\\Edge\\User Data", 0, nullptr},
    {L"Mozilla Firefox", L"AppData\\Roaming\\Mozilla\\Firefox", 0, nullptr},
    {L"Mozilla Thunderbird", L"AppData\\Roaming\\Thunderbird", 0, nullptr},
    {L"Outlook data files (.pst)", L"AppData\\Local\\Microsoft\\Outlook", 2, L".pst"},
    {L"Outlook auto-complete (.nk2)", L"AppData\\Roaming\\Microsoft\\Outlook", 2, L".nk2"},
    {L"Outlook signatures", L"AppData\\Roaming\\Microsoft\\Signatures", 1, nullptr},
    {L"Outlook stationery", L"AppData\\Roaming\\Microsoft\\Stationery", 1, nullptr},
    {L"Office templates", L"AppData\\Roaming\\Microsoft\\Templates", 1, nullptr},
};
struct DsUser { std::wstring name, rel; std::wstring newName, newProfile; };

// winget ids of free apps (checked against github.com/microsoft/winget-pkgs, 2026-12-15). Match: the program name starts
// with the pattern and then ends, or goes on with a version / "(...)" / " - ...".  {bits} = 64-bit or 32-bit by the new Windows.
struct DsWing { const wchar_t* pat; const wchar_t* id; };
static const DsWing DS_WINGET[] = {
    {L"google chrome", L"Google.Chrome"}, {L"mozilla firefox", L"Mozilla.Firefox"}, {L"mozilla thunderbird", L"Mozilla.Thunderbird"},
    {L"7-zip", L"7zip.7zip"}, {L"vlc media player", L"VideoLAN.VLC"}, {L"notepad++", L"Notepad++.Notepad++"},
    {L"adobe acrobat reader dc", L"Adobe.Acrobat.Reader.{bits}"}, {L"adobe acrobat reader", L"Adobe.Acrobat.Reader.{bits}"}, {L"adobe reader", L"Adobe.Acrobat.Reader.{bits}"},
    {L"zoom", L"Zoom.Zoom"}, {L"zoom workplace", L"Zoom.Zoom"}, {L"anydesk", L"AnyDesk.AnyDesk"}, {L"teamviewer", L"TeamViewer.TeamViewer"},
    {L"foxit pdf reader", L"Foxit.FoxitReader"}, {L"foxit reader", L"Foxit.FoxitReader"}, {L"git", L"Git.Git"},
    {L"microsoft visual studio code", L"Microsoft.VisualStudioCode"}, {L"telegram desktop", L"Telegram.TelegramDesktop"}, {L"brave", L"Brave.Brave"},
    {L"opera stable", L"Opera.Opera"}, {L"audacity", L"Audacity.Audacity"}, {L"putty", L"PuTTY.PuTTY"}, {L"putty release", L"PuTTY.PuTTY"},
    {L"libreoffice", L"TheDocumentFoundation.LibreOffice"}, {L"winscp", L"WinSCP.WinSCP"}, {L"paint.net", L"dotPDN.PaintDotNet"},
    {L"everything", L"voidtools.Everything"}, {L"steam", L"Valve.Steam"}, {L"spotify", L"Spotify.Spotify"}, {L"dropbox", L"Dropbox.Dropbox"},
    {L"google drive", L"Google.GoogleDrive"}, {L"obs studio", L"OBSProject.OBSStudio"}, {L"gimp", L"GIMP.GIMP"},
    {L"k-lite codec pack", L"CodecGuide.K-LiteCodecPack.Standard"}, {L"sharex", L"ShareX.ShareX"}, {L"greenshot", L"Greenshot.Greenshot"},
    {L"sumatrapdf", L"SumatraPDF.SumatraPDF"}, {L"irfanview", L"IrfanSkiljan.IrfanView"}, {L"cpuid cpu-z", L"CPUID.CPU-Z"},
};
static std::wstring dsWingetId(const std::wstring& name, int newBits) {
    std::wstring l = lower(trim(name));
    std::wstring best; size_t bestLen = 0;
    for (auto& w : DS_WINGET) {
        size_t n = wcslen(w.pat);
        if (l.compare(0, n, w.pat) != 0 || n < bestLen) continue;
        std::wstring rest = l.substr(n);
        bool ok = rest.empty() || rest[0] == L'(' || rest.rfind(L" (", 0) == 0 || rest.rfind(L" - ", 0) == 0 || rest.rfind(L" v", 0) == 0 ||
                  (rest.size() >= 2 && rest[0] == L' ' && iswdigit(rest[1]));
        if (ok) { best = w.id; bestLen = n; }
    }
    size_t p = best.find(L"{bits}");
    if (p != std::wstring::npos) best.replace(p, 6, newBits == 32 ? L"32-bit" : L"64-bit");
    return best;
}
struct DsProg { std::wstring name, ver, pub, arch, wid; bool installedNow = false; };
static void dsUninstall(HwReg& r, const std::wstring& key, const wchar_t* arch, std::vector<DsProg>& out, std::set<std::wstring>& seen, int newBits) {
    for (auto& k : r.keys(key)) {
        std::wstring b = key + L"\\" + k, name = trim(r.str(b, L"DisplayName"));
        if (name.empty()) continue;
        DWORD sc = 0; if (r.dword(b, L"SystemComponent", sc) && sc == 1) continue;
        if (!r.str(b, L"ParentKeyName").empty()) continue;
        std::wstring rt = lower(r.str(b, L"ReleaseType")), ln = lower(name);
        if (rt.find(L"update") != std::wstring::npos || rt.find(L"hotfix") != std::wstring::npos) continue;
        if (ln.rfind(L"security update", 0) == 0 || ln.rfind(L"update for", 0) == 0 || ln.rfind(L"hotfix for", 0) == 0 || ln.find(L"(kb") != std::wstring::npos) continue;
        if (!seen.insert(ln).second) continue;
        DsProg p; p.name = name; p.ver = trim(r.str(b, L"DisplayVersion")); p.pub = trim(r.str(b, L"Publisher")); p.arch = arch; p.wid = dsWingetId(name, newBits);
        out.push_back(p);
    }
}
static const wchar_t* DS_UNINST = L"Microsoft\\Windows\\CurrentVersion\\Uninstall";
// programs of the running Windows (to mark what is installed already) - live registry, both views + current user
static std::set<std::wstring> dsLiveWingetIds(int bits) {
    std::set<std::wstring> ids; std::vector<DsProg> v; std::set<std::wstring> seen;
    HwApiReg a; a.base = L"SOFTWARE";
    dsUninstall(a, DS_UNINST, L"", v, seen, bits);
    dsUninstall(a, std::wstring(L"WOW6432Node\\") + DS_UNINST, L"", v, seen, bits);
    HKEY k; std::wstring cu = std::wstring(L"Software\\") + DS_UNINST;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, cu.c_str(), 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t nm[256];
        for (DWORD i = 0;; ++i) {
            DWORD l = 256; if (RegEnumKeyExW(k, i, nm, &l, nullptr, nullptr, nullptr, nullptr)) break;
            HKEY s; if (RegOpenKeyExW(k, nm, 0, KEY_READ, &s)) continue;
            wchar_t dn[512] = {0}; DWORD sz = sizeof(dn) - 2, t = 0;
            if (RegQueryValueExW(s, L"DisplayName", nullptr, &t, (LPBYTE)dn, &sz) == ERROR_SUCCESS) { DsProg p; p.wid = dsWingetId(dn, bits); if (!p.wid.empty()) ids.insert(p.wid); }
            RegCloseKey(s);
        }
        RegCloseKey(k);
    }
    for (auto& p : v) if (!p.wid.empty()) ids.insert(p.wid);
    return ids;
}

// ---- source / target helpers
static bool dsOpenHive(DsSrc& s, const std::wstring& rel, HwFileReg& r, std::wstring& tmp) {
    if (!s.isFile(rel)) return false;
    if (!s.snapshot) return r.r.open(((DsFolderSrc&)s).abs(rel));
    return s.toTemp(rel, tmp) && r.r.open(tmp);
}
static std::wstring dsOldWindows(DsSrc& s, std::wstring& sysLetter, int& bits) {   // "Windows 7 Professional Service Pack 1 (build 7601) 64-bit"
    HwWin w; w.root = L"";
    std::wstring tmp; HwFileReg sw;
    if (dsOpenHive(s, L"Windows\\System32\\config\\SOFTWARE", sw, tmp)) {
        const std::wstring cv = L"Microsoft\\Windows NT\\CurrentVersion";
        w.product = sw.str(cv, L"ProductName"); w.build = sw.str(cv, L"CurrentBuildNumber"); if (w.build.empty()) w.build = sw.str(cv, L"CurrentBuild");
        w.csd = sw.str(cv, L"CSDVersion"); w.buildNo = _wtoi(w.build.c_str());
        std::wstring sr = sw.str(cv, L"SystemRoot"); if (sr.size() >= 2 && sr[1] == L':') sysLetter = normLetter(sr);
    }
    sw.r.close(); if (!tmp.empty()) DeleteFileW(tmp.c_str());
    std::wstring k; int m = 0;
    if (s.toTemp(L"Windows\\System32\\ntoskrnl.exe", k, 4096)) { m = hwPeMachine(k); DeleteFileW(k.c_str()); }
    w.bits = m == 0x8664 ? 64 : m == 0x14c ? 32 : m == 0xAA64 ? 1 : 0;
    if (!w.bits) w.bits = s.isDir(L"Windows\\SysWOW64") ? 64 : (s.isDir(L"Windows") ? 32 : 0);
    bits = w.bits;
    if (w.product.empty() && !w.bits) return L"(no Windows folder - user data only)";
    return w.name();
}
static std::vector<DsUser> dsOldUsers(DsSrc& s, const std::wstring& sysLetter) {
    std::vector<DsUser> out; std::set<std::wstring> seen;
    auto add = [&](const std::wstring& rel) {
        size_t p = rel.find_last_of(L'\\'); std::wstring n = p == std::wstring::npos ? rel : rel.substr(p + 1);
        static const wchar_t* SKIP[] = { L"Public", L"Default", L"Default User", L"All Users", L"defaultuser0", L"defaultuser100000", L"systemprofile", L"LocalService", L"NetworkService" };
        for (auto x : SKIP) if (_wcsicmp(n.c_str(), x) == 0) return;
        if (n.empty() || n[0] == L'.' || !seen.insert(lower(rel)).second || !s.isDir(rel)) return;
        if (!s.isFile(rel + L"\\NTUSER.DAT") && !s.isDir(rel + L"\\Desktop") && !s.isDir(rel + L"\\Documents")) return;
        DsUser u; u.name = n; u.rel = rel; out.push_back(u);
    };
    std::vector<DsEnt> v;
    if (s.list(L"Users", v)) for (auto& e : v) if (e.dir && !e.reparse) add(L"Users\\" + e.name);
    std::wstring tmp; HwFileReg sw;                                  // profiles kept somewhere else (ProfileList)
    if (dsOpenHive(s, L"Windows\\System32\\config\\SOFTWARE", sw, tmp)) {
        std::wstring pl = L"Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
        for (auto& sid : sw.keys(pl)) {
            if (sid.rfind(L"S-1-5-21-", 0) != 0) continue;
            std::wstring ip = sw.str(pl + L"\\" + sid, L"ProfileImagePath");
            if (_wcsnicmp(ip.c_str(), L"%SystemDrive%", 13) == 0) ip = sysLetter + ip.substr(13);
            if (ip.size() > 3 && _wcsnicmp(ip.c_str(), sysLetter.c_str(), 2) == 0 && ip[2] == L'\\') add(ip.substr(3));
        }
    }
    sw.r.close(); if (!tmp.empty()) DeleteFileW(tmp.c_str());
    return out;
}
static std::wstring dsCurrentUser() { wchar_t n[256] = {0}; DWORD l = 256; GetUserNameW(n, &l); return n; }
static std::wstring dsProfileOf(const std::wstring& toRoot, bool running, const std::wstring& user) {
    std::wstring p = toRoot + L"\\Users\\" + user;
    if (dsIsDir(p)) return p;
    if (!running) return L"";
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof(sid), dl = 256; wchar_t dom[256]; SID_NAME_USE use;
    if (LookupAccountNameW(nullptr, user.c_str(), sid, &sl, dom, &dl, &use)) {
        LPWSTR ss = nullptr;
        if (ConvertSidToStringSidW(sid, &ss)) {
            HwApiReg a; a.base = L"SOFTWARE";
            std::wstring ip = a.str(std::wstring(L"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\") + ss, L"ProfileImagePath");
            LocalFree(ss);
            if (!ip.empty()) { wchar_t ex[MAX_PATH] = {0}; ExpandEnvironmentStringsW(ip.c_str(), ex, MAX_PATH); if (dsIsDir(ex)) return ex; }
        }
    }
    if (_wcsicmp(user.c_str(), dsCurrentUser().c_str()) == 0) { wchar_t up[MAX_PATH] = {0}; if (GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH) && dsIsDir(up)) return up; }
    return L"";
}
// where a known folder really was on the old PC: from the old user's NTUSER.DAT (User Shell Folders), inside the profile only
static std::wstring dsShellRel(HwReg* nt, const DsFolder& f, std::wstring& outside) {
    outside.clear();
    if (!nt || !f.shellValue) return f.name;
    std::wstring v = trim(nt->str(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", f.shellValue));
    if (v.empty()) return f.name;
    if (_wcsnicmp(v.c_str(), L"%USERPROFILE%\\", 14) == 0) return v.substr(14);
    if (_wcsicmp(v.c_str(), L"%USERPROFILE%") == 0) return f.name;
    outside = v; return f.name;
}
static std::vector<std::wstring> dsTallyData(DsSrc& s, const std::wstring& sysLetter, std::vector<std::wstring>& notes) {
    static const wchar_t* HOMES[] = { L"TallyPrime", L"Tally.ERP9", L"Tally", L"Program Files\\TallyPrime", L"Program Files\\Tally.ERP9",
        L"Program Files (x86)\\TallyPrime", L"Program Files (x86)\\Tally.ERP9", L"Users\\Public\\TallyPrime", L"Users\\Public\\Tally.ERP9" };
    std::vector<std::wstring> out; std::set<std::wstring> seen;
    auto add = [&](const std::wstring& rel) {
        std::wstring why;
        if (!skSafeRel(rel, &why)) { notes.push_back(L"Tally data folder " + skShowName(rel) + L" refused: unsafe path (" + why + L") - check tally.ini."); return; }   // sec fix 8
        if (s.isDir(rel) && seen.insert(lower(rel)).second) out.push_back(rel);
    };
    for (auto h : HOMES) {
        if (!s.isDir(h)) continue;
        std::wstring ini = std::wstring(h) + L"\\tally.ini", tmp;
        if (s.isFile(ini) && s.toTemp(ini, tmp, 1 << 20)) {
            std::vector<uint8_t> b; readBytes(tmp, b, 1 << 20); DeleteFileW(tmp.c_str());
            std::string t(b.begin(), b.end()); size_t st = 0;
            while (st < t.size()) {
                size_t e = t.find('\n', st); if (e == std::string::npos) e = t.size();
                std::wstring line = trim(fromUtf8(t.substr(st, e - st))); st = e + 1;
                if (_wcsnicmp(line.c_str(), L"Data", 4) != 0) continue;
                std::wstring rest = trim(line.substr(4)); if (rest.empty() || rest[0] != L'=') continue;
                std::wstring p = trim(rest.substr(1)); while (!p.empty() && (p.back() == L'\\' || p.back() == L'"')) p.pop_back(); if (!p.empty() && p[0] == L'"') p.erase(0, 1);
                if (p.empty()) continue;
                if (p.size() >= 2 && p[1] == L':') {
                    if (_wcsnicmp(p.c_str(), sysLetter.c_str(), 2) == 0 && p.size() > 3) add(p.substr(3));
                    else notes.push_back(L"Tally data folder " + p + L" (from " + ini + L") is on another drive - copy it yourself.");
                } else add(std::wstring(h) + L"\\" + p);
            }
        }
        add(std::wstring(h) + L"\\Data");
    }
    return out;
}
// a profile / company SnapKit copied itself has "<folder>.snapkit-datashift" next to it: a second run adds to it instead of saving it aside
static const wchar_t* DS_MARK = L".snapkit-datashift";
static void dsMark(const std::wstring& dir) {
    std::wstring tr; if (!g_dsSd || !dsRel(*g_dsSd, dir + DS_MARK, tr)) return;
    HANDLE h = g_dsSd->create(tr, true, FILE_ATTRIBUTE_HIDDEN);
    if (h != INVALID_HANDLE_VALUE) { const char* t = "Copied here by SnapKit data shift - Developed by Anis Ansari\r\n"; writeAll(h, t, (DWORD)strlen(t)); CloseHandle(h); }
}
static bool dsWriteReport(const std::wstring& path, const std::wstring& text) {
    SkSafeDir sd; size_t sl = path.find_last_of(L"\\/");     // sec fix 8: no link in the report's folder, final path checked
    if (sl == std::wstring::npos || !sd.open(path.substr(0, sl), true)) return false;
    HANDLE h = sd.create(path.substr(sl + 1), true);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::wstring t; for (wchar_t ch : text) { if (ch == L'\n') t += L"\r\n"; else t += ch; }
    std::string u = "\xEF\xBB\xBF" + toUtf8(t); bool ok = writeAll(h, u.data(), (DWORD)u.size());
    CloseHandle(h); return ok;
}
static std::wstring dsWingetExe() {
    wchar_t e[MAX_PATH] = {0};
    if (skHookVar(L"SK_WINGET", e, MAX_PATH)) return _wcsicmp(e, L"none") == 0 ? L"" : std::wstring(e);
    // sec fix 18 (M7): never SearchPath (current folder + PATH of an elevated process): only the user's own App Installer link
    wchar_t la[MAX_PATH] = {0};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH)) { std::wstring p = std::wstring(la) + L"\\Microsoft\\WindowsApps\\winget.exe"; if (fileExists(p)) return p; }
    return L"";
}
static DWORD dsRunWait(const std::wstring& exe, const std::wstring& args) {
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    std::wstring ext = exe.size() > 4 ? lower(exe.substr(exe.size() - 4)) : L"";
    if (ext == L".cmd" || ext == L".bat") cmd = L"cmd.exe /d /c \"" + cmd + L"\"";
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) return 0xFFFFFFFFu;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

static int cmdDatashift(const std::wstring& srcArg, const std::wstring& storeOpt, bool yes) {
    const wchar_t* WHAT =
        L"What moves: files in the user folders and app data (browsers, Outlook, Tally data).\n"
        L"What does NOT move: installed programs (install them again - see the software list: snapkit datashift <source> --list-apps)\n"
        L"and Windows itself: the new Windows keeps its own version and 32/64-bit - a restore or data shift never changes them.\n";
    bool listOnly = g_opt.listApps, winget = g_opt.winget;
    // ---- open the source
    std::unique_ptr<DsSrc> src;
    std::wstring sa = srcArg; while (sa.size() > 3 && (sa.back() == L'\\' || sa.back() == L'/')) sa.pop_back();
    bool numSel = !sa.empty() && (sa[0] == L'#' || std::all_of(sa.begin(), sa.end(), [](wchar_t c) { return iswdigit(c) != 0; }));
    DWORD at = GetFileAttributesW(sa.c_str());
    std::wstring toRoot;
    {
        std::wstring t = g_opt.dsTo;
        if (t.empty()) { wchar_t w[MAX_PATH] = {0}; GetWindowsDirectoryW(w, MAX_PATH); t = std::wstring(w, 2); }
        wchar_t full[MAX_PATH * 2] = {0}; if (!GetFullPathNameW((t.size() == 2 && t[1] == L':' ? t + L"\\" : t).c_str(), MAX_PATH * 2, full, nullptr)) wcscpy(full, t.c_str());
        toRoot = full; while (toRoot.size() > 2 && toRoot.back() == L'\\') toRoot.pop_back();
        if (toRoot.size() == 3 && toRoot[1] == L':') toRoot.resize(2);
    }
    bool toRunning = toRoot.size() == 2 && hwIsRunning(toRoot);
    if (numSel || (at != INVALID_FILE_ATTRIBUTES && !(at & FILE_ATTRIBUTE_DIRECTORY))) {
        std::wstring sel = sa[0] == L'#' ? sa.substr(1) : sa;
        if (!listOnly && !winget && !g_opt.dryRun) { if (int rc = requirePassword(L"data shift")) return rc; }
        auto s = std::unique_ptr<DsSnapSrc>(new DsSnapSrc());
        if (!openSnapFs(storeOpt, sel, *s->ir, s->v)) { epr(L"ERROR: snapshot %ls cannot be opened.\n", sel.c_str()); return g_lastErr ? g_lastErr : 55; }
        s->snapshot = true; s->title = L"snapshot #" + sel + L" of " + std::wstring(s->ir->H.sourceLetter) + L" (" + fmtTime(s->ir->H.createdFileTime) + L")";
        src = std::move(s);
    } else {
        if (at == INVALID_FILE_ATTRIBUTES) { epr(L"ERROR: source %ls not found (give a snapshot number, an old Windows drive like E: or a folder).\n", srcArg.c_str()); return 50; }
        wchar_t full[MAX_PATH * 2] = {0}; GetFullPathNameW((sa.size() == 2 && sa[1] == L':' ? sa + L"\\" : sa).c_str(), MAX_PATH * 2, full, nullptr);
        std::wstring r = full; while (r.size() > 2 && r.back() == L'\\') r.pop_back(); if (r.size() == 3 && r[1] == L':') r.resize(2);
        if (r.size() == 2 && hwIsRunning(r)) { epr(L"ERROR: %ls is the Windows you are running now. Give the OLD Windows: its drive (e.g. E:), a folder like C:\\Windows.old, or a snapshot number.\n", r.c_str()); return 51; }
        if (_wcsicmp(r.c_str(), toRoot.c_str()) == 0) { epr(L"ERROR: source and target are the same (%ls).\n", r.c_str()); return 51; }
        auto s = std::unique_ptr<DsFolderSrc>(new DsFolderSrc()); s->root = r; s->title = r;
        src = std::move(s);
        enableBackupPrivilege();                      // read the old profiles even where their folder rights name the old users only
    }
    DsSrc& S = *src;
    if (!S.isDir(L"Users") && !S.isDir(L"Windows")) { epr(L"ERROR: %ls has no Users or Windows folder - is it the old Windows drive?\n", S.title.c_str()); return 50; }
    std::wstring sysLetter = L"C:"; int oldBits = 0;
    std::wstring oldWin = dsOldWindows(S, sysLetter, oldBits);
    HwWin nw; nw.root = toRoot; int newBits = 0; std::wstring newWin;
    if (toRunning) { SYSTEM_INFO si; GetNativeSystemInfo(&si); newBits = si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 || si.wProcessorArchitecture == 12 ? 64 : 32; }
    if (fileExists(toRoot + L"\\Windows\\System32\\config\\SOFTWARE") || toRunning) {
        if (toRunning) {
            HwApiReg a; a.base = L"SOFTWARE"; const std::wstring cv = L"Microsoft\\Windows NT\\CurrentVersion";
            nw.product = a.str(cv, L"ProductName"); nw.build = a.str(cv, L"CurrentBuildNumber"); nw.buildNo = _wtoi(nw.build.c_str()); nw.bits = newBits;
        } else { hwVersion(nw); newBits = nw.bits; }
        newWin = nw.name();
    }
    if (!newBits) newBits = 64;

    // ---- software list (old Windows' offline SOFTWARE hive + each user's NTUSER.DAT)
    if (listOnly || winget) {
        std::vector<DsProg> progs; std::set<std::wstring> seen; std::wstring tmp; HwFileReg sw;
        if (!dsOpenHive(S, L"Windows\\System32\\config\\SOFTWARE", sw, tmp)) { epr(L"ERROR: no Windows\\System32\\config\\SOFTWARE in %ls - the software list needs the old Windows drive.\n", S.title.c_str()); return 58; }
        dsUninstall(sw, DS_UNINST, oldBits == 32 ? L"32-bit" : L"64-bit", progs, seen, newBits);
        if (oldBits != 32) dsUninstall(sw, std::wstring(L"WOW6432Node\\") + DS_UNINST, L"32-bit", progs, seen, newBits);
        sw.r.close(); if (!tmp.empty()) DeleteFileW(tmp.c_str());
        for (auto& u : dsOldUsers(S, sysLetter)) {
            std::wstring t2; HwFileReg nt;
            if (dsOpenHive(S, u.rel + L"\\NTUSER.DAT", nt, t2)) dsUninstall(nt, std::wstring(L"Software\\") + DS_UNINST, (L"user " + u.name).c_str(), progs, seen, newBits);
            nt.r.close(); if (!t2.empty()) DeleteFileW(t2.c_str());
        }
        std::sort(progs.begin(), progs.end(), [](const DsProg& a, const DsProg& b) { return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0; });
        std::set<std::wstring> live; if (toRunning) live = dsLiveWingetIds(newBits);
        size_t free_ = 0; for (auto& p : progs) { if (!p.wid.empty()) { ++free_; p.installedNow = live.count(p.wid) > 0; } }
        if (g_opt.tsv) {
            for (auto& p : progs) pr(L"%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", p.name.c_str(), p.ver.c_str(), p.pub.c_str(), p.arch.c_str(), p.wid.c_str(), p.installedNow ? L"installed" : L"");
            if (!winget) return 0;
        } else {
            pr(L"SnapKit data shift - software list  -  %ls\nOld Windows: %ls (%ls)\n\n%ls\n", SK_CREDIT, oldWin.c_str(), S.title.c_str(), WHAT);
            pr(L"%-52ls %-16ls %-8ls %ls\n", L"Program", L"Version", L"Type", L"Reinstall");
            for (auto& p : progs) {
                std::wstring how = p.wid.empty() ? L"from the maker's site / your licence" : (p.installedNow ? L"already installed here (winget " + p.wid + L")" : L"free: winget install --id " + p.wid);
                pr(L"%-52ls %-16ls %-8ls %ls\n", p.name.substr(0, 52).c_str(), p.ver.substr(0, 16).c_str(), p.arch.c_str(), how.c_str());
            }
            pr(L"\n%zu program(s) found on the old Windows; %zu of them can be installed again for free with winget.\n", progs.size(), free_);
            if (oldBits == 64 && newBits == 32) pr(L"Note: the old Windows was 64-bit and this one is 32-bit - 64-bit-only programs cannot be installed here.\n");
        }
        if (!winget) return 0;
        // ---- winget reinstall of the free apps
        std::vector<std::wstring> ids; std::set<std::wstring> idSeen;
        for (auto& p : progs) if (!p.wid.empty() && !p.installedNow && idSeen.insert(p.wid).second) ids.push_back(p.wid);
        std::wstring wg = dsWingetExe();
        if (wg.empty()) {
            pr(L"\nwinget is not on this Windows (Windows 7 / 8 / older Windows 10 do not have it): install the programs above yourself.\n");
            return 0;
        }
        if (ids.empty()) { pr(L"\nNothing to install with winget (no free app SnapKit knows, or all are installed already).\n"); return 0; }
        pr(L"\nwinget will install %zu free app(s):\n", ids.size());
        for (auto& id : ids) pr(L"  winget install --id %ls -e --silent --accept-package-agreements --accept-source-agreements\n", id.c_str());
        if (g_opt.dryRun) { pr(L"Dry run - nothing installed.\n"); return 0; }
        if (!yes) {
            pr(L"Type YES to install them: "); wchar_t ans[16] = {0};
            if (!fgetws(ans, 16, stdin) || wcsncmp(ans, L"YES", 3) != 0) { pr(L"Cancelled.\n"); return 1; }
        }
        int bad = 0;
        for (auto& id : ids) {
            pr(L"Installing %ls ...\n", id.c_str());
            DWORD rc = dsRunWait(wg, L"install --id " + id + L" -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity");
            if (rc == 0) pr(L"  OK: %ls\n", id.c_str());
            else if (rc == 0x8A15002Bu) pr(L"  already installed: %ls\n", id.c_str());
            else { ++bad; pr(L"  FAILED: %ls (winget exit 0x%08lX)\n", id.c_str(), (unsigned long)rc); }
        }
        pr(L"winget: %zu ok, %d failed.\n", ids.size() - bad, bad);
        return bad ? 54 : 0;
    }

    // ---- users: old -> new
    std::vector<DsUser> olds = dsOldUsers(S, sysLetter), users;
    std::vector<std::wstring> notes;
    if (!g_opt.users.empty()) {
        for (auto& m : g_opt.users) {
            size_t eq = m.find(L'='); std::wstring o = trim(eq == std::wstring::npos ? m : m.substr(0, eq)), n = trim(eq == std::wstring::npos ? m : m.substr(eq + 1));
            auto it = std::find_if(olds.begin(), olds.end(), [&](const DsUser& u) { return _wcsicmp(u.name.c_str(), o.c_str()) == 0; });
            if (it == olds.end()) {
                std::wstring all; for (auto& u : olds) all += (all.empty() ? L"" : L", ") + u.name;
                epr(L"ERROR: user '%ls' is not in %ls. Users found there: %ls\n", o.c_str(), S.title.c_str(), all.empty() ? L"(none)" : all.c_str()); return 57;
            }
            DsUser u = *it; u.newName = n.empty() ? u.name : n; users.push_back(u);
        }
    } else {
        for (auto& u : olds) { DsUser x = u; x.newName = u.name; if (!dsProfileOf(toRoot, toRunning, u.name).empty()) users.push_back(x); }
        if (users.empty() && olds.size() == 1 && toRunning) { DsUser x = olds[0]; x.newName = dsCurrentUser(); users.push_back(x); }
        for (auto& u : olds) if (std::none_of(users.begin(), users.end(), [&](const DsUser& x) { return x.rel == u.rel; }))
            notes.push_back(L"Old user " + u.name + L" has no user of the same name here - not copied (use --user " + u.name + L"=<new user>).");
    }
    for (auto& u : users) {
        u.newProfile = dsProfileOf(toRoot, toRunning, u.newName);
        if (u.newProfile.empty()) {
            epr(L"ERROR: user '%ls' has no profile on %ls yet. Create the user and sign in once on the new Windows, then run the data shift again.\n", u.newName.c_str(), toRoot.c_str());
            return 52;
        }
    }
    std::vector<std::wstring> tally = g_opt.noAppdata ? std::vector<std::wstring>() : dsTallyData(S, sysLetter, notes);
    if (users.empty() && tally.empty()) {
        epr(L"ERROR: nothing to copy: no old user matches a user of %ls (old users: %zu). Use --user old=new.\n", toRoot.c_str(), olds.size()); return 52;
    }

    // ---- plan + copy (the same walk twice: dry first for sizes and free space, then for real)
    std::wstring rep;
    auto out = [&](const std::wstring& s) { pr(L"%ls", s.c_str()); rep += s; };
    out(std::wstring(L"SnapKit data shift  -  ") + SK_CREDIT + L"\n");
    out(L"From: " + S.title + L"  [" + oldWin + L"]\n");
    out(L"To:   " + toRoot + (toRunning ? L" (this Windows)" : L"") + (newWin.empty() ? L"" : L"  [" + newWin + L"]") + L"\n\n" + WHAT + L"\n");
    if (oldBits && newBits && oldBits != newBits && oldBits != 1) out(L"Note: old Windows " + std::to_wstring(oldBits) + L"-bit, this Windows " + std::to_wstring(newBits) + L"-bit (stays so).\n");
    DsStats total; std::vector<std::wstring> detail; uint64_t sideCount = 0;
    for (int pass = 0; pass < 2; ++pass) {
        bool dry = pass == 0;
        if (!dry && g_opt.dryRun) break;
        if (!dry) {
            ULARGE_INTEGER fb{}; std::wstring vr = toRoot.size() == 2 ? toRoot + L"\\" : toRoot + L"\\";
            if (GetDiskFreeSpaceExW(vr.c_str(), &fb, nullptr, nullptr) && fb.QuadPart < total.bytes + (64ull << 20)) {
                epr(L"ERROR: not enough free space on %ls: need %ls, free %ls.\n", toRoot.c_str(), gb(total.bytes).c_str(), gb(fb.QuadPart).c_str()); return 56;
            }
            if (!yes) {
                pr(L"\nType YES to copy (existing files are never overwritten): "); wchar_t ans[16] = {0};
                if (!fgetws(ans, 16, stdin) || wcsncmp(ans, L"YES", 3) != 0) { pr(L"Cancelled.\n"); return 1; }
            }
            out(L"\n---- copying\n");
        }
        DsStats all; std::vector<std::wstring> det;
        auto run = [&](const std::wstring& label, const std::wstring& rel, const std::wstring& dst, bool unit, const wchar_t* ext) {
            DsCtx c; c.src = &S; c.dry = dry; c.appUnit = unit;
            dsTree(c, rel, dst, 0, ext);
            wchar_t b[1024];
            swprintf(b, 1024, L"  %-34ls %6llu file(s) %10ls%ls%ls%ls%ls\n", label.c_str(), (unsigned long long)c.st.files, gb(c.st.bytes).c_str(),
                     c.st.same ? (L", " + std::to_wstring(c.st.same) + L" already there").c_str() : L"",
                     c.st.newer ? (L", " + std::to_wstring(c.st.newer) + L" newer kept").c_str() : L"",
                     c.st.renamed ? (L", " + std::to_wstring(c.st.renamed) + L" saved as (old PC)").c_str() : L"",
                     c.st.failed ? (L", " + std::to_wstring(c.st.failed) + L" FAILED").c_str() : L"");
            if (c.st.refused && wcslen(b) > 0 && wcslen(b) < 800) swprintf(b + wcslen(b) - 1, 200, L", %llu REFUSED (unsafe name / link)\n", (unsigned long long)c.st.refused);
            out(b);
            all.files += c.st.files; all.bytes += c.st.bytes; all.same += c.st.same; all.newer += c.st.newer; all.renamed += c.st.renamed; all.failed += c.st.failed;
            all.refused += c.st.refused;
            for (auto& d : c.detail) det.push_back(d);
        };
        for (auto& u : users) {
            out(L"\nUser " + u.name + L" -> " + u.newName + L"  (" + u.newProfile + L")\n");
            SkSafeDir sdU;                               // sec fix 8: everything for this user stays inside the new profile
            if (!sdU.open(u.newProfile, false)) {
                ++all.refused; det.push_back(L"REFUSED  " + u.newProfile + L"  (" + sdU.why + L")");
                out(L"  REFUSED: " + sdU.why + L" - nothing copied for this user.\n");
                g_dsSd = nullptr; continue;
            }
            g_dsSd = &sdU;
            std::wstring t2; HwFileReg nt; bool haveNt = dsOpenHive(S, u.rel + L"\\NTUSER.DAT", nt, t2);
            for (auto& f : DS_FOLDERS) {
                std::wstring outside, rel = dsShellRel(haveNt ? &nt : nullptr, f, outside);
                if (!outside.empty()) {
                    std::wstring ex = outside;
                    if (_wcsnicmp(ex.c_str(), L"%SystemDrive%", 13) == 0) ex = sysLetter + ex.substr(13);
                    if (ex.size() > 3 && _wcsnicmp(ex.c_str(), sysLetter.c_str(), 2) == 0 && S.isDir(ex.substr(3))) { run(f.name + std::wstring(L" (was ") + outside + L")", ex.substr(3), u.newProfile + L"\\" + f.name, false, nullptr); continue; }
                    if (dry) notes.push_back(std::wstring(f.name) + L" of " + u.name + L" was kept in " + outside + L" (outside the profile / on another drive) - copy it yourself.");
                    rel = f.name;
                }
                if (!S.isDir(u.rel + L"\\" + rel)) continue;
                run(_wcsicmp(rel.c_str(), f.name) ? std::wstring(f.name) + L" (was " + rel + L")" : std::wstring(f.name), u.rel + L"\\" + rel, u.newProfile + L"\\" + f.name, false, nullptr);
            }
            // Outlook .pst files the old Outlook used outside the profile (Search\Catalog lists them), on the old Windows drive
            if (haveNt && !g_opt.noAppdata) {
                std::set<std::wstring> psts;
                for (auto& ver : nt.keys(L"Software\\Microsoft\\Office"))
                    for (auto& v : nt.vals(L"Software\\Microsoft\\Office\\" + ver + L"\\Outlook\\Search\\Catalog")) {
                        std::wstring lv = lower(v);
                        if (lv.size() > 4 && lv.compare(lv.size() - 4, 4, L".pst") == 0) psts.insert(v);
                    }
                std::wstring profAbs = lower(sysLetter + L"\\" + u.rel + L"\\");
                for (auto& p : psts) {
                    if (lower(p).rfind(profAbs, 0) == 0) continue;               // inside the profile: copied with the folders
                    if (p.size() > 3 && _wcsnicmp(p.c_str(), sysLetter.c_str(), 2) == 0 && S.isFile(p.substr(3))) {
                        DsCtx c; c.src = &S; c.dry = dry; DsEnt e; S.stat(p.substr(3), e);
                        std::wstring dd = u.newProfile + L"\\Documents\\Outlook Files\\from old PC";
                        if (!dry) dsMkdirs(dd);
                        dsFile(c, p.substr(3), e, dd + L"\\" + e.name);
                        out(L"  Outlook .pst " + p + L" -> " + dd + L"\n");
                        all.files += c.st.files; all.bytes += c.st.bytes; all.same += c.st.same; all.newer += c.st.newer; all.renamed += c.st.renamed; all.failed += c.st.failed;
                        all.refused += c.st.refused;
                        for (auto& d : c.detail) det.push_back(d);
                    } else if (dry) notes.push_back(L"Outlook data file " + p + L" is not on the old Windows drive - copy it yourself.");
                }
            }
            nt.r.close(); if (!t2.empty()) DeleteFileW(t2.c_str());
            if (g_opt.noAppdata) continue;
            for (auto& a : DS_APPS) {
                std::wstring srel = u.rel + L"\\" + a.rel;
                if (!S.isDir(srel)) continue;
                std::wstring dst = u.newProfile + L"\\" + a.rel;
                if (a.mode == 0) {
                    if (dsIsDir(dst) && !dsDirEmpty(dst) && !fileExists(dst + DS_MARK)) {
                        bool replaced = false;
                        if (g_opt.replaceAppdata) {
                            std::wstring bak = dst + L".before-datashift"; for (int i = 2; dsIsDir(bak) && i < 100; ++i) bak = dst + L".before-datashift " + std::to_wstring(i);
                            if (dry) { replaced = true; if (pass == 0) notes.push_back(std::wstring(a.name) + L" of " + u.newName + L": the new profile will be renamed " + bak + L" and the old one copied in."); }
                            else if (MoveFileExW(dsLong(dst).c_str(), dsLong(bak).c_str(), 0)) { replaced = true; out(std::wstring(L"  ") + a.name + L": new profile kept as " + bak + L"\n"); }
                            else out(std::wstring(L"  ") + a.name + L" is open (error " + std::to_wstring(GetLastError()) + L"): close it and run again - old profile saved aside instead.\n");
                        }
                        if (!replaced) {
                            std::wstring side = u.newProfile + L"\\SnapKit Data Shift\\" + a.name;
                            if (dry) { ++sideCount; notes.push_back(std::wstring(a.name) + L" is already used on this Windows by " + u.newName + L": the old profile goes to " + side +
                                L" (nothing mixed). To use it: close " + a.name + L", rename " + dst + L", move the saved folder there - or run again with --replace-appdata."); }
                            run(std::wstring(a.name) + L" (saved aside)", srel, side, true, nullptr);
                            continue;
                        }
                    }
                    run(a.name, srel, dst, true, nullptr);
                    if (!dry) dsMark(dst);
                } else run(a.name, srel, dst, false, a.mode == 2 ? a.ext : nullptr);
                if (a.mode == 2 && dry && _wcsicmp(a.ext, L".pst") == 0) {
                    uint64_t ost = dsCount(S, srel, L".ost");
                    if (ost) notes.push_back(std::to_wstring(ost) + L" Outlook .ost file(s) of " + u.name + L" not copied: an .ost is only a copy of the mailbox; Outlook downloads it again after you add the account.");
                }
            }
        }
        if (!tally.empty()) {
            out(L"\nTally data (companies are copied whole; an existing company folder is never mixed)\n");
            SkSafeDir sdT;                               // sec fix 8: Tally data stays inside the target Windows drive / folder
            bool sdTok = sdT.open(toRoot, false);
            g_dsSd = sdTok ? &sdT : nullptr;
            if (!sdTok) { ++all.refused; det.push_back(L"REFUSED  " + toRoot + L"  (" + sdT.why + L")"); out(L"  REFUSED: " + sdT.why + L"\n"); }
            for (auto& t : tally) {
                if (!sdTok) break;
                std::vector<DsEnt> kids; S.list(t, kids);
                std::wstring dstData = toRoot + L"\\" + t;
                for (auto& k : kids) {
                    if (k.reparse) continue;
                    if (k.unsafe) { ++all.refused; det.push_back(L"REFUSED  " + t + L"\\" + skShowName(k.name) + L"  (unsafe name in the source - not copied)"); continue; }
                    if (!k.dir) { DsCtx c; c.src = &S; c.dry = dry; if (!dry) dsMkdirs(dstData); dsFile(c, t + L"\\" + k.name, k, dstData + L"\\" + k.name);
                        all.files += c.st.files; all.bytes += c.st.bytes; all.same += c.st.same; all.newer += c.st.newer; all.renamed += c.st.renamed; all.failed += c.st.failed; all.refused += c.st.refused; for (auto& d : c.detail) det.push_back(d); continue; }
                    std::wstring dst = dstData + L"\\" + k.name;
                    if (dsIsDir(dst) && !dsDirEmpty(dst) && !fileExists(dst + DS_MARK)) {
                        std::wstring side = toRoot + L"\\SnapKit Data Shift\\Tally\\" + t + L"\\" + k.name;
                        if (dry) notes.push_back(L"Tally company " + k.name + L" already exists in " + dstData + L": the old one goes to " + side + L" (not mixed).");
                        run(L"Tally " + t + L"\\" + k.name + L" (saved aside)", t + L"\\" + k.name, side, true, nullptr);
                    } else { run(L"Tally " + t + L"\\" + k.name, t + L"\\" + k.name, dst, true, nullptr); if (!dry) dsMark(dst); }
                }
            }
            if (dry) notes.push_back(L"Tally itself is a program: install TallyPrime / Tally.ERP 9 again and activate the licence; its data folder is " + toRoot + L"\\" + tally[0] + L".");
        }
        g_dsSd = nullptr;
        total = all;
        detail = det;
        wchar_t b[512];
        swprintf(b, 512, L"\n%ls: %llu file(s) %ls to copy, %llu already there, %llu newer kept, %llu saved as \"(old PC)\", %llu failed.\n", dry ? L"Plan" : L"Done",
                 (unsigned long long)all.files, gb(all.bytes).c_str(), (unsigned long long)all.same, (unsigned long long)all.newer, (unsigned long long)all.renamed, (unsigned long long)all.failed);
        out(b);
        if (all.refused) { swprintf(b, 512, L"%llu item(s) REFUSED for safety (unsafe name in the source, or a junction / link in the target) - nothing written outside the target.\n", (unsigned long long)all.refused); out(b); }
        if (dry) {
            if (!users.empty() && !g_opt.noAppdata)
                notes.push_back(L"Chrome / Edge saved passwords and cookies are locked to the old Windows user and usually do not open on a new Windows: turn on browser sync, or export the passwords on the old PC if it still starts. Firefox passwords move with its profile.");
            if (!users.empty() && !g_opt.noAppdata) notes.push_back(L"Outlook accounts are not moved: add the account again, then File > Open > Outlook Data File for the .pst files.");
            if (!notes.empty()) { out(L"\nNotes:\n"); for (auto& n : notes) out(L"  - " + n + L"\n"); }
        }
    }
    size_t shown = 0;
    if (!detail.empty()) { pr(L"\nKept / renamed / failed / refused:\n"); for (auto& d : detail) { if (shown++ < 40) pr(L"  %ls\n", d.c_str()); } if (detail.size() > 40) pr(L"  ... %zu more in the report\n", detail.size() - 40); }
    rep += L"\nKept / renamed / failed / refused (" + std::to_wstring(detail.size()) + L"):\n"; for (auto& d : detail) rep += L"  " + d + L"\n";
    if (g_opt.dryRun) {
        pr(L"\nDry run - nothing was copied.\n");
        if (!g_opt.outFile.empty()) dsWriteReport(g_opt.outFile, rep + L"\nDry run - nothing was copied.\n");
        return 0;
    }
    std::wstring rp = g_opt.outFile;
    if (rp.empty()) rp = users.empty() ? toRoot + L"\\SnapKit Data Shift\\SnapKit data shift report.txt" : users[0].newProfile + L"\\Desktop\\SnapKit data shift report.txt";
    if (dsWriteReport(rp, rep)) pr(L"Report: %ls\n", rp.c_str()); else epr(L"WARNING: report %ls could not be written.\n", rp.c_str());
    pr(L"Next: install your programs again - snapkit datashift %ls --list-apps (free ones: --winget).\n", srcArg.c_str());
    return total.refused ? SK_RC_UNSAFE : total.failed ? 53 : 0;
}
#else
static int cmdDatashift(const std::wstring&, const std::wstring&, bool) { return 1; }
#endif

// ---------------------------------------------------------------- 0.6 feature 5: encrypted copy to the customer's OWN Google Drive
// Optional. The customer makes a free OAuth client in their own Google Cloud project (SnapKit cannot ship a verified
// Google app on a zero budget) and enters its client id + secret. "snapkit cloud connect" signs in with the installed-app
// flow: the browser opens Google's consent page and Google sends the code back to http://127.0.0.1:<port> on this PC
// (PKCE S256), or --device shows a code to type at google.com/device on any phone. Scope: drive.file only (SnapKit sees
// only the files it made itself, nothing else in the Drive). The refresh token, client id/secret and the cloud key are
// stored DPAPI-encrypted (machine scope) in %ProgramData%\SnapKit\cloud.dat / cloudkey.dat - never in plain text.
//
// Container (.skc) uploaded for each snapshot file: 4096-byte header + 4 MiB segments, each AES-256-GCM (Windows CNG) with
// a random per-file key FK. FK is wrapped by the PC's cloud key CK; CK is wrapped in the header by the cloud password
// (PBKDF2-SHA256) and/or by SnapKit's master key (which the restore password opens), so a copy can be opened on a NEW PC
// after this one is lost. The header is authenticated (HMAC-SHA256 with FK) and every segment's GCM tag is bound to the
// header and to its index + "last" flag, so a changed, cut or reordered file is refused. The plain SHA-256 is checked too.
//
// Upload: Drive resumable upload in chunks (multiple of 256 KiB), low priority, pauses on battery and on a metered
// connection, survives an interruption (state kept DPAPI-encrypted; the same bytes are made again from FK, so it continues
// from the byte Google has). Keeps the last N copies per drive in the cloud (parents of a kept incremental are kept too).
// Download: resumable (Range), decrypt, check, put the snapshot back into the local store, then a full SnapKit verify.
// Written from scratch: WinHTTP + CNG + DPAPI + Winsock; no third-party code.
#if SKF_CLOUD
static std::vector<std::wstring> splitDrives(const std::wstring& a);
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 0x00000200
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif
static const char*    CL_MAGIC  = "SKCLOUD1";
static const uint32_t CL_SEG    = 4u << 20;
static const wchar_t* CL_SCOPE  = L"https://www.googleapis.com/auth/drive.file";
static const char*    CL_FOLDER = "SnapKit Backups";
static const wchar_t* CL_FOLDERW = L"SnapKit Backups";
enum : uint32_t { CF_PW = 1, CF_MK = 2 };
#pragma pack(push, 1)
struct ClHeader {
    char     magic[8];
    uint32_t version, headerSize, segSize, flags;     // flags: CF_PW | CF_MK (which key slots are filled)
    uint64_t plainSize, segCount;
    uint8_t  plainSha[32];                            // SHA-256 of the snapshot file
    uint8_t  ckId[8], fkByCk[60], noncePrefix[4];
    uint8_t  pwSalt[16]; uint32_t pwIters; uint8_t ckByPw[60];                         // CK wrapped by the cloud password
    uint8_t  mkId[8], mkSalt[16]; uint32_t mkIters; uint8_t mkByPw[60], ckByMk[60];    // CK wrapped by SnapKit's master key
    uint64_t uploadedFt, snapCreated;
    uint8_t  snapId[16], parentId[16];
    uint64_t volumeSerial;
    wchar_t  fileName[128], pc[64], letter[8], label[128];
    uint8_t  pad[4096 - 1116];
    uint8_t  mac[32];                                 // HMAC-SHA256(FK, all bytes before)
};
#pragma pack(pop)
static_assert(sizeof(ClHeader) == 4096, "cloud header size");

struct ClCfg { std::map<std::string, std::string> v; std::string get(const char* k) const { auto i = v.find(k); return i == v.end() ? "" : i->second; } };
static std::wstring clDir() { return pdDir() + L"\\cloud"; }
static bool clLoadKv(const std::wstring& path, ClCfg& c) {
    std::vector<uint8_t> enc, plain;
    if (!readBytes(path, enc) || !skc::dpapiUnprotect(enc, plain)) return false;
    std::string s(plain.begin(), plain.end()); SecureZeroMemory(plain.data(), plain.size());
    size_t st = 0;
    while (st < s.size()) { size_t e = s.find('\n', st); if (e == std::string::npos) e = s.size(); std::string l = s.substr(st, e - st); size_t q = l.find('=');
        if (q != std::string::npos) c.v[l.substr(0, q)] = l.substr(q + 1); st = e + 1; }
    SecureZeroMemory(&s[0], s.size());
    return true;
}
static bool clSaveKv(const std::wstring& path, const ClCfg& c) {
    std::string s; for (auto& kv : c.v) if (!kv.second.empty()) s += kv.first + "=" + kv.second + "\n";
    std::vector<uint8_t> plain(s.begin(), s.end()), enc;
    CreateDirectoryW(pdDir().c_str(), nullptr);
    bool ok = skc::dpapiProtect(plain, enc) && writeBytes(path, enc.data(), enc.size());
    SecureZeroMemory(plain.data(), plain.size()); if (!s.empty()) SecureZeroMemory(&s[0], s.size());
    return ok;
}
static std::wstring clCfgPath() { return pdDir() + L"\\cloud.dat"; }
static std::wstring clKeyPath() { return pdDir() + L"\\cloudkey.dat"; }
static void clCkId(const uint8_t ck[32], uint8_t id[8]) { uint8_t b[38], h[32]; memcpy(b, "SKCKID", 6); memcpy(b + 6, ck, 32); skc::sha256(b, 38, h); memcpy(id, h, 8); }
// the PC's cloud key (made once, kept when Google is disconnected so old copies still open here without a password)
static bool clLoadKey(ClCfg& k, uint8_t ck[32], bool create) {
    std::vector<uint8_t> b;
    if (clLoadKv(clKeyPath(), k) && skc::hexDec(k.get("ck"), b) && b.size() == 32) { memcpy(ck, b.data(), 32); SecureZeroMemory(b.data(), 32); return true; }
    if (!create) return false;
    k.v.clear(); if (!skc::randomBytes(ck, 32)) return false;
    k.v["ck"] = hexOf(ck, 32);
    return clSaveKv(clKeyPath(), k);
}
static std::string urlEncA(const std::string& s) {
    static const char* H = "0123456789ABCDEF"; std::string r;
    for (unsigned char c : s) { if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') r += (char)c; else { r += '%'; r += H[c >> 4]; r += H[c & 15]; } }
    return r;
}
static std::string urlDecA(const std::string& s) {
    std::string r;
    for (size_t i = 0; i < s.size(); ++i) { if (s[i] == '+') r += ' '; else if (s[i] == '%' && i + 2 < s.size()) { r += (char)strtoul(s.substr(i + 1, 2).c_str(), nullptr, 16); i += 2; } else r += s[i]; }
    return r;
}
static std::wstring urlEnc(const std::wstring& s) { return fromUtf8(urlEncA(toUtf8(s))); }
static std::string b64url(const uint8_t* p, size_t n) {
    static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; std::string r;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        r += A[v >> 18 & 63]; r += A[v >> 12 & 63]; if (i + 1 < n) r += A[v >> 6 & 63]; if (i + 2 < n) r += A[v & 63];
    }
    return r;
}
// ---- endpoints (setting "cloudapi" = one base URL for every endpoint: the local mock server on CI)
static std::wstring clBase() { if (!SK_BUILD_IS_TEST) return L"";   // sec fix 19 (M8): release = Google only (https)
    std::wstring b = setting(L"cloudapi", L""); while (!b.empty() && b.back() == L'/') b.pop_back(); return b; }
static std::wstring clEp(const wchar_t* which) {
    std::wstring b = clBase(), w = which;
    if (w == L"auth")   return b.empty() ? L"https://accounts.google.com/o/oauth2/v2/auth" : b + L"/o/oauth2/v2/auth";
    if (w == L"token")  return (b.empty() ? L"https://oauth2.googleapis.com" : b) + L"/token";
    if (w == L"device") return (b.empty() ? L"https://oauth2.googleapis.com" : b) + L"/device/code";
    if (w == L"revoke") return (b.empty() ? L"https://oauth2.googleapis.com" : b) + L"/revoke";
    if (w == L"upload") return (b.empty() ? L"https://www.googleapis.com" : b) + L"/upload/drive/v3/files";
    return (b.empty() ? L"https://www.googleapis.com" : b) + L"/drive/v3/files";
}
// ---- one HTTP(S) request (WinHTTP). sink: the body goes to that file instead of memory (downloads)
struct ClResp { int code = 0; std::string body; std::wstring location, range; DWORD err = 0; int authRc = 0; };
static HINTERNET g_clSes = nullptr;
static int clHttp(const std::wstring& method, const std::wstring& url, const std::wstring& headers, const void* data, DWORD len, ClResp& r,
                  HANDLE sink = INVALID_HANDLE_VALUE, uint64_t* sunk = nullptr) {
    r = ClResp();
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    std::vector<wchar_t> host(512), path(16384);
    uc.lpszHostName = host.data(); uc.dwHostNameLength = 511; uc.lpszUrlPath = path.data(); uc.dwUrlPathLength = 16383;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) { r.err = GetLastError(); return 0; }
    if (!g_clSes) {
        g_clSes = WinHttpOpen(L"SnapKit/0.6 (Anis Ansari)", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!g_clSes) { r.err = GetLastError(); return 0; }
        skTlsSet(g_clSes);   // sec fix 26: TLS 1.2+ on Windows 8.1 and newer (Windows 7 / 8: TLS 1.0 - 1.2, see skTlsSet)
        WinHttpSetTimeouts(g_clSes, 15000, 20000, 120000, 120000);
    }
    HINTERNET c = WinHttpConnect(g_clSes, host.data(), uc.nPort, 0);
    if (!c) { r.err = GetLastError(); return 0; }
    DWORD fl = uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET q = WinHttpOpenRequest(c, method.c_str(), path.data(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, fl);
    if (q) {
        DWORD noRedir = WINHTTP_DISABLE_REDIRECTS; if (method != L"GET") WinHttpSetOption(q, WINHTTP_OPTION_DISABLE_FEATURE, &noRedir, sizeof(noRedir));
        if (WinHttpSendRequest(q, headers.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headers.c_str(), headers.empty() ? 0 : (DWORD)-1L,
                               (LPVOID)data, len, len, 0) && WinHttpReceiveResponse(q, nullptr)) {
            DWORD sc = 0, sz = sizeof(sc);
            WinHttpQueryHeaders(q, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sz, WINHTTP_NO_HEADER_INDEX);
            r.code = (int)sc;
            auto hdr = [&](DWORD what, const wchar_t* name) -> std::wstring {
                wchar_t b[4096] = {0}; DWORD n = sizeof(b) - 2;
                if (WinHttpQueryHeaders(q, what, name, b, &n, WINHTTP_NO_HEADER_INDEX)) return b;
                return L"";
            };
            r.location = hdr(WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX);
            r.range = hdr(WINHTTP_QUERY_CUSTOM, L"Range");
            std::vector<char> b(1 << 16); DWORD n = 0;
            bool toFile = sink != INVALID_HANDLE_VALUE && (r.code == 200 || r.code == 206);
            while (WinHttpReadData(q, b.data(), (DWORD)b.size(), &n) && n) {
                if (toFile) { if (!writeAll(sink, b.data(), n)) { r.err = GetLastError(); break; } if (sunk) *sunk += n; }
                else if (r.body.size() < (8u << 20)) r.body.append(b.data(), n);
            }
            if (!toFile || !r.err) { DWORD le = GetLastError(); (void)le; }
        } else r.err = GetLastError();
        WinHttpCloseHandle(q);
    } else r.err = GetLastError();
    WinHttpCloseHandle(c);
    return r.code;
}
static std::wstring clNetWhy(const ClResp& r) {
    if (r.authRc) return fromUtf8(r.body);
    if (r.code) { std::string e; jsonStr(r.body, 0, "message", e) || jsonStr(r.body, 0, "error_description", e) || jsonStr(r.body, 0, "error", e);
                  return L"HTTP " + std::to_wstring(r.code) + (e.empty() ? L"" : L" (" + fromUtf8(e) + L")"); }
    if (r.err == ERROR_WINHTTP_SECURE_FAILURE || r.err == 12175 /*SECURE_FAILURE*/ || r.err == 12157)
        return L"secure connection (TLS) failed - on Windows 7 install update KB3140245 (TLS 1.2 for WinHTTP) and the 'Easy fix' from Microsoft";
    return L"no connection to Google (WinHTTP error " + std::to_wstring(r.err) + L") - check the internet connection";
}
// ---- tokens
static std::string g_clAccess;
static int clTokenPost(const std::string& form, ClResp& r) {
    return clHttp(L"POST", clEp(L"token"), L"Content-Type: application/x-www-form-urlencoded\r\n", form.data(), (DWORD)form.size(), r);
}
// 0 ok, 61 Google access removed / expired (connect again), 62 network
static int clRefresh(const ClCfg& c, std::wstring& why) {
    g_clAccess.clear();
    if (c.get("refresh").empty()) { why = L"not connected to Google Drive ('snapkit cloud connect')"; return 61; }
    std::string form = "client_id=" + urlEncA(c.get("client_id")) + "&client_secret=" + urlEncA(c.get("client_secret")) +
                       "&refresh_token=" + urlEncA(c.get("refresh")) + "&grant_type=refresh_token";
    ClResp r; int code = clTokenPost(form, r);
    if (code == 200 && jsonStr(r.body, 0, "access_token", g_clAccess) && !g_clAccess.empty()) return 0;
    std::string e; jsonStr(r.body, 0, "error", e);
    if (code == 400 || code == 401) { why = L"Google refused the saved sign-in (" + fromUtf8(e.empty() ? "error" : e) +
        L"). The access was removed, or the OAuth app is still in 'Testing' (Google expires its tokens after 7 days). Run 'snapkit cloud connect' again."; return 61; }
    why = clNetWhy(r); return 62;
}
// API call with the access token; one refresh + retry on 401
static int clApi(const ClCfg& c, const std::wstring& method, const std::wstring& url, const std::wstring& extraHdr, const void* data, DWORD len, ClResp& r,
                 HANDLE sink = INVALID_HANDLE_VALUE, uint64_t* sunk = nullptr) {
    for (int t = 0; t < 2; ++t) {
        if (g_clAccess.empty()) { std::wstring w; if (int rc = clRefresh(c, w)) { r = ClResp(); r.body = toUtf8(w); r.authRc = rc; return 0; } }
        std::wstring h = L"Authorization: Bearer " + fromUtf8(g_clAccess) + L"\r\n" + extraHdr;
        int code = clHttp(method, url, h, data, len, r, sink, sunk);
        if (code != 401) return code;
        g_clAccess.clear();
    }
    return r.code;
}
// ---- metered connection (Windows 8+: INetworkCostManager; Windows 7 has no such idea -> never metered)
static bool clMetered() {
    if (lower(setting(L"cloudmetered", L"pause")) == L"allow") return false;
    if (fileExists(pdDir() + L"\\test-metered")) return true;                 // CI hook
    static const GUID CLSID_NLM = {0xDCB00C01, 0x570F, 0x4A9B, {0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}};
    static const GUID IID_NCM   = {0xDCB00008, 0x570F, 0x4A9B, {0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}};
    HRESULT hi = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    INetworkCostManager* m = nullptr; bool met = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_NLM, nullptr, CLSCTX_ALL, IID_NCM, (void**)&m)) && m) {
        DWORD cost = 0;
        if (SUCCEEDED(m->GetCost(&cost, nullptr)))
            met = (cost & (NLM_CONNECTION_COST_FIXED | NLM_CONNECTION_COST_VARIABLE | NLM_CONNECTION_COST_OVERDATALIMIT | NLM_CONNECTION_COST_ROAMING)) != 0;
        m->Release();
    }
    if (SUCCEEDED(hi)) CoUninitialize();
    return met;
}
// 0 = go on, 63 = still on battery / metered after --max-wait
static int clWaitGood() {
    bool paused = false; DWORD t0 = GetTickCount();
    while (true) {
        bool bat = onBattery(), met = !bat && clMetered();
        if (!bat && !met) break;
        if (!paused) { pr(L"  Paused: %ls. SnapKit waits and continues by itself.\n", bat ? L"the PC is running on battery power" : L"the internet connection is metered (mobile data / limited)"); paused = true; }
        if (g_opt.maxWait > 0 && (GetTickCount() - t0) / 1000 >= (DWORD)g_opt.maxWait) return 63;
        Sleep(2000);
    }
    if (paused) pr(L"  Resumed.\n");
    return 0;
}
// ---- Drive files of SnapKit (in the "SnapKit Backups" folder)
struct ClFile { std::string id, name, snapId, parentId, pc, drive, label; uint64_t size = 0, created = 0, plain = 0; };
static std::vector<std::string> jsonObjects(const std::string& s, const char* arrayKey) {
    std::vector<std::string> out;
    size_t p = s.find(std::string("\"") + arrayKey + "\""); if (p == std::string::npos) return out;
    p = s.find('[', p); if (p == std::string::npos) return out;
    for (size_t i = p + 1; i < s.size(); ++i) {
        if (s[i] == ']') break;
        if (s[i] != '{') continue;
        size_t b = i; int depth = 0; bool inStr = false;
        for (; i < s.size(); ++i) { char ch = s[i];
            if (inStr) { if (ch == '\\') ++i; else if (ch == '"') inStr = false; continue; }
            if (ch == '"') inStr = true; else if (ch == '{') ++depth; else if (ch == '}' && --depth == 0) break; }
        out.push_back(s.substr(b, i - b + 1));
    }
    return out;
}
static std::string clQ(const std::string& folder) { return "'" + folder + "' in parents and trashed=false"; }
static int clList(const ClCfg& c, std::vector<ClFile>& files, std::wstring& why) {
    files.clear(); std::string page;
    for (int guard = 0; guard < 100; ++guard) {
        std::wstring url = clEp(L"files") + L"?q=" + fromUtf8(urlEncA(clQ(c.get("folder")))) + L"&pageSize=100&fields=" +
                           fromUtf8(urlEncA("nextPageToken,files(id,name,size,appProperties)")) + (page.empty() ? L"" : L"&pageToken=" + fromUtf8(urlEncA(page)));
        ClResp r; int code = clApi(c, L"GET", url, L"", nullptr, 0, r);
        if (code != 200) { why = clNetWhy(r); return r.authRc == 61 ? 61 : 62; }
        for (auto& o : jsonObjects(r.body, "files")) {
            ClFile f; std::string t;
            jsonStr(o, 0, "id", f.id); jsonStr(o, 0, "name", f.name);
            if (jsonStr(o, 0, "size", t)) f.size = _strtoui64(t.c_str(), nullptr, 10);
            size_t ap = o.find("\"appProperties\"");
            if (ap == std::string::npos) continue;
            std::string mark; if (!jsonStr(o, ap, "snapkit", mark) || mark != "1") continue;
            jsonStr(o, ap, "snapId", f.snapId); jsonStr(o, ap, "parentId", f.parentId); jsonStr(o, ap, "pc", f.pc); jsonStr(o, ap, "drive", f.drive); jsonStr(o, ap, "label", f.label);
            if (jsonStr(o, ap, "created", t)) f.created = _strtoui64(t.c_str(), nullptr, 10);
            if (jsonStr(o, ap, "plain", t)) f.plain = _strtoui64(t.c_str(), nullptr, 10);
            files.push_back(f);
        }
        page.clear(); jsonStr(r.body, 0, "nextPageToken", page);
        if (page.empty()) break;
    }
    std::sort(files.begin(), files.end(), [](const ClFile& a, const ClFile& b) { return a.created != b.created ? a.created < b.created : a.id < b.id; });
    return 0;
}
// the SnapKit folder: found by name (drive.file only shows SnapKit's own files) or made
static int clEnsureFolder(ClCfg& c, std::wstring& why) {
    if (!c.get("folder").empty()) {
        ClResp r; int code = clApi(c, L"GET", clEp(L"files") + L"/" + fromUtf8(c.get("folder")) + L"?fields=id,trashed", L"", nullptr, 0, r);
        if (code == 200 && r.body.find("\"trashed\": true") == std::string::npos && r.body.find("\"trashed\":true") == std::string::npos) return 0;
        if (code != 404 && code != 200) { why = clNetWhy(r); return r.authRc == 61 ? 61 : 62; }
    }
    std::string q = std::string("name='") + CL_FOLDER + "' and mimeType='application/vnd.google-apps.folder' and trashed=false";
    ClResp r; int code = clApi(c, L"GET", clEp(L"files") + L"?q=" + fromUtf8(urlEncA(q)) + L"&fields=files(id)", L"", nullptr, 0, r);
    if (code != 200) { why = clNetWhy(r); return r.authRc == 61 ? 61 : 62; }
    auto objs = jsonObjects(r.body, "files"); std::string id;
    if (!objs.empty()) jsonStr(objs[0], 0, "id", id);
    if (id.empty()) {
        std::string body = std::string("{\"name\":\"") + CL_FOLDER + "\",\"mimeType\":\"application/vnd.google-apps.folder\",\"description\":\"SnapKit encrypted snapshots - Developed by Anis Ansari\"}";
        code = clApi(c, L"POST", clEp(L"files") + L"?fields=id", L"Content-Type: application/json; charset=UTF-8\r\n", body.data(), (DWORD)body.size(), r);
        if (code != 200 || !jsonStr(r.body, 0, "id", id) || id.empty()) { why = L"cannot make the folder: " + clNetWhy(r); return 62; }
    }
    c.v["folder"] = id;
    clSaveKv(clCfgPath(), c);
    return 0;
}
// ---- container: header + encrypted segments, made on demand (the same bytes again after an interruption)
struct ClSrc {
    HANDLE h = INVALID_HANDLE_VALUE; ClHeader H; uint8_t fk[32]; skc::Gcm g; std::vector<uint8_t> seg; int64_t segIdx = -1; uint64_t total = 0;
    ~ClSrc() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); SecureZeroMemory(fk, 32); }
};
static uint64_t clTotal(const ClHeader& H) { return sizeof(ClHeader) + H.plainSize + 16 * H.segCount; }
static void clAad(const ClHeader& H, uint64_t i, uint8_t aad[41]) {
    memcpy(aad, H.mac, 32); for (int k = 0; k < 8; ++k) aad[32 + k] = (uint8_t)(i >> (8 * k)); aad[40] = (i + 1 == H.segCount) ? 1 : 0;
}
static void clNonce(const ClHeader& H, uint64_t i, uint8_t n[12]) { memcpy(n, H.noncePrefix, 4); for (int k = 0; k < 8; ++k) n[4 + k] = (uint8_t)(i >> (8 * k)); }
static bool clMakeSeg(ClSrc& s, uint64_t i) {
    if (s.segIdx == (int64_t)i) return true;
    uint64_t off = i * (uint64_t)s.H.segSize; uint32_t n = (uint32_t)std::min<uint64_t>(s.H.segSize, s.H.plainSize - off);
    s.seg.resize(n + 16);
    if (!seekTo(s.h, off) || (n && !readAll(s.h, s.seg.data(), n))) return false;
    uint8_t nonce[12], aad[41]; clNonce(s.H, i, nonce); clAad(s.H, i, aad);
    if (!s.g.encrypt(nonce, aad, 41, s.seg.data(), n, s.seg.data() + n)) return false;
    s.segIdx = (int64_t)i; return true;
}
static bool clRead(ClSrc& s, uint64_t off, uint8_t* out, size_t n) {
    while (n) {
        if (off < sizeof(ClHeader)) { size_t t = std::min<size_t>(n, sizeof(ClHeader) - (size_t)off); memcpy(out, (uint8_t*)&s.H + off, t); off += t; out += t; n -= t; continue; }
        uint64_t k = off - sizeof(ClHeader), per = (uint64_t)s.H.segSize + 16, i = k / per, w = k % per;
        if (!clMakeSeg(s, i)) return false;
        if (w >= s.seg.size()) return false;
        size_t t = std::min<size_t>(n, s.seg.size() - (size_t)w); memcpy(out, s.seg.data() + w, t); off += t; out += t; n -= t;
    }
    return true;
}
static bool clFileSha(HANDLE h, uint64_t size, uint8_t out[32]) {
    skc::Sha256 sh; std::vector<uint8_t> b(1 << 20); uint64_t done = 0;
    if (!seekTo(h, 0)) return false;
    while (done < size) { DWORD t = (DWORD)std::min<uint64_t>(b.size(), size - done); if (!readAll(h, b.data(), t)) return false; sh.update(b.data(), t); done += t;
        if (clWaitGood()) return false; }
    sh.final(out); return true;
}
// key slots for a new header: cloud password slot (from cloud.dat) and master-key slot (restore password), as available now
static uint32_t clFillSlots(const ClCfg& k, const uint8_t ck[32], ClHeader& H) {
    uint32_t f = 0; std::vector<uint8_t> salt, w;
    if (skc::hexDec(k.get("pw_salt"), salt) && salt.size() == 16 && skc::hexDec(k.get("ck_by_pw"), w) && w.size() == 60) {
        memcpy(H.pwSalt, salt.data(), 16); H.pwIters = (uint32_t)strtoul(k.get("pw_iters").c_str(), nullptr, 10); memcpy(H.ckByPw, w.data(), 60); f |= CF_PW;
    }
    SkAuth a; uint8_t mk[32];
    if (loadAuth(a) && (a.flags & AF_PASSWORD) && mkByRecovery(a, mk)) {
        if (skc::wrapKey(mk, ck, "SKCK-MK", H.ckByMk)) { memcpy(H.mkId, a.mkId, 8); memcpy(H.mkSalt, a.salt, 16); H.mkIters = a.iters; memcpy(H.mkByPw, a.mkByPw, 60); f |= CF_MK; }
        SecureZeroMemory(mk, 32);
    }
    return f;
}
static bool clPasswordOk(const ClCfg& k) {
    if (!k.get("ck_by_pw").empty()) return true;
    SkAuth a; uint8_t mk[32]; bool ok = loadAuth(a) && (a.flags & AF_PASSWORD) && mkByRecovery(a, mk); SecureZeroMemory(mk, 32); return ok;
}
static std::wstring clPcName() { wchar_t pc[64] = {0}; DWORD n = 64; GetComputerNameW(pc, &n); return pc; }
static std::wstring clStatePath(const SkHeader& S) { return clDir() + L"\\up_" + fromUtf8(hexOf(S.snapId, 16)) + L".state"; }
static std::wstring clFt(uint64_t ft) { return ft ? fmtTime(ft) : L"?"; }
static std::wstring clSz(uint64_t b) { if (b >= (1ull << 30)) return gb(b); wchar_t t[32]; swprintf(t, 32, L"%.1f MB", b / 1048576.0); return t; }
static uint64_t g_clStopAfter = 0;   // CI hook SK_CLOUD_STOP_AFTER=N: stop after N chunks as if the PC went off (state kept)

// upload one snapshot file. 0 ok, 60 not connected, 61 Google access, 62 network / interrupted (continues next time),
// 63 paused too long (battery / metered), 64 no password slot, 9 read error
static int clUploadOne(ClCfg& c, ClCfg& k, const uint8_t ck[32], const std::wstring& path, const SkHeader& S, std::string& outId) {
    ClSrc s; s.h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (s.h == INVALID_HANDLE_VALUE) { epr(L"ERROR: cannot open %ls\n", path.c_str()); return 9; }
    LARGE_INTEGER fsz; GetFileSizeEx(s.h, &fsz); FILETIME mt; GetFileTime(s.h, nullptr, nullptr, &mt);
    uint64_t mtime = (uint64_t)mt.dwHighDateTime << 32 | mt.dwLowDateTime;
    std::wstring stp = clStatePath(S); ClCfg st; std::string session; uint64_t off = 0;
    bool resumed = false;
    std::vector<uint8_t> hb;
    if (clLoadKv(stp, st) && st.get("path") == toUtf8(path) && _strtoui64(st.get("size").c_str(), nullptr, 10) == (uint64_t)fsz.QuadPart &&
        _strtoui64(st.get("mtime").c_str(), nullptr, 10) == mtime && skc::hexDec(st.get("header"), hb) && hb.size() == sizeof(ClHeader) && !st.get("session").empty()) {
        memcpy(&s.H, hb.data(), sizeof(ClHeader));
        uint8_t id[8]; clCkId(ck, id);
        if (memcmp(id, s.H.ckId, 8) == 0 && skc::unwrapKey(ck, s.H.fkByCk, "SKCF", s.fk)) { session = st.get("session"); resumed = true; }
    }
    if (!resumed) {
        memset(&s.H, 0, sizeof(s.H)); memcpy(s.H.magic, CL_MAGIC, 8); s.H.version = 1; s.H.headerSize = sizeof(ClHeader); s.H.segSize = CL_SEG;
        s.H.plainSize = (uint64_t)fsz.QuadPart; s.H.segCount = s.H.plainSize ? (s.H.plainSize + CL_SEG - 1) / CL_SEG : 1;
        pr(L"  checking %ls (SHA-256)...\n", clSz(s.H.plainSize).c_str());
        if (!clFileSha(s.h, s.H.plainSize, s.H.plainSha)) { if (clWaitGood()) return 63; epr(L"ERROR: cannot read %ls\n", path.c_str()); return 9; }
        clCkId(ck, s.H.ckId);
        if (!skc::randomBytes(s.fk, 32) || !skc::randomBytes(s.H.noncePrefix, 4) || !skc::wrapKey(ck, s.fk, "SKCF", s.H.fkByCk)) { epr(L"ERROR: crypto\n"); return 9; }
        s.H.flags = clFillSlots(k, ck, s.H);
        if (!(s.H.flags & (CF_PW | CF_MK))) { epr(L"ERROR: no cloud password and no restore password - a cloud copy could never be opened on another PC. Set one first ('snapkit cloud password').\n"); return 64; }
        s.H.uploadedFt = nowFt(); s.H.snapCreated = S.createdFileTime; memcpy(s.H.snapId, S.snapId, 16); memcpy(s.H.parentId, S.parentId, 16); s.H.volumeSerial = S.volumeSerial;
        wcsncpy(s.H.fileName, nameOf(path).c_str(), 127); wcsncpy(s.H.pc, clPcName().c_str(), 63); wcsncpy(s.H.letter, S.sourceLetter, 7); wcsncpy(s.H.label, S.description, 127);
        skc::hmacSha256(s.fk, 32, &s.H, offsetof(ClHeader, mac), s.H.mac);
    }
    if (!s.g.setKey(s.fk)) { epr(L"ERROR: crypto (AES-GCM)\n"); return 9; }
    s.total = clTotal(s.H);
    std::wstring why;
    auto newSession = [&]() -> int {
        std::string lbl = toUtf8(S.description); if (lbl.size() > 60) lbl.resize(60);
        std::string meta = "{\"name\":\"" + jsonEsc(toUtf8(nameOf(path))) + ".skc\",\"parents\":[\"" + c.get("folder") + "\"],"
            "\"description\":\"SnapKit encrypted snapshot (AES-256) - Developed by Anis Ansari\",\"appProperties\":{\"snapkit\":\"1\","
            "\"snapId\":\"" + hexOf(S.snapId, 16) + "\"," + (isIncremental(S) ? "\"parentId\":\"" + hexOf(S.parentId, 16) + "\"," : std::string()) +
            "\"pc\":\"" + jsonEsc(toUtf8(clPcName())) + "\",\"drive\":\"" + jsonEsc(toUtf8(S.sourceLetter)) + "\",\"created\":\"" + std::to_string(S.createdFileTime) + "\","
            "\"plain\":\"" + std::to_string(s.H.plainSize) + "\",\"label\":\"" + jsonEsc(lbl) + "\"}}";
        std::wstring h = L"Content-Type: application/json; charset=UTF-8\r\nX-Upload-Content-Type: application/octet-stream\r\nX-Upload-Content-Length: " + std::to_wstring(s.total) + L"\r\n";
        ClResp r; int code = clApi(c, L"POST", clEp(L"upload") + L"?uploadType=resumable&fields=id,name,size", h, meta.data(), (DWORD)meta.size(), r);
        if (code != 200 || r.location.empty()) { why = clNetWhy(r); return r.authRc == 61 ? 61 : 62; }
        session = toUtf8(r.location); off = 0;
        st.v.clear(); st.v["path"] = toUtf8(path); st.v["size"] = std::to_string(fsz.QuadPart); st.v["mtime"] = std::to_string(mtime);
        st.v["session"] = session; st.v["header"] = hexOf((uint8_t*)&s.H, sizeof(ClHeader));
        CreateDirectoryW(clDir().c_str(), nullptr); clSaveKv(stp, st);
        return 0;
    };
    // ask Google how many bytes it has: -1 = session gone, -2 = network, -3 = already complete (id set)
    auto queryOffset = [&]() -> int64_t {
        std::wstring h = L"Content-Range: bytes */" + std::to_wstring(s.total) + L"\r\n";
        ClResp r; int code = clHttp(L"PUT", fromUtf8(session), h, nullptr, 0, r);
        if (code == 308) { if (r.range.empty()) return 0; size_t d = r.range.find(L'-'); return d == std::wstring::npos ? 0 : (int64_t)_wtoi64(r.range.c_str() + d + 1) + 1; }
        if (code == 200 || code == 201) { jsonStr(r.body, 0, "id", outId); return -3; }
        if (code == 404 || code == 410) return -1;
        why = clNetWhy(r); return -2;
    };
    if (resumed) {
        int64_t q = queryOffset();
        if (q == -3) { DeleteFileW(stp.c_str()); return 0; }
        if (q == -2) { epr(L"ERROR: %ls\n", why.c_str()); return 62; }
        if (q == -1) { pr(L"  The earlier upload session expired (Google keeps it one week) - starting again.\n"); resumed = false; }
        else { off = (uint64_t)q; pr(L"  Continuing the interrupted upload at %ls of %ls.\n", clSz(off).c_str(), clSz(s.total).c_str()); }
    }
    if (!resumed) {
        if (int rc = newSession()) { epr(L"ERROR: cannot start the upload: %ls\n", why.c_str()); return rc; }
        // the header (with its random keys) is fixed now: the same container bytes are made again after an interruption
    }
    uint32_t chunk = (uint32_t)_wtoi(setting(L"cloudchunkkb", L"8192").c_str());
    { wchar_t e[32] = {0}; if (skHookVar(L"SK_CLOUD_CHUNK_KB", e, 32)) chunk = (uint32_t)_wtoi(e); }
    if (chunk < 256) chunk = 256; chunk = chunk / 256 * 256 * 1024;
    std::vector<uint8_t> buf(chunk);
    int fails = 0, lastPct = -1; uint64_t chunksSent = 0; bool restarted = false;
    while (off < s.total) {
        if (int w = clWaitGood()) return w;
        uint32_t n = (uint32_t)std::min<uint64_t>(chunk, s.total - off);
        if (!clRead(s, off, buf.data(), n)) { epr(L"ERROR: cannot read %ls (changed while uploading?)\n", path.c_str()); return 9; }
        std::wstring h = L"Content-Range: bytes " + std::to_wstring(off) + L"-" + std::to_wstring(off + n - 1) + L"/" + std::to_wstring(s.total) + L"\r\n";
        ClResp r; int code = clHttp(L"PUT", fromUtf8(session), h, buf.data(), n, r);
        if (code == 308) {
            uint64_t got = 0; if (!r.range.empty()) { size_t d = r.range.find(L'-'); if (d != std::wstring::npos) got = (uint64_t)_wtoi64(r.range.c_str() + d + 1) + 1; }
            if (got < off + n) pr(L"  Google kept %ls of this part - sending the rest again.\n", clSz(got > off ? got - off : 0).c_str());
            off = got; fails = 0; ++chunksSent;
        } else if (code == 200 || code == 201) {
            jsonStr(r.body, 0, "id", outId); std::string sz; uint64_t have = s.total;
            if (jsonStr(r.body, 0, "size", sz)) have = _strtoui64(sz.c_str(), nullptr, 10);
            if (have != s.total) { epr(L"ERROR: Google Drive stored %llu bytes, expected %llu.\n", (unsigned long long)have, (unsigned long long)s.total); return 62; }
            off = s.total; ++chunksSent;
        } else if ((code == 404 || code == 410) && !restarted) {
            pr(L"  Upload session lost - starting again.\n"); restarted = true;
            if (int rc = newSession()) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
            continue;
        } else {
            if (code == 401 || code == 403) { std::wstring w; g_clAccess.clear(); if (clRefresh(c, w) == 61) { epr(L"ERROR: %ls\n", w.c_str()); return 61; } }
            if (++fails > 6) { epr(L"ERROR: upload stopped: %ls. It continues from here next time.\n", clNetWhy(r).c_str()); return 62; }
            DWORD wait = std::min<DWORD>(30000, 1000u << (fails - 1));
            pr(L"  Network problem (%ls) - trying again in %lu s.\n", clNetWhy(r).c_str(), wait / 1000);
            Sleep(wait);
            int64_t q = queryOffset();
            if (q == -3) { off = s.total; break; }
            if (q >= 0) off = (uint64_t)q;
            continue;
        }
        int pct = (int)(off * 100 / s.total);
        if (pct != lastPct && !g_opt.quiet) { pr(L"  uploading %d%%  (%ls of %ls)\n", pct, clSz(off).c_str(), clSz(s.total).c_str()); lastPct = pct; }
        if (g_clStopAfter && chunksSent >= g_clStopAfter && off < s.total) { pr(L"  [test] stopped after %llu part(s), as if the PC was switched off.\n", (unsigned long long)chunksSent); return 62; }
    }
    DeleteFileW(stp.c_str());
    return outId.empty() ? 62 : 0;
}

// open a downloaded container: CK from this PC, else the cloud password, else the restore password (master key slot)
static int clOpenHeader(const ClHeader& H, const ClCfg& k, uint8_t fk[32], std::wstring& why) {
    if (memcmp(H.magic, CL_MAGIC, 8) != 0 || H.version != 1 || H.headerSize != sizeof(ClHeader) || H.segSize == 0 || H.segSize > (64u << 20) || H.segCount > (1ull << 40)) { why = L"not a SnapKit cloud copy"; return 65; }
    // sec fix 6 (H6): segment count must match the size (else a segment length underflows before the MAC is checked), and
    // a crafted PBKDF2 iteration count must not hang the engine
    if (H.segCount != (H.plainSize ? (H.plainSize - 1) / H.segSize + 1 : 1) || H.plainSize > (1ull << 50)) { why = L"the copy is damaged or crafted (segment count does not match its size)"; return 65; }
    if (((H.flags & CF_PW) && H.pwIters && (H.pwIters < SKB_PBKDF2_MIN || H.pwIters > SKB_PBKDF2_MAX)) ||
        ((H.flags & CF_MK) && H.mkIters && (H.mkIters < SKB_PBKDF2_MIN || H.mkIters > SKB_PBKDF2_MAX))) { why = L"the copy is damaged or crafted (password key iterations)"; return 65; }
    uint8_t ck[32]; bool have = false;
    std::vector<uint8_t> b;
    if (skc::hexDec(k.get("ck"), b) && b.size() == 32) { uint8_t id[8]; clCkId(b.data(), id); if (memcmp(id, H.ckId, 8) == 0) { memcpy(ck, b.data(), 32); have = true; } }
    if (!have && (H.flags & CF_MK)) {                // same PC after a new cloud key: the recovery key opens the master key
        SkAuth a; uint8_t mk[32];
        if (loadAuth(a) && memcmp(a.mkId, H.mkId, 8) == 0 && mkByRecovery(a, mk)) { have = skc::unwrapKey(mk, H.ckByMk, "SKCK-MK", ck); SecureZeroMemory(mk, 32); }
    }
    if (!have) {
        std::wstring pw;
        if (!envPassword(L"SK_CLOUD_PASSWORD", pw) && !getPassword(pw, L"Cloud password (or restore password) of this copy: ")) {
            why = L"this copy was made on another PC - give its cloud password or restore password (SK_CLOUD_PASSWORD, --password)"; return 20; }
        std::string u = toUtf8(pw); uint8_t kek[32];
        if ((H.flags & CF_PW) && H.pwIters && skc::pbkdf2(u.data(), u.size(), H.pwSalt, 16, H.pwIters, kek, 32) && skc::unwrapKey(kek, H.ckByPw, "SKCK-PW", ck)) have = true;
        if (!have && (H.flags & CF_MK) && H.mkIters && kekFor(pw, H.mkSalt, H.mkIters, kek)) {
            uint8_t mk[32]; if (skc::unwrapKey(kek, H.mkByPw, "SKMK-PW", mk)) { have = skc::unwrapKey(mk, H.ckByMk, "SKCK-MK", ck); SecureZeroMemory(mk, 32); }
        }
        SecureZeroMemory(kek, 32); SecureZeroMemory(&u[0], u.size());
        if (!have) { why = L"wrong password for this cloud copy"; return 20; }
    }
    bool ok = skc::unwrapKey(ck, H.fkByCk, "SKCF", fk); SecureZeroMemory(ck, 32);
    if (!ok) { why = L"the key block of the copy is damaged"; return 65; }
    uint8_t mac[32]; skc::hmacSha256(fk, 32, &H, offsetof(ClHeader, mac), mac);
    if (!skc::ctEqual(mac, H.mac, 32)) { why = L"the header of the copy was changed (authentication failed)"; return 65; }
    return 0;
}
// decrypt container file -> plain file (checked: every GCM tag + SHA-256 + exact size)
static int clDecrypt(const std::wstring& in, const std::wstring& out, const ClCfg& k, ClHeader& H, std::wstring& why) {
    HANDLE hi = CreateFileW(in.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hi == INVALID_HANDLE_VALUE) { why = L"cannot open the download"; return 9; }
    LARGE_INTEGER sz; GetFileSizeEx(hi, &sz);
    int rc = 0; uint8_t fk[32];
    if (!readAll(hi, &H, sizeof(H))) { CloseHandle(hi); why = L"download too short"; return 65; }
    if ((rc = clOpenHeader(H, k, fk, why))) { CloseHandle(hi); return rc; }
    if ((uint64_t)sz.QuadPart != clTotal(H)) { CloseHandle(hi); why = L"the copy has the wrong size (cut or extended)"; return 65; }
    HANDLE ho = CreateFileW(out.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (ho == INVALID_HANDLE_VALUE) { CloseHandle(hi); why = L"cannot write " + out; return 9; }
    skc::Gcm g; g.setKey(fk); SecureZeroMemory(fk, 32);
    skc::Sha256 sh; std::vector<uint8_t> b((size_t)H.segSize + 16);
    for (uint64_t i = 0; i < H.segCount && !rc; ++i) {
        uint32_t n = (uint32_t)std::min<uint64_t>(H.segSize, H.plainSize - i * (uint64_t)H.segSize);
        uint8_t nonce[12], aad[41]; clNonce(H, i, nonce); clAad(H, i, aad);
        if (!readAll(hi, b.data(), n + 16)) { rc = 65; why = L"read error"; break; }
        if (!g.decrypt(nonce, aad, 41, b.data(), n, b.data() + n)) { rc = 65; why = L"part " + std::to_wstring(i + 1) + L" of the copy was changed or damaged (AES-GCM check failed)"; break; }
        sh.update(b.data(), n);
        if (!writeAll(ho, b.data(), n)) { rc = 9; why = L"write error (disk full?)"; break; }
    }
    uint8_t d[32];
    if (!rc) { sh.final(d); if (!skc::ctEqual(d, H.plainSha, 32)) { rc = 65; why = L"SHA-256 of the snapshot does not match"; } }
    FlushFileBuffers(ho); CloseHandle(ho); CloseHandle(hi);
    if (rc) DeleteFileW(out.c_str());
    return rc;
}
static bool clLocalHas(const std::string& snapIdHex, std::wstring* path = nullptr) {
    for (auto& d : allStores()) for (auto& e : listImages(d)) if (hexOf(e.h.snapId, 16) == snapIdHex) { if (path) *path = e.path; return true; }
    return false;
}
static int clPick(const std::vector<ClFile>& files, const std::wstring& sel) {
    std::string s = toUtf8(sel);
    if (!s.empty() && s.size() <= 4 && std::all_of(s.begin(), s.end(), ::isdigit)) { int n = atoi(s.c_str()); return n >= 1 && n <= (int)files.size() ? n - 1 : -1; }
    for (size_t i = 0; i < files.size(); ++i) if (files[i].id == s || (s.size() >= 8 && files[i].snapId.compare(0, s.size(), s) == 0)) return (int)i;
    return -1;
}
static void clAudit(const std::wstring& what, int rc, const std::wstring& detail) {
    auditWrite(L"cloud-" + what, rc == 0 ? L"ok" : L"fail(" + std::to_wstring(rc) + L")", detail);
}
// prune: keep the newest N copies per drive of THIS PC (+ every parent a kept incremental needs). 0 ok
static int clPrune(const ClCfg& c, int keepN, bool dry, bool print) {
    std::vector<ClFile> f; std::wstring why;
    if (int rc = clList(c, f, why)) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
    std::string me = toUtf8(clPcName());
    std::map<std::string, std::vector<size_t>> by;
    for (size_t i = 0; i < f.size(); ++i) if (_stricmp(f[i].pc.c_str(), me.c_str()) == 0) by[f[i].drive].push_back(i);
    std::set<size_t> keepSet;
    for (auto& kv : by) {
        auto& v = kv.second; size_t from = v.size() > (size_t)keepN ? v.size() - keepN : 0;
        for (size_t j = from; j < v.size(); ++j) {
            size_t x = v[j];
            for (int guard = 0; guard < 1000; ++guard) {
                keepSet.insert(x);
                if (f[x].parentId.empty()) break;
                size_t p = f.size(); for (size_t q = 0; q < f.size(); ++q) if (f[q].snapId == f[x].parentId) p = q;
                if (p == f.size()) break; x = p;
            }
        }
    }
    int removed = 0, failed = 0;
    for (auto& kv : by) for (size_t x : kv.second) {
        if (keepSet.count(x)) continue;
        if (dry) { pr(L"  would delete: %ls  %ls  %ls\n", fromUtf8(f[x].drive).c_str(), clFt(f[x].created).c_str(), fromUtf8(f[x].name).c_str()); ++removed; continue; }
        ClResp r; int code = clApi(c, L"DELETE", clEp(L"files") + L"/" + fromUtf8(f[x].id), L"", nullptr, 0, r);
        if (code == 204 || code == 200 || code == 404) { ++removed; pr(L"  deleted from Google Drive: %ls\n", fromUtf8(f[x].name).c_str()); clAudit(L"delete", 0, L"prune " + fromUtf8(f[x].name)); }
        else { ++failed; epr(L"  could not delete %ls: %ls\n", fromUtf8(f[x].name).c_str(), clNetWhy(r).c_str()); }
    }
    if (print || removed || failed) pr(L"Cloud copies: keep the newest %d per drive of this PC: %d %ls%ls.\n", keepN, removed, dry ? L"would be deleted" : L"deleted", failed ? L" (some failed)" : L"");
    return failed ? 62 : 0;
}
// loopback (127.0.0.1) sign-in: Google sends the browser back to this PC with ?code=...
static int clLoopback(const std::string& clientId, std::string& code, std::string& redirect, std::string& verifier, std::wstring& why) {
    WSADATA wd; if (WSAStartup(MAKEWORD(2, 2), &wd)) { why = L"Winsock"; return 62; }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    int alen = sizeof(a);
    if (ls == INVALID_SOCKET || bind(ls, (sockaddr*)&a, sizeof(a)) || listen(ls, 4) || getsockname(ls, (sockaddr*)&a, &alen)) { why = L"cannot listen on 127.0.0.1"; if (ls != INVALID_SOCKET) closesocket(ls); return 62; }
    redirect = "http://127.0.0.1:" + std::to_string(ntohs(a.sin_port));
    uint8_t rnd[32], st[16], h[32]; skc::randomBytes(rnd, 32); skc::randomBytes(st, 16);
    verifier = b64url(rnd, 32); skc::sha256(verifier.data(), verifier.size(), h);
    std::string state = hexOf(st, 16);
    std::wstring url = clEp(L"auth") + L"?client_id=" + fromUtf8(urlEncA(clientId)) + L"&redirect_uri=" + fromUtf8(urlEncA(redirect)) +
        L"&response_type=code&scope=" + urlEnc(CL_SCOPE) + L"&access_type=offline&prompt=consent&state=" + fromUtf8(state) +
        L"&code_challenge=" + fromUtf8(b64url(h, 32)) + L"&code_challenge_method=S256";
    pr(L"Sign in to Google in the browser that opens now. If no browser opens, open this address:\nAUTH-URL: %ls\n", url.c_str());
    wchar_t nb[8] = {0};
    if (!skHookVar(L"SK_CLOUD_NOBROWSER", nb, 8)) {     // shell32 loaded at run time: the engine also runs in WinPE
        typedef HINSTANCE (WINAPI *ShellExec)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
        wchar_t ssys[MAX_PATH]; GetSystemDirectoryW(ssys, MAX_PATH);   // sec fix 18: System32 only
        if (HMODULE sh = LoadLibraryW((std::wstring(ssys) + L"\\shell32.dll").c_str())) { if (auto f = (ShellExec)GetProcAddress(sh, "ShellExecuteW")) f(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL); }
    }
    int timeout = 300; { wchar_t t[16] = {0}; if (skHookVar(L"SK_CLOUD_TIMEOUT", t, 16)) timeout = _wtoi(t); }
    DWORD t0 = GetTickCount(); int rc = 62; why = L"no answer from the browser within " + std::to_wstring(timeout) + L" s";
    while ((GetTickCount() - t0) / 1000 < (DWORD)timeout) {
        fd_set fs; FD_ZERO(&fs); FD_SET(ls, &fs); timeval tv{1, 0};
        if (select(0, &fs, nullptr, nullptr, &tv) <= 0) continue;
        SOCKET cs = accept(ls, nullptr, nullptr); if (cs == INVALID_SOCKET) continue;
        DWORD rto = 5000; setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char*)&rto, sizeof(rto));
        std::string req; char b[2048]; int n;
        while (req.find("\r\n\r\n") == std::string::npos && req.size() < 16384 && (n = recv(cs, b, sizeof(b), 0)) > 0) req.append(b, n);
        std::string line = req.substr(0, req.find("\r\n")), path;
        size_t s1 = line.find(' '), s2 = line.rfind(' ');
        if (s1 != std::string::npos && s2 > s1) path = line.substr(s1 + 1, s2 - s1 - 1);
        auto param = [&](const char* key) -> std::string {
            size_t q = path.find('?'); if (q == std::string::npos) return "";
            std::string qs = "&" + path.substr(q + 1), k2 = std::string("&") + key + "=";
            size_t p = qs.find(k2); if (p == std::string::npos) return "";
            size_t e = qs.find('&', p + 1); return urlDecA(qs.substr(p + k2.size(), e == std::string::npos ? std::string::npos : e - p - k2.size()));
        };
        std::string gotCode = param("code"), gotState = param("state"), err = param("error"), msg;
        bool done = false;
        if (!gotCode.empty() && gotState == state) { code = gotCode; rc = 0; done = true;
            msg = "<h2>SnapKit is connected to your Google Drive.</h2><p>You can close this tab.</p><p dir=\"rtl\">&#1578;&#1605; &#1575;&#1604;&#1575;&#1578;&#1589;&#1575;&#1604;. &#1610;&#1605;&#1603;&#1606;&#1603; &#1573;&#1594;&#1604;&#1575;&#1602; &#1607;&#1584;&#1607; &#1575;&#1604;&#1589;&#1601;&#1581;&#1577;.</p>"; }
        else if (!err.empty() && gotState == state) { rc = 61; why = L"Google sign-in was refused (" + fromUtf8(err) + L")"; done = true; msg = "<h2>SnapKit was not connected.</h2>"; }
        else if (!gotCode.empty()) { msg = "<h2>Wrong sign-in answer (state) - ignored.</h2>"; }
        std::string body = "<html><head><meta charset=\"utf-8\"><title>SnapKit</title></head><body style=\"font-family:sans-serif\">" + (msg.empty() ? std::string("SnapKit") : msg) +
                           "<p style=\"color:#666\">SnapKit - Developed by Anis Ansari</p></body></html>";
        std::string resp = std::string(msg.empty() ? "HTTP/1.1 404 Not Found" : "HTTP/1.1 200 OK") + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " +
                           std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        send(cs, resp.data(), (int)resp.size(), 0); shutdown(cs, SD_SEND); closesocket(cs);
        if (done) break;
    }
    closesocket(ls); WSACleanup();
    return rc;
}
static int clDevice(const std::string& clientId, const std::string& secret, std::string& tokenJson, std::wstring& why) {
    std::string form = "client_id=" + urlEncA(clientId) + "&scope=" + urlEncA(toUtf8(CL_SCOPE));
    ClResp r; int code = clHttp(L"POST", clEp(L"device"), L"Content-Type: application/x-www-form-urlencoded\r\n", form.data(), (DWORD)form.size(), r);
    std::string dc, uc, vu; long long interval = 5, expires = 1800;
    if (code != 200 || !jsonStr(r.body, 0, "device_code", dc) || !jsonStr(r.body, 0, "user_code", uc)) { why = L"device sign-in could not start: " + clNetWhy(r) +
        L" (the OAuth client must be of type 'TVs and Limited Input devices' for --device)"; return code == 0 ? 62 : 61; }
    if (!jsonStr(r.body, 0, "verification_url", vu)) jsonStr(r.body, 0, "verification_uri", vu);
    jsonNum(r.body, 0, "interval", interval); jsonNum(r.body, 0, "expires_in", expires);
    if (interval < 1) interval = 1;
    pr(L"On any phone or PC open  %ls  and enter the code:  %ls\nDEVICE-CODE: %ls\nWaiting for you to allow access...\n", fromUtf8(vu).c_str(), fromUtf8(uc).c_str(), fromUtf8(uc).c_str());
    DWORD t0 = GetTickCount();
    while ((GetTickCount() - t0) / 1000 < (DWORD)expires) {
        Sleep((DWORD)interval * 1000);
        std::string f2 = "client_id=" + urlEncA(clientId) + "&client_secret=" + urlEncA(secret) + "&device_code=" + urlEncA(dc) +
                         "&grant_type=" + urlEncA("urn:ietf:params:oauth:grant-type:device_code");
        ClResp t; int tc = clTokenPost(f2, t);
        if (tc == 200) { tokenJson = t.body; return 0; }
        std::string e; jsonStr(t.body, 0, "error", e);
        if (e == "authorization_pending") continue;
        if (e == "slow_down") { interval += 5; continue; }
        why = e == "access_denied" ? L"access was not allowed on the Google page" : L"device sign-in failed: " + clNetWhy(t);
        return tc == 0 ? 62 : 61;
    }
    why = L"the code expired before access was allowed"; return 61;
}
static std::wstring clMask(const std::string& id) { return fromUtf8(id.size() > 12 ? id.substr(0, 12) + "..." : id); }
static int cmdCloud(const std::vector<std::wstring>& a, const std::wstring& storeOpt, int keepArg, bool yes) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    { wchar_t e[32] = {0}; if (skHookVar(L"SK_CLOUD_STOP_AFTER", e, 32)) g_clStopAfter = _wcstoui64(e, nullptr, 10); }
    ClCfg c, k; bool connected = clLoadKv(clCfgPath(), c) && !c.get("refresh").empty();
    clLoadKv(clKeyPath(), k);
    std::wstring why;
    if (sub == L"api" && !SK_BUILD_IS_TEST) { epr(L"ERROR: the cloud server cannot be changed in this version (Google Drive over https only).\n"); return 1; }   // sec fix 19 (M8)
    if (sub == L"api") { saveSetting(L"cloudapi", a.size() >= 2 ? a[1] : L""); pr(L"Cloud API = %ls\n", clBase().empty() ? L"Google (default)" : clBase().c_str()); return 0; }
    if (sub == L"keep") {
        if (a.size() < 2 || _wtoi(a[1].c_str()) < 1) { pr(L"Cloud copies kept per drive: %ls\n", setting(L"cloudkeep", L"3").c_str()); return a.size() < 2 ? 0 : 1; }
        saveSetting(L"cloudkeep", std::to_wstring(_wtoi(a[1].c_str()))); pr(L"Cloud copies kept per drive: %d\n", _wtoi(a[1].c_str())); return 0;
    }
    if (sub == L"auto") {
        if (a.size() < 2 || (lower(a[1]) != L"on" && lower(a[1]) != L"off")) { epr(L"usage: snapkit cloud auto on|off\n"); return 1; }
        if (lower(a[1]) == L"on" && !connected) { epr(L"ERROR: connect Google Drive first ('snapkit cloud connect').\n"); return 60; }
        saveSetting(L"cloudauto", lower(a[1])); pr(L"Upload after the daily snapshot: %ls\n", lower(a[1]).c_str()); return 0;
    }
    if (sub == L"metered") {
        if (a.size() < 2 || (lower(a[1]) != L"allow" && lower(a[1]) != L"pause")) { epr(L"usage: snapkit cloud metered allow|pause\n"); return 1; }
        saveSetting(L"cloudmetered", lower(a[1])); pr(L"On a metered connection: %ls\n", lower(a[1]).c_str()); return 0;
    }
    if (sub == L"password") {
        uint8_t ck[32]; if (!clLoadKey(k, ck, true)) { epr(L"ERROR: cannot make the cloud key.\n"); return 1; }
        if (a.size() >= 2 && lower(a[1]) == L"clear") { k.v.erase("pw_salt"); k.v.erase("pw_iters"); k.v.erase("ck_by_pw"); clSaveKv(clKeyPath(), k); SecureZeroMemory(ck, 32);
            pr(L"Cloud password removed (copies made before keep it).\n"); clAudit(L"password", 0, L"clear"); return 0; }
        std::wstring pw;
        if (!envPassword(L"SK_CLOUD_PASSWORD", pw)) {
            std::wstring b2; if (!stdinIsConsole() || !readHidden(L"New cloud password: ", pw) || !readHidden(L"Repeat it: ", b2) || pw != b2) { epr(L"ERROR: give the cloud password in SK_CLOUD_PASSWORD (or type it twice).\n"); return 1; }
        }
        if (pw.size() < 8) { epr(L"ERROR: the cloud password needs at least 8 characters.\n"); return 1; }
        uint8_t salt[16], kek[32], w[60]; std::string u = toUtf8(pw);
        skc::randomBytes(salt, 16);
        if (!skc::pbkdf2(u.data(), u.size(), salt, 16, PBKDF2_ITERS, kek, 32) || !skc::wrapKey(kek, ck, "SKCK-PW", w)) { epr(L"ERROR: crypto\n"); return 1; }
        k.v["pw_salt"] = hexOf(salt, 16); k.v["pw_iters"] = std::to_string(PBKDF2_ITERS); k.v["ck_by_pw"] = hexOf(w, 60);
        SecureZeroMemory(kek, 32); SecureZeroMemory(ck, 32); SecureZeroMemory(&u[0], u.size());
        if (!clSaveKv(clKeyPath(), k)) { epr(L"ERROR: cannot save the cloud key.\n"); return 1; }
        pr(L"Cloud password set. Keep it safe: on a new PC it opens the cloud copies (made from now on).\n"); clAudit(L"password", 0, L"set");
        return 0;
    }
    if (sub == L"connect") {
        std::wstring cid, sec;
        if (!envPassword(L"SK_CLOUD_CLIENT_ID", cid)) cid = fromUtf8(c.get("client_id"));
        if (!envPassword(L"SK_CLOUD_SECRET", sec)) sec = fromUtf8(c.get("client_secret"));
        for (size_t i = 1; i + 1 < a.size(); ++i) { if (a[i] == L"--client-id") cid = a[i + 1]; if (a[i] == L"--client-secret") sec = a[i + 1]; }
        bool device = std::find(a.begin(), a.end(), L"--device") != a.end();
        if (cid.empty()) { epr(L"ERROR: give the OAuth client id of YOUR Google Cloud project (--client-id or SK_CLOUD_CLIENT_ID; see the README 'Google Drive copy').\n"); return 1; }
        if (cid.find(L".apps.googleusercontent.com") == std::wstring::npos && clBase().empty()) { epr(L"ERROR: that does not look like a Google OAuth client id (it ends with .apps.googleusercontent.com).\n"); return 1; }
        uint8_t ck[32]; if (!clLoadKey(k, ck, true)) { epr(L"ERROR: cannot make the cloud key.\n"); return 1; }
        SecureZeroMemory(ck, 32);
        { std::wstring pw; if (envPassword(L"SK_CLOUD_PASSWORD", pw) && k.get("ck_by_pw").empty()) { std::vector<std::wstring> pa = {L"password"}; if (int rc = cmdCloud(pa, storeOpt, keepArg, yes)) return rc; clLoadKv(clKeyPath(), k); } }
        std::string tokenJson; int rc;
        if (device) rc = clDevice(toUtf8(cid), toUtf8(sec), tokenJson, why);
        else {
            std::string code, redirect, verifier;
            rc = clLoopback(toUtf8(cid), code, redirect, verifier, why);
            if (!rc) {
                std::string form = "code=" + urlEncA(code) + "&client_id=" + urlEncA(toUtf8(cid)) + "&client_secret=" + urlEncA(toUtf8(sec)) +
                                   "&redirect_uri=" + urlEncA(redirect) + "&grant_type=authorization_code&code_verifier=" + urlEncA(verifier);
                ClResp r; int tc = clTokenPost(form, r);
                if (tc == 200) tokenJson = r.body; else { rc = tc ? 61 : 62; why = L"Google refused the sign-in code: " + clNetWhy(r); }
            }
        }
        std::string refresh, access;
        if (!rc) { jsonStr(tokenJson, 0, "refresh_token", refresh); jsonStr(tokenJson, 0, "access_token", access);
                   if (refresh.empty()) { rc = 61; why = L"Google gave no refresh token - remove SnapKit at myaccount.google.com/permissions and connect again"; } }
        if (rc) { epr(L"ERROR: %ls\n", why.c_str()); clAudit(L"connect", rc, why); return rc; }
        c.v["client_id"] = toUtf8(cid); c.v["client_secret"] = toUtf8(sec); c.v["refresh"] = refresh; g_clAccess = access;
        if (!clSaveKv(clCfgPath(), c)) { epr(L"ERROR: cannot save the Google sign-in.\n"); return 1; }
        if ((rc = clEnsureFolder(c, why))) { epr(L"ERROR: connected, but %ls\n", why.c_str()); clAudit(L"connect", rc, why); return rc; }
        pr(L"Connected to Google Drive (folder \"%ls\"; SnapKit can see only its own files there). Sign-in stored encrypted (Windows DPAPI).\n", CL_FOLDERW);
        if (!clPasswordOk(k)) pr(L"NOTE: set a cloud password ('snapkit cloud password') or a restore password - otherwise a cloud copy can be opened only on this PC.\n");
        clAudit(L"connect", 0, device ? L"device code" : L"browser (127.0.0.1)");
        return 0;
    }
    if (sub == L"status") {
        int nPending = 0; WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW((clDir() + L"\\up_*.state").c_str(), &fd);
        if (fh != INVALID_HANDLE_VALUE) { do ++nPending; while (FindNextFileW(fh, &fd)); FindClose(fh); }
        bool pwSlot = !k.get("ck_by_pw").empty(), rp = clPasswordOk(k) && !pwSlot;
        if (g_opt.tsv) { pr(L"%ls\t%ls\t%ls\t%ls\t%ls\t%d\t%ls\n", connected ? L"connected" : L"not connected", setting(L"cloudkeep", L"3").c_str(), setting(L"cloudauto", L"off").c_str(),
                            pwSlot ? L"cloudpw" : rp ? L"restorepw" : L"nopw", fromUtf8(c.get("client_id")).c_str(), nPending, setting(L"cloudmetered", L"pause").c_str()); return connected ? 0 : 1; }
        pr(L"Google Drive copy: %ls\n", connected ? L"CONNECTED" : L"not connected");
        if (!c.get("client_id").empty()) pr(L"OAuth client: %ls (your own Google Cloud project)\n", clMask(c.get("client_id")).c_str());
        if (connected) pr(L"Folder: %ls (id %ls)\n", CL_FOLDERW, fromUtf8(c.get("folder")).c_str());
        pr(L"Keep per drive: %ls   After daily snapshot: %ls   Metered connection: %ls\n", setting(L"cloudkeep", L"3").c_str(), setting(L"cloudauto", L"off").c_str(), setting(L"cloudmetered", L"pause").c_str());
        pr(L"Opens on a new PC with: %ls\n", pwSlot ? L"the cloud password" : rp ? L"the restore password" : L"NOTHING YET - set a cloud password ('snapkit cloud password')");
        if (nPending) pr(L"Interrupted uploads waiting to continue: %d\n", nPending);
        if (!setting(L"cloudlast", L"").empty()) pr(L"Last upload: %ls\n", setting(L"cloudlast", L"").c_str());
        return connected ? 0 : 1;
    }
    if (sub == L"disconnect") {
        if (!c.get("refresh").empty()) {
            std::string form = "token=" + urlEncA(c.get("refresh")); ClResp r;
            int code = clHttp(L"POST", clEp(L"revoke"), L"Content-Type: application/x-www-form-urlencoded\r\n", form.data(), (DWORD)form.size(), r);
            pr(code == 200 ? L"Google access revoked.\n" : L"Could not reach Google to revoke the access (%ls) - remove SnapKit at myaccount.google.com/permissions.\n", clNetWhy(r).c_str());
        }
        DeleteFileW(clCfgPath().c_str()); saveSetting(L"cloudauto", L"off");
        WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW((clDir() + L"\\up_*.state").c_str(), &fd);
        if (fh != INVALID_HANDLE_VALUE) { do DeleteFileW((clDir() + L"\\" + fd.cFileName).c_str()); while (FindNextFileW(fh, &fd)); FindClose(fh); }
        pr(L"Disconnected. The copies stay in your Google Drive (folder \"%ls\"); the cloud key stays on this PC so they still open here.\n", CL_FOLDERW);
        clAudit(L"disconnect", 0, L"");
        return 0;
    }
    // ---- the rest needs a connection
    if (!connected) { epr(L"ERROR: not connected to Google Drive ('snapkit cloud connect').\n"); return 60; }
    if (sub == L"list") {
        std::vector<ClFile> f;
        if (int rc = clList(c, f, why)) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
        if (!g_opt.tsv) pr(L"SnapKit copies in Google Drive (folder \"%ls\"):\n  #  Created           PC              Drive Type  Size       Local Label\n", CL_FOLDERW);
        for (size_t i = 0; i < f.size(); ++i) {
            bool local = clLocalHas(f[i].snapId);
            if (g_opt.tsv) pr(L"%zu\t%ls\t%ls\t%ls\t%ls\t%llu\t%ls\t%ls\t%ls\t%ls\n", i + 1, fromUtf8(f[i].id).c_str(), clFt(f[i].created).c_str(), fromUtf8(f[i].pc).c_str(),
                              fromUtf8(f[i].drive).c_str(), (unsigned long long)f[i].size, f[i].parentId.empty() ? L"full" : L"inc", local ? L"local" : L"cloud-only",
                              fromUtf8(f[i].snapId).c_str(), fromUtf8(f[i].label).c_str());
            else pr(L"%3zu  %-17ls %-15ls %-5ls %-5ls %-10ls %-5ls %ls\n", i + 1, clFt(f[i].created).c_str(), fromUtf8(f[i].pc).c_str(), fromUtf8(f[i].drive).c_str(),
                    f[i].parentId.empty() ? L"full" : L"inc", clSz(f[i].size).c_str(), local ? L"yes" : L"no", fromUtf8(f[i].label).c_str());
        }
        if (!g_opt.tsv) pr(L"%zu copy(ies). Download one with 'snapkit cloud download <#>'.\n", f.size());
        return 0;
    }
    if (sub == L"prune") {
        bool dry = g_opt.dryRun; int n = keepArg > 0 ? keepArg : _wtoi(setting(L"cloudkeep", L"3").c_str()); if (n < 1) n = 3;
        int rc = clPrune(c, n, dry, true); return rc;
    }
    if (sub == L"delete") {
        if (a.size() < 2) { epr(L"usage: snapkit cloud delete <#|id>\n"); return 1; }
        std::vector<ClFile> f; if (int rc = clList(c, f, why)) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
        int i = clPick(f, a[1]); if (i < 0) { epr(L"ERROR: no cloud copy %ls (see 'snapkit cloud list').\n", a[1].c_str()); return 6; }
        for (auto& x : f) if (x.parentId == f[i].snapId) { epr(L"ERROR: a newer incremental copy in the cloud is based on this one - delete that one first.\n"); return 25; }
        ClResp r; int code = clApi(c, L"DELETE", clEp(L"files") + L"/" + fromUtf8(f[i].id), L"", nullptr, 0, r);
        int rc = (code == 204 || code == 200) ? 0 : 62;
        pr(rc ? L"Delete failed: %ls\n" : L"Deleted from Google Drive.%ls\n", rc ? clNetWhy(r).c_str() : L"");
        clAudit(L"delete", rc, fromUtf8(f[i].name)); return rc;
    }
    if (sub == L"upload") {
        if (a.size() < 2) { epr(L"usage: snapkit cloud upload <#|file|latest> [--max-wait s] [--background]\n"); return 1; }
        uint8_t ck[32]; if (!clLoadKey(k, ck, true)) { epr(L"ERROR: cannot read the cloud key.\n"); return 1; }
        if (!clPasswordOk(k)) { epr(L"ERROR: no cloud password and no restore password - a cloud copy could never be opened on another PC. Set one first ('snapkit cloud password').\n"); clAudit(L"upload", 64, a[1]); return 64; }
        setBackgroundPriority();
        HANDLE mx = CreateMutexW(adminSa(), TRUE, L"Global\\SnapKitCloudUpload");
        if (mx && GetLastError() == ERROR_ALREADY_EXISTS) { pr(L"Another cloud upload is running - it will do this work.\n"); CloseHandle(mx); return 0; }
        // which local snapshots: one, or "latest" = the newest snapshot of every drive
        std::vector<ImgEntry> all = listImages(allStores());
        if (!storeOpt.empty()) { auto v = listImages(readStores(storeOpt)); all.insert(all.end(), v.begin(), v.end()); }
        std::vector<std::wstring> targets;
        if (lower(a[1]) == L"latest" || lower(a[1]) == L"new") {
            std::map<uint64_t, ImgEntry> newest;
            auto wanted = [&](const SkHeader& h) { if (g_opt.forDrive.empty()) return true;
                for (auto& d : splitDrives(g_opt.forDrive)) if (_wcsnicmp(d.c_str(), h.sourceLetter, 1) == 0) return true; return false; };
            for (auto& e : all) if (e.h.complete && wanted(e.h) && (!newest.count(e.h.volumeSerial) || newest[e.h.volumeSerial].h.createdFileTime < e.h.createdFileTime)) newest[e.h.volumeSerial] = e;
            for (auto& kv : newest) targets.push_back(kv.second.path);
            if (targets.empty()) { pr(L"No snapshots to upload.\n"); if (mx) CloseHandle(mx); return 0; }
        } else targets.push_back(pickImage(readStores(storeOpt), a[1]));
        int rc = clEnsureFolder(c, why);
        std::vector<ClFile> cloud;
        if (!rc) rc = clList(c, cloud, why);
        if (rc) { epr(L"ERROR: %ls\n", why.c_str()); clAudit(L"upload", rc, why); if (mx) CloseHandle(mx); return rc; }
        std::set<std::string> inCloud; for (auto& f : cloud) inCloud.insert(f.snapId);
        int worst = 0, done = 0, skipped = 0;
        for (auto& t : targets) {
            SkHeader H; bool sane = false; if (!imageHeader(t, H, &sane)) { epr(L"ERROR: %ls is not a snapshot.\n", t.c_str()); worst = 9; continue; }
            if (!sane) { epr(L"ERROR: %ls is damaged or crafted - not uploaded.\n", t.c_str()); worst = SK_RC_MALFORMED; continue; }   // sec fix 6
            // chain: the parents an incremental needs go first (when not in the cloud yet)
            std::vector<std::pair<std::wstring, SkHeader>> chain = {{t, H}};
            for (int guard = 0; guard < 1000 && isIncremental(chain.back().second); ++guard) {
                std::string pid = hexOf(chain.back().second.parentId, 16); bool found = false;
                if (inCloud.count(pid)) break;
                for (auto& e : all) if (hexOf(e.h.snapId, 16) == pid) { chain.push_back({e.path, e.h}); found = true; break; }
                if (!found) { epr(L"ERROR: the parent snapshot of %ls is missing - cannot upload a usable copy.\n", nameOf(t).c_str()); worst = 66; chain.clear(); break; }
            }
            for (size_t i = chain.size(); i-- > 0;) {
                auto& p = chain[i]; std::string sid = hexOf(p.second.snapId, 16);
                if (inCloud.count(sid)) { pr(L"Already in Google Drive: %ls\n", nameOf(p.first).c_str()); ++skipped; continue; }
                pr(L"Uploading %ls  (%ls %ls%ls) encrypted to Google Drive...\n", nameOf(p.first).c_str(), p.second.sourceLetter, fmtTime(p.second.createdFileTime).c_str(),
                   i + 1 < chain.size() || isIncremental(p.second) ? (i ? L", parent of the next" : L", incremental") : L"");
                std::string id; int r1 = clUploadOne(c, k, ck, p.first, p.second, id);
                clAudit(L"upload", r1, nameOf(p.first) + (id.empty() ? L"" : L" -> " + fromUtf8(id)));
                if (r1) {
                    worst = r1;
                    if (r1 == 62 || r1 == 63) pr(r1 == 63 ? L"Upload paused (battery / metered). It continues from here next time.\n" : L"Upload interrupted. It continues from here next time ('snapkit cloud upload %ls').\n", a[1].c_str());
                    if (r1 == 61) notifyUser(L"Google Drive copy failed: the Google sign-in expired or was removed - connect again in SnapKit.", false);
                    break;
                }
                inCloud.insert(sid); ++done;
                pr(L"Uploaded: %ls (Google Drive id %ls)\n", nameOf(p.first).c_str(), fromUtf8(id).c_str());
                saveSetting(L"cloudlast", fmtTime(nowFt()) + L"  " + nameOf(p.first));
            }
            if (worst == 61 || worst == 62 || worst == 63) break;
        }
        SecureZeroMemory(ck, 32);
        if (!worst && done) { int n = keepArg > 0 ? keepArg : _wtoi(setting(L"cloudkeep", L"3").c_str()); if (n < 1) n = 3; clPrune(c, n, false, false); }
        pr(L"Cloud upload: %d uploaded, %d already there%ls.\n", done, skipped, worst ? L", NOT complete" : L"");
        if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
        return worst;
    }
    if (sub == L"download") {
        if (a.size() < 2) { epr(L"usage: snapkit cloud download <#|id> [--store <X:|folder>]\n"); return 1; }
        std::vector<ClFile> f; if (int rc = clList(c, f, why)) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
        int i = clPick(f, a[1]); if (i < 0) { epr(L"ERROR: no cloud copy %ls (see 'snapkit cloud list').\n", a[1].c_str()); return 6; }
        std::vector<size_t> chain = {(size_t)i};
        for (int guard = 0; guard < 1000 && !f[chain.back()].parentId.empty(); ++guard) {
            std::string pid = f[chain.back()].parentId; if (clLocalHas(pid)) break;
            size_t p = f.size(); for (size_t q = 0; q < f.size(); ++q) if (f[q].snapId == pid) p = q;
            if (p == f.size()) { epr(L"ERROR: the parent of this incremental copy is neither in the cloud nor on this PC.\n"); return 66; }
            chain.push_back(p);
        }
        std::wstring finalPath; int rc = 0;
        std::vector<std::wstring> fetched;     // sec fix 5: only files that came from the (authenticated) cloud copy get sealed
        for (size_t j = chain.size(); j-- > 0 && !rc;) {
            const ClFile& x = f[chain[j]];
            std::wstring have;
            if (clLocalHas(x.snapId, &have)) { pr(L"Already in the local store: %ls\n", have.c_str()); if (j == 0) finalPath = have; continue; }
            // sec fix 8 (H7): the Drive file id becomes part of a file name: only Google's id characters are accepted
            bool idOk = !x.id.empty() && x.id.size() <= 200;
            for (char ch : x.id) if (!(isalnum((unsigned char)ch) || ch == '-' || ch == '_')) idOk = false;
            if (!idOk) { epr(L"ERROR: cloud copy has an invalid file id - refused (nothing written).\n"); rc = SK_RC_UNSAFE; break; }
            std::wstring dir = resolveStoreDir(storeOpt, fromUtf8(x.drive));
            std::wstring part = dir + L"\\" + fromUtf8(x.id) + L".skc.part";
            HANDLE h = CreateFileW(part.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, 0, nullptr);
            if (h == INVALID_HANDLE_VALUE) { epr(L"ERROR: cannot write in %ls\n", dir.c_str()); rc = 9; break; }
            LARGE_INTEGER psz; GetFileSizeEx(h, &psz); uint64_t got = (uint64_t)psz.QuadPart;
            if (got > x.size) { SetFilePointer(h, 0, nullptr, FILE_BEGIN); SetEndOfFile(h); got = 0; }
            if (got) pr(L"  Continuing the interrupted download at %ls.\n", clSz(got).c_str());
            pr(L"Downloading %ls (%ls)...\n", fromUtf8(x.name).c_str(), clSz(x.size).c_str());
            int fails = 0;
            while (got < x.size) {
                LARGE_INTEGER e; e.QuadPart = (LONGLONG)got; SetFilePointerEx(h, e, nullptr, FILE_BEGIN); SetEndOfFile(h);
                ClResp r; uint64_t sunk = 0;
                int code = clApi(c, L"GET", clEp(L"files") + L"/" + fromUtf8(x.id) + L"?alt=media", L"Range: bytes=" + std::to_wstring(got) + L"-\r\n", nullptr, 0, r, h, &sunk);
                if (code == 200 && got) { got = 0; continue; }   // server ignored Range: start again from 0
                if (code == 200 || code == 206) { got += sunk; if (sunk == 0 && ++fails > 6) { rc = 62; break; } continue; }
                if (++fails > 6) { epr(L"ERROR: download stopped: %ls. It continues from here next time.\n", clNetWhy(r).c_str()); rc = 62; break; }
                got += sunk; Sleep(std::min<DWORD>(30000, 1000u << (fails - 1)));
            }
            CloseHandle(h);
            if (rc) break;
            ClHeader CH; std::wstring tmp = dir + L"\\" + fromUtf8(x.id) + L".cloudtmp";
            rc = clDecrypt(part, tmp, k, CH, why);
            if (rc) { epr(L"ERROR: %ls\n", why.c_str()); if (rc == 65) DeleteFileW(part.c_str()); break; }
            // sec fix 8 (H7): the snapshot's file name from the cloud header must be a safe plain name ending in .ski (no "..",
            // no drive / stream ':', no device name); anything else is stored under the Drive id instead
            CH.fileName[127] = 0;
            std::wstring name = CH.fileName;
            if (!skSafeNameW(name) || name.size() < 5 || _wcsicmp(name.c_str() + name.size() - 4, L".ski") != 0) {
                if (!name.empty()) epr(L"WARNING: the cloud copy's file name \"%ls\" is not a safe snapshot name - stored as %ls.ski\n", skShowName(name).c_str(), fromUtf8(x.id).c_str());
                name = fromUtf8(x.id) + L".ski";
            }
            std::wstring dst = dir + L"\\" + name;
            if (fileExists(dst)) { dst = dir + L"\\" + name.substr(0, name.rfind(L'.')) + L"-cloud.ski"; }
            if (!MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) { epr(L"ERROR: cannot place %ls\n", dst.c_str()); DeleteFileW(tmp.c_str()); rc = 9; break; }
            DeleteFileW(part.c_str());
            pr(L"  decrypted and checked (AES-256-GCM + SHA-256): %ls\n", dst.c_str());
            clAudit(L"download", 0, fromUtf8(x.name) + L" -> " + dst);
            if (j == 0) finalPath = dst;
            fetched.push_back(dst);
        }
        if (rc) { clAudit(L"download", rc, a[1] + L" " + why); return rc; }
        pr(L"Verifying %ls\n", finalPath.c_str());
        // sec fix 5: the cloud copy is authenticated (AES-GCM + HMAC under the cloud key), so a snapshot sealed on another PC
        // (new PC restoring from Drive) or made before the seal is checked LENIENT and then sealed for this PC
        bool ok = processImage(finalPath, INVALID_HANDLE_VALUE, nullptr, false, AM_LENIENT);
        if (!ok) { epr(L"FAILED: the downloaded snapshot does not verify.\n"); return g_lastErr ? g_lastErr : 8; }
        if (g_procSeal != SS_OK) {
            std::wstring serr; int n = 0;
            for (auto& p : fetched) { if (!sealImageFile(p, serr)) { epr(L"WARNING: %ls could not be sealed for this PC (%ls).\n", nameOf(p).c_str(), serr.c_str()); break; } ++n; }
            if (serr.empty() && n) pr(L"  sealed for this PC (the cloud copy was authenticated with your cloud key)\n");
        }
        pr(L"OK - the snapshot is back in the local store. Restore it like any other ('snapkit list', then 'snapkit restore <#>').\n");
        return 0;
    }
    epr(L"usage: snapkit cloud connect [--client-id ID] [--client-secret S] [--device] | status | password [clear] | upload <#|file|latest> [--max-wait s]\n"
        L"       | list [--tsv] | download <#|id> [--store X:] | prune [--keep N] [--dry-run] | delete <#|id> | keep N | auto on|off | metered allow|pause | disconnect\n");
    return 1;
}
// after a scheduled (daily) snapshot: start the upload in its own low-priority process when "cloud auto" is on
static void cloudAfterSnapshot(const std::vector<std::wstring>& drives) {
    if (lower(setting(L"cloudauto", L"off")) != L"on" || !fileExists(clCfgPath())) return;
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring fd; for (auto& d : drives) { if (!fd.empty()) fd += L","; fd += d; }
    std::wstring line = L"\"" + std::wstring(exe) + L"\" cloud upload latest --quiet" + (fd.empty() ? L"" : L" --for \"" + fd + L"\"");
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, &line[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS | IDLE_PRIORITY_CLASS, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); pr(L"Google Drive copy: upload started in the background.\n");
    }
}
#else
static int cmdCloud(const std::vector<std::wstring>&, const std::wstring&, int, bool) { return 1; }
static void cloudAfterSnapshot(const std::vector<std::wstring>&) {}
#endif

// ---------------------------------------------------------------- 0.6 feature 6: LAN console (one PC sees and manages every SnapKit PC on the office LAN)
// Agent: "snapkit agent run" inside the light boot task "SnapKit LAN Agent" (SYSTEM, idle priority, no driver, one
// thread, sleeps in select()). It answers discovery on UDP 47610 and encrypted commands on TCP 47611. No internet,
// no cloud, no server.
// Pairing: "snapkit agent pair" (GUI: Office console -> "Allow an office console") shows a one-time code on THAT PC
// (8 letters, 10 minutes, 5 tries). The console types it once ("snapkit console pair <pc> <code>"). Both sides mix the
// code with random nonces from both sides + a salt (PBKDF2-HMAC-SHA256, 100k) and prove it with HMAC; then both keep the
// same 32-byte key (HMAC of the transcript), DPAPI-encrypted. The code itself never crosses the network.
// Every command: a new connection, fresh nonces from both sides -> session key = HMAC-SHA256(K, transcript) -> every
// frame AES-256-GCM (Windows CNG) with a per-direction counter nonce: frames cannot be read, changed, replayed or
// moved to another connection; a wrong key is refused before any command runs.
// Firewall (setup / "agent on"): inbound rules for the agent ports, Private + Domain profiles only (never Public),
// remote addresses = local subnet only.
// sec fix 13 (audit M1, 2026-12-17): the agent is OFF until the user presses "Allow an office console" (setup no longer
// turns it on; "agent refresh" at setup / update keeps it on only when a console is paired or a code is active). The
// agent itself (not only the firewall) answers only private addresses (10/8, 172.16/12, 192.168/16, 169.254/16, this PC)
// on networks Windows does not mark Public. Every connection gets its own thread (at most 16, at most 4 per address)
// and 3 s to say who it is, so silent connections cannot block the console. Discovery answers only "SnapKit agent here"
// with a tag that only a console paired with this PC can recognise (no name, no version, no id), never a bigger
// packet than the question, and at most 4 answers per second per address. A console changes a paired PC's stored
// address only after that PC proved the pairing key at the new address.
// sec fix 14 (audit M2, 2026-12-17): protocol SKLAN2. Pairing AND every command connection run an ephemeral ECDH P-256
// exchange (Windows CNG). Pairing: kp = PBKDF2(code, transcript incl. both ECDH points), km = HMAC(SHA-256(ECDH
// secret), kp): the proofs and the long-term key K come from km, so a recorded pairing gives nothing to guess against
// (the ECDH secret is missing); only someone actively in the middle during the 10 minutes could try codes offline,
// and the code is now 12 characters (60 bits: ABCD-EFGH-JKLM), out of reach. Session key = HMAC(K, transcript incl.
// both ephemeral points + SHA-256 of the ephemeral ECDH secret): forward secrecy - a K stolen later cannot open
// recorded sessions (restore passwords included). Pairings made by older versions (SKLAN1) must be made again.
// sec fix 15 (audit M3, 2026-12-17): fewer SYSTEM powers for a paired console. "snapshot --store" takes only a store
// that already exists on that PC (its number in 'snapkit stores', or the same store folder / drive / NAS share), never a
// free path: a console can no longer send a whole-disk image to its own share (nor make the PC's machine account log
// on to a foreign server - the path is compared as text before anything touches the network). Remote restore password
// tries: after 5 wrong ones in a row the PC refuses remote restores for 15 minutes (kept in agent.dat, so a restart of
// the agent does not reset it), raises an alert (alerts.log, popup, Telegram when set up) and writes the audit log.
#if SKF_LAN
#include <iphlpapi.h>
static const wchar_t* LAN_TASK = L"SnapKit LAN Agent";
static const wchar_t* LAN_FW = L"SnapKit LAN Agent";
static const int LAN_UDP = 47610, LAN_TCP = 47611, LAN_PAIR_ITERS = 100000;
static std::wstring lanDir() { wchar_t b[MAX_PATH] = {0}; return skHookVar(L"SK_LAN_DIR", b, MAX_PATH) ? std::wstring(b) : pdDir(); }
static std::wstring lanName() {
    wchar_t b[128] = {0}; if (skHookVar(L"SK_LAN_NAME", b, 128)) return b;
    DWORD n = 128; GetComputerNameW(b, &n); return b;
}
static std::wstring lanAgentPath() { return lanDir() + L"\\agent.dat"; }
static std::wstring lanConsolePath() { return lanDir() + L"\\console.dat"; }
static bool lanSave(const std::wstring& path, const ClCfg& c) { CreateDirectoryW(pdDir().c_str(), nullptr); CreateDirectoryW(lanDir().c_str(), nullptr); return clSaveKv(path, c); }
static std::string lanHexS(const std::wstring& w) { std::string u = toUtf8(w); return u.empty() ? "-" : hexOf((const uint8_t*)u.data(), u.size()); }
static std::wstring lanUnhexS(const std::string& h) { std::vector<uint8_t> b; if (h == "-" || !skc::hexDec(h, b)) return L""; return fromUtf8(std::string(b.begin(), b.end())); }
static std::string lanRand(size_t n) { std::vector<uint8_t> b(n); skc::randomBytes(b.data(), n); return hexOf(b.data(), n); }
static std::vector<std::string> lanSplit(const std::string& s, char sep) {
    std::vector<std::string> v; size_t st = 0;
    while (true) { size_t e = s.find(sep, st); if (e == std::string::npos) { v.push_back(s.substr(st)); break; } v.push_back(s.substr(st, e - st)); st = e + 1; }
    return v;
}
static bool lanHex(const std::string& s, size_t bytes) { if (s.size() != bytes * 2) return false; for (char c : s) if (!isxdigit((unsigned char)c)) return false; return true; }
static std::string lanNormCode(const std::wstring& w) {   // "abcd-efgh" -> "ABCDEFGH" (0->O 1->I 8->B like base32Dec)
    std::string r;
    for (wchar_t c : w) { if (c == L'-' || c == L' ') continue; char u = (char)towupper(c); if (u == '0') u = 'O'; if (u == '1') u = 'I'; if (u == '8') u = 'B'; r += u; }
    return r;
}
static void lanMac(const uint8_t k[32], const std::string& label, const std::string& data, uint8_t out[32]) { std::string m = label + "|" + data; skc::hmacSha256(k, 32, m.data(), m.size(), out); }
static std::string lanVer() { return toUtf8(SK_VER); }

// ---- framing (u32 little-endian length + bytes) and the encrypted session
static bool lanSendAll(SOCKET s, const char* p, size_t n) { while (n) { int k = send(s, p, (int)std::min<size_t>(n, 65536), 0); if (k <= 0) return false; p += k; n -= (size_t)k; } return true; }
static bool lanRecvAll(SOCKET s, char* p, size_t n) { while (n) { int k = recv(s, p, (int)std::min<size_t>(n, 65536), 0); if (k <= 0) return false; p += k; n -= (size_t)k; } return true; }
static bool lanSendFrame(SOCKET s, const std::string& b) { uint32_t n = (uint32_t)b.size(); return lanSendAll(s, (const char*)&n, 4) && (n == 0 || lanSendAll(s, b.data(), n)); }
static bool lanRecvFrame(SOCKET s, std::string& b, uint32_t maxLen) {
    uint32_t n = 0; if (!lanRecvAll(s, (char*)&n, 4) || n > maxLen) return false;
    b.assign(n, '\0'); return n == 0 || lanRecvAll(s, &b[0], n);
}
struct LanSess { uint8_t key[32]; uint64_t sent = 0, got = 0; bool agent = false; };
static void lanNonce(bool fromAgent, uint64_t ctr, uint8_t n[12]) { memcpy(n, fromAgent ? "A2C:" : "C2A:", 4); memcpy(n + 4, &ctr, 8); }
static bool lanSeal(LanSess& s, const std::string& plain, std::string& out) {
    skc::Gcm g; if (!g.setKey(s.key)) return false;
    uint8_t n[12], tag[16]; lanNonce(s.agent, s.sent++, n);
    out = plain.empty() ? std::string(" ") : plain;
    if (!g.encrypt(n, "SKLAN2", 6, (uint8_t*)&out[0], out.size(), tag)) return false;
    out.append((const char*)tag, 16); return true;
}
static bool lanOpen(LanSess& s, const std::string& in, std::string& plain) {
    if (in.size() < 17) return false;
    skc::Gcm g; if (!g.setKey(s.key)) return false;
    uint8_t n[12]; lanNonce(!s.agent, s.got, n);
    plain = in.substr(0, in.size() - 16);
    if (!g.decrypt(n, "SKLAN2", 6, (uint8_t*)&plain[0], plain.size(), (const uint8_t*)in.data() + in.size() - 16)) { plain.clear(); return false; }
    ++s.got; return true;
}
// sec fix 14: session key from the long-term key K AND the ephemeral ECDH secret of this connection (forward secrecy)
static void lanSessKey(const uint8_t K[32], const std::string& tr, const uint8_t zh[32], uint8_t out[32]) {
    lanMac(K, "SKLAN2-SESSION", tr + "|" + hexOf(zh, 32), out);
}
static bool lanPoint(const std::string& hex, uint8_t pt[64]) { std::vector<uint8_t> b; if (!lanHex(hex, 64) || !skc::hexDec(hex, b) || b.size() != 64) return false; memcpy(pt, b.data(), 64); return true; }
static const size_t LAN_CODE_LEN = 12;     // sec fix 14: 12 characters = 60 bits (was 8 = 40 bits)
static void lanTimeouts(SOCKET s, DWORD ms) { setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof(ms)); setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&ms, sizeof(ms)); }
static bool lanWsa() { static bool ok = false; if (!ok) { WSADATA w; ok = WSAStartup(MAKEWORD(2, 2), &w) == 0; } return ok; }

// ---- sec fix 13 (M1): which networks the agent answers, connection limits, discovery tag
static CRITICAL_SECTION g_lanCs, g_lanCntCs; static bool g_lanCsInit = false;   // g_lanCs: commands + agent.dat; g_lanCntCs: counters + caches
static void lanLockInit() { if (!g_lanCsInit) { InitializeCriticalSection(&g_lanCs); InitializeCriticalSection(&g_lanCntCs); g_lanCsInit = true; } }
struct LanLock { CRITICAL_SECTION* c; explicit LanLock(CRITICAL_SECTION* x) : c(x) { lanLockInit(); EnterCriticalSection(c); } ~LanLock() { LeaveCriticalSection(c); } };
static bool lanIsLoop(uint32_t addrNet) { return (ntohl(addrNet) >> 24) == 127; }
static bool lanIsPrivate(uint32_t addrNet) {
    uint32_t a = ntohl(addrNet);
    return (a >> 24) == 127 || (a >> 24) == 10 || (a & 0xFFF00000u) == 0xAC100000u || (a & 0xFFFF0000u) == 0xC0A80000u || (a & 0xFFFF0000u) == 0xA9FE0000u;
}
typedef ULONG (WINAPI *LanGaaFn)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
typedef DWORD (WINAPI *LanGbiFn)(IPAddr, PDWORD);
static HMODULE lanIphlp() {   // iphlpapi.dll from System32 by full path (never from the program's folder)
    static HMODULE h = nullptr; if (!h) { wchar_t sy[MAX_PATH]; GetSystemDirectoryW(sy, MAX_PATH); h = LoadLibraryW((std::wstring(sy) + L"\\iphlpapi.dll").c_str()); } return h;
}
// adapter ("{GUID}") a packet from 'remote' arrives on; own = remote is one of this PC's own addresses
static std::string lanAdapterFor(uint32_t remote, bool& own) {
    own = false; HMODULE h = lanIphlp(); if (!h) return "";
    auto gaa = (LanGaaFn)GetProcAddress(h, "GetAdaptersAddresses"); auto gbi = (LanGbiFn)GetProcAddress(h, "GetBestInterface");
    if (!gaa) return "";
    ULONG sz = 32768; std::vector<uint8_t> b; bool ok = false;
    for (int i = 0; i < 3 && !ok; ++i) { b.assign(sz, 0); ok = gaa(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, (PIP_ADAPTER_ADDRESSES)b.data(), &sz) == NO_ERROR; }
    if (!ok) return "";
    DWORD idx = 0; if (gbi) gbi((IPAddr)remote, &idx);
    std::string byIdx;
    for (auto* a = (PIP_ADAPTER_ADDRESSES)b.data(); a; a = a->Next) {
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next)
            if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET && ((sockaddr_in*)u->Address.lpSockaddr)->sin_addr.s_addr == remote) { own = true; return a->AdapterName ? a->AdapterName : ""; }
        if (a->IfIndex == idx && a->AdapterName) byIdx = a->AdapterName;
    }
    return byIdx;
}
// Windows network category of an adapter: 0 Public, 1 Private, 2 Domain, -1 unknown (Network List Manager)
static int lanCategory(const std::string& adapter) {
    if (adapter.empty()) return -1;
    std::wstring w = fromUtf8(adapter); GUID want;
    if (CLSIDFromString(&w[0], &want) != NOERROR) return -1;
    static const GUID CLSID_NLM = {0xDCB00C01, 0x570F, 0x4A9B, {0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}};
    static const GUID IID_NLM   = {0xDCB00000, 0x570F, 0x4A9B, {0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}};
    HRESULT hi = CoInitializeEx(nullptr, COINIT_MULTITHREADED); int cat = -1;
    INetworkListManager* m = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_NLM, nullptr, CLSCTX_ALL, IID_NLM, (void**)&m)) && m) {
        IEnumNetworkConnections* e = nullptr;
        if (SUCCEEDED(m->GetNetworkConnections(&e)) && e) {
            INetworkConnection* c = nullptr; ULONG got = 0;
            while (cat < 0 && e->Next(1, &c, &got) == S_OK && c) {
                GUID g;
                if (SUCCEEDED(c->GetAdapterId(&g)) && IsEqualGUID(g, want)) {
                    INetwork* n = nullptr;
                    if (SUCCEEDED(c->GetNetwork(&n)) && n) { NLM_NETWORK_CATEGORY k; if (SUCCEEDED(n->GetCategory(&k))) cat = (int)k; n->Release(); }
                }
                c->Release(); c = nullptr;
            }
            e->Release();
        }
        m->Release();
    }
    if (SUCCEEDED(hi)) CoUninitialize();
    return cat;
}
// may the agent answer this address? (private address, this PC, or a network Windows does not call Public)
static bool lanNetAllowed(uint32_t remote, std::wstring& why) {
    if (lanIsLoop(remote)) return true;
    if (!lanIsPrivate(remote)) { why = L"not a private office address"; return false; }
    bool own = false; std::string ad = lanAdapterFor(remote, own);
    int cat = -1;
    {   static std::map<std::string, std::pair<DWORD, int>> cache;   // adapter -> (tick, category), 30 s
        LanLock lk(&g_lanCntCs);
        auto it = cache.find(ad);
        if (it != cache.end() && GetTickCount() - it->second.first < 30000) cat = it->second.second;
        else { LeaveCriticalSection(&g_lanCntCs); cat = lanCategory(ad); EnterCriticalSection(&g_lanCntCs); cache[ad] = { GetTickCount(), cat }; }
    }
#if SK_BUILD_IS_TEST
    { wchar_t t[16] = {0}; if (GetEnvironmentVariableW(L"SK_LAN_TEST_CATEGORY", t, 16)) cat = _wcsicmp(t, L"public") == 0 ? 0 : 1; }   // TEST builds only
#endif
    if (cat == 0) { why = L"the network is marked Public in Windows"; return false; }
    return true;
}
// discovery tag: only a console that knows this agent (paired) can tell which PC answered
static std::string lanHereTag(const std::string& agentId, const std::string& nonce) {
    uint8_t m[32]; std::string d = "SKLAN1-HERE|" + nonce; skc::hmacSha256((const uint8_t*)agentId.data(), agentId.size(), d.data(), d.size(), m);
    return hexOf(m, 8);
}
static bool lanRateOk(uint32_t from) {   // discovery answers: at most 4 per second per address, 20 per second in all
    static std::map<uint32_t, std::pair<DWORD, int>> per; static DWORD allSec = 0; static int all = 0;
    LanLock lk(&g_lanCntCs);
    DWORD sec = GetTickCount() / 1000;
    if (sec != allSec) { allSec = sec; all = 0; }
    if (per.size() > 256) per.clear();
    auto& e = per[from]; if (e.first != sec) { e.first = sec; e.second = 0; }
    if (e.second >= 4 || all >= 20) return false;
    ++e.second; ++all; return true;
}

// ---- agent side ------------------------------------------------------------------------------------------------
static std::string lanAgentId(ClCfg& c) {
    if (!lanHex(c.get("id"), 16)) { c.v["id"] = lanRand(16); lanSave(lanAgentPath(), c); }
    return c.get("id");
}
static std::wstring lanExe() { wchar_t e[MAX_PATH]; GetModuleFileNameW(nullptr, e, MAX_PATH); return e; }
// run SnapKit itself (same exe) with arguments; an optional restore password goes by environment only
static int lanSelf(const std::wstring& args, std::string& out, const std::wstring& pw = L"") {
    if (!pw.empty()) { std::string u = toUtf8(pw); SetEnvironmentVariableW(L"SK_PASSWORD", (L"hex:" + fromUtf8(hexOf((const uint8_t*)u.data(), u.size()))).c_str()); }
    int rc = runProcess(L"\"" + lanExe() + L"\" " + args, &out);
    SetEnvironmentVariableW(L"SK_PASSWORD", nullptr);
    return rc;
}
struct LanJob { HANDLE h = nullptr; std::wstring what, by; int rc = -1; uint64_t when = 0; };
static LanJob g_lanJob;
static void lanJobPoll() {
    if (!g_lanJob.h) return;
    if (WaitForSingleObject(g_lanJob.h, 0) != WAIT_OBJECT_0) return;
    DWORD c = 1; GetExitCodeProcess(g_lanJob.h, &c); CloseHandle(g_lanJob.h); g_lanJob.h = nullptr; g_lanJob.rc = (int)c;
    auditWrite(L"console", c == 0 ? L"ok" : L"fail(" + std::to_wstring(c) + L")", g_lanJob.what + L" finished (from " + g_lanJob.by + L")");
}
static bool lanJobStart(const std::wstring& args, const std::wstring& what, const std::wstring& by, const std::wstring& pw) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE lg = CreateFileW((lanDir() + L"\\console-job.log").c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, 0, nullptr);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = lg; si.hStdError = lg; si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + lanExe() + L"\" " + args;
    if (!pw.empty()) { std::string u = toUtf8(pw); SetEnvironmentVariableW(L"SK_PASSWORD", (L"hex:" + fromUtf8(hexOf((const uint8_t*)u.data(), u.size()))).c_str()); }
    BOOL ok = CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS, nullptr, nullptr, &si, &pi);
    SetEnvironmentVariableW(L"SK_PASSWORD", nullptr);
    if (lg != INVALID_HANDLE_VALUE) CloseHandle(lg);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) return false;
    CloseHandle(pi.hThread);
    g_lanJob.h = pi.hProcess; g_lanJob.what = what; g_lanJob.by = by; g_lanJob.rc = -1; g_lanJob.when = nowFt();
    auditWrite(L"console", L"ok", what + L" started (from " + by + L")");
    return true;
}
static std::wstring lanOsName() {
    HKEY k; wchar_t b[256] = {0}; DWORD n = sizeof(b) - 2, t = 0; std::wstring r = L"Windows";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, L"ProductName", nullptr, &t, (BYTE*)b, &n) == ERROR_SUCCESS) r = b;
        RegCloseKey(k);
    }
    BOOL wow = FALSE; IsWow64Process(GetCurrentProcess(), &wow);
#ifdef _WIN64
    r += L" 64-bit";
#else
    r += wow ? L" 64-bit" : L" 32-bit";
#endif
    return r;
}
static std::vector<std::string> lanTail(const std::wstring& path, size_t n) {
    std::vector<uint8_t> b; std::vector<std::string> v;
    if (!readBytes(path, b, 4u << 20)) return v;
    std::string s(b.begin(), b.end());
    for (auto& l : lanSplit(s, '\n')) { std::string x = l; while (!x.empty() && (x.back() == '\r' || x.back() == ' ')) x.pop_back(); if (!x.empty()) v.push_back(x); }
    if (v.size() > n) v.erase(v.begin(), v.end() - (long)n);
    return v;
}
static std::string g_lanHealth; static DWORD g_lanHealthAt = 0;
static std::string lanStatus() {
    std::string o, list; auto add = [&](const char* k, const std::wstring& v) { std::wstring c = v; for (auto& ch : c) if (ch == L'\t' || ch == L'\r' || ch == L'\n') ch = L' '; o += std::string(k) + "\t" + toUtf8(c) + "\n"; };
    add("name", lanName()); add("ver", SK_VER); add("os", lanOsName());
    lanSelf(L"list --tsv", list);
    size_t count = 0; std::wstring last;
    for (auto& l : lanSplit(list, '\n')) { auto f = lanSplit(l, '\t'); if (f.size() >= 5 && !f[0].empty() && isdigit((unsigned char)f[0][0])) { ++count; last = fromUtf8(f[1] + "  " + f[2] + "  " + f[4]); } }
    add("snapshots", std::to_wstring(count)); add("last", last);
    std::string tmp;
    add("shield", lower(setting(L"shield", L"off")) == L"on" ? L"on" : L"off");
    add("watch", lower(setting(L"watch", L"off")) == L"on" ? L"on" : L"off");
    add("rescue", lanSelf(L"rescue status", tmp) == 0 ? L"on" : L"off");
    add("password", lanSelf(L"password status", tmp) == 0 ? L"set" : L"none");
    if (g_lanHealth.empty() || GetTickCount() - g_lanHealthAt > 600000) {   // SMART is read at most every 10 minutes
        std::string h; lanSelf(L"health --tsv", h);
        int worst = -1; static const char* N[] = {"OK", "UNKNOWN", "WARNING", "FAILING"};
        for (auto& l : lanSplit(h, '\n')) { auto f = lanSplit(l, '\t'); if (f.size() >= 2) for (int i = 0; i < 4; ++i) if (f[1] == N[i] && i > worst) worst = i; }
        g_lanHealth = worst < 0 ? "UNKNOWN" : N[worst]; g_lanHealthAt = GetTickCount();
    }
    add("health", fromUtf8(g_lanHealth));
    auto al = lanTail(pdDir() + L"\\alerts.log", 100000);
    add("alerts", std::to_wstring(al.size())); add("lastalert", al.empty() ? L"" : fromUtf8(al.back()));
    lanJobPoll();
    if (g_lanJob.h) add("job", L"running: " + g_lanJob.what);
    else if (g_lanJob.rc >= 0) add("job", (g_lanJob.rc == 0 ? L"done: " : L"FAILED (" + std::to_wstring(g_lanJob.rc) + L"): ") + g_lanJob.what);
    else add("job", L"idle");
    return o;
}
static bool lanDriveArg(const std::string& s) { return s.size() == 2 && isalpha((unsigned char)s[0]) && s[1] == ':'; }
// sec fix 15: a store named by the console must be one of THIS PC's stores ("" = refused). Accepts the number shown
// by 'snapkit stores' (1, 2, ...), "X:" (= X:\snapkit), or the same folder / NAS share text. Compared as text first,
// so a foreign \\server\share is refused before anything opens it.
static std::wstring lanStoreOf(const std::string& want) {
    auto st = allStores();
    if (!want.empty() && want.size() <= 3 && want.find_first_not_of("0123456789") == std::string::npos) {
        int n = atoi(want.c_str()); return n >= 1 && n <= (int)st.size() ? st[(size_t)n - 1] : L"";
    }
    std::wstring w = fromUtf8(want);
    while (w.size() > 3 && (w.back() == L'\\' || w.back() == L'/')) w.pop_back();
    if (w.size() == 2 && w[1] == L':') w = normLetter(w) + L"\\" + STORE_DIR;
    else if (w.size() == 3 && w[1] == L':' && w[2] == L'\\') w = normLetter(w.substr(0, 2)) + L"\\" + STORE_DIR;
    if (isUnc(w)) { std::wstring k = lower(nasStoreDir(w)); for (auto& d : st) if (isUnc(d) && lower(d) == k) return d; return L""; }
    if (w.size() < 3 || w[1] != L':' || w.find(L"..") != std::wstring::npos) return L"";
    std::wstring vw = volumeOf(w); if (vw.empty()) return L"";
    std::wstring kw = lower(vw + w.substr(3));
    for (auto& d : st) {
        if (isUnc(d)) continue;
        std::wstring kd = (d.size() >= 3 && d[1] == L':') ? lower(volumeOf(d) + d.substr(3)) : lower(d);
        if (kd == kw) return d;
    }
    return L"";
}
// sec fix 15: remote restore password lockout (5 wrong in a row -> 15 minutes), state in agent.dat
static const int LAN_PW_TRIES = 5; static const uint64_t LAN_PW_LOCK = 15ull * 60 * 10000000ull;
static uint64_t lanPwLockedUntil() { ClCfg c; clLoadKv(lanAgentPath(), c); uint64_t u = _strtoui64(c.get("rpw_lock").c_str(), nullptr, 10); return u > nowFt() ? u : 0; }
static int lanPwFailed(const std::wstring& by) {                  // returns the number of wrong tries in a row
    ClCfg c; clLoadKv(lanAgentPath(), c);
    int n = atoi(c.get("rpw_fail").c_str()) + 1;
    if (n >= LAN_PW_TRIES) {
        c.v["rpw_lock"] = std::to_string(nowFt() + LAN_PW_LOCK); c.v["rpw_fail"] = "0";
        lanSave(lanAgentPath(), c);
        std::wstring text = L"OFFICE CONSOLE: " + std::to_wstring(LAN_PW_TRIES) + L" wrong restore passwords in a row from " + by +
                            L". Remote restores of this PC are blocked for 15 minutes. If this was not you, check the office console PC.";
        watchLog(text); notifyUser(text, true);
        auditWrite(L"console", L"fail(77)", L"remote restore locked for 15 minutes after " + std::to_wstring(LAN_PW_TRIES) + L" wrong passwords (from " + by + L")");
        return n;
    }
    c.v["rpw_fail"] = std::to_string(n); lanSave(lanAgentPath(), c);
    return n;
}
static void lanPwOk() { ClCfg c; clLoadKv(lanAgentPath(), c); if (!c.get("rpw_fail").empty() || !c.get("rpw_lock").empty()) { c.v.erase("rpw_fail"); c.v.erase("rpw_lock"); lanSave(lanAgentPath(), c); } }
static bool lanSafePath(const std::string& s) { return !s.empty() && s.size() < 260 && s.find('"') == std::string::npos && s.find('\n') == std::string::npos; }
// one command from a paired console; returns "<rc>\n<body>"
static std::string lanDo(const std::vector<std::string>& a, const std::wstring& by) {
    std::string cmd = a.empty() ? "" : a[0], out;
    auto res = [](int rc, const std::string& body) { return std::to_string(rc) + "\n" + body; };
    if (cmd == "ping") return res(0, "pong " + lanVer());
    if (cmd == "status") return res(0, lanStatus());
    if (cmd == "list") { int rc = lanSelf(L"list --tsv", out); return res(rc, out); }
    if (cmd == "alerts") {
        size_t n = a.size() > 1 ? (size_t)std::max(1, atoi(a[1].c_str())) : 50; std::string b;
        for (auto& l : lanTail(pdDir() + L"\\alerts.log", n)) b += l + "\n";
        return res(0, b);
    }
    if (cmd == "health") { int rc = lanSelf(L"health", out); return res(rc == 32 || rc == 33 ? 0 : rc, out); }
    if (cmd == "report") {
        std::wstring f = lanDir() + L"\\console-report-" + fromUtf8(lanRand(4)) + L".pdf";
        int rc = lanSelf(L"report \"" + f + L"\" --lang " + (a.size() > 1 && a[1] == "ar" ? L"ar" : L"en"), out);
        std::vector<uint8_t> b; bool ok = rc == 0 && readBytes(f, b, 16u << 20); DeleteFileW(f.c_str());
        return ok ? res(0, std::string(b.begin(), b.end())) : res(rc ? rc : 9, out);
    }
    lanJobPoll();
    if (cmd == "snapshot" || cmd == "restore") {
        if (g_lanJob.h) return res(75, toUtf8(L"This PC is busy: " + g_lanJob.what + L" is still running."));
    }
    if (cmd == "snapshot") {   // snapshot [drives...] [--store <s>]
        std::wstring drives, store;
        for (size_t i = 1; i < a.size(); ++i) {
            if (a[i] == "--store" && i + 1 < a.size()) {   // sec fix 15: only a store of this PC, never a free path
                if (!lanSafePath(a[i + 1])) return res(1, "bad store");
                store = lanStoreOf(a[++i]);
                if (store.empty()) {
                    auditWrite(L"console", L"fail(78)", L"snapshot refused: '" + fromUtf8(a[i]) + L"' is not a snapshot store of this PC (from " + by + L")");
                    return res(78, "Refused: that is not a snapshot store of this PC. Use the number of one of its stores (Stores and disks on that PC), or leave it empty for the usual store.");
                }
            }
            else if (lanDriveArg(a[i])) drives += (drives.empty() ? L"" : L" ") + fromUtf8(a[i]);
            else return res(1, "bad drive " + a[i]);
        }
        std::wstring args = L"create " + (drives.empty() ? std::wstring(L"auto") : drives) + L" --tag manual --background --desc \"Office console\"" + (store.empty() ? L"" : L" --store \"" + store + L"\"");
        if (!lanJobStart(args, L"snapshot " + (drives.empty() ? std::wstring(L"auto") : drives), by, L"")) return res(9, "could not start the snapshot");
        return res(0, "started");
    }
    if (cmd == "restore") {    // restore <#> <password-hex> [target]
        if (a.size() < 3 || a[1].empty() || a[1].find_first_not_of("0123456789") != std::string::npos) return res(1, "usage: restore <#> <password> [target]");
        std::wstring pw = lanUnhexS(a[2]);
        if (uint64_t until = lanPwLockedUntil()) {   // sec fix 15: too many wrong passwords - wait
            uint64_t mins = (until - nowFt()) / 600000000ull + 1;
            auditWrite(L"console", L"fail(77)", L"restore " + fromUtf8(a[1]) + L" refused: remote restore locked (from " + by + L")");
            if (!pw.empty()) SecureZeroMemory(&pw[0], pw.size() * sizeof(wchar_t));
            return res(77, "Too many wrong restore passwords. Remote restores of this PC are blocked for " + std::to_string(mins) + " more minute(s).");
        }
        if (lanSelf(L"password status", out) != 0) { auditWrite(L"console", L"fail(75)", L"restore " + fromUtf8(a[1]) + L" refused: no restore password (from " + by + L")");
            return res(75, "No restore password is set on this PC. Set one on that PC first - a remote restore always needs it."); }
        out.clear();
        if (pw.empty() || lanSelf(L"password check", out, pw) != 0) {
            auditWrite(L"console", L"fail(20)", L"restore " + fromUtf8(a[1]) + L" wrong password (from " + by + L")");
            int n = lanPwFailed(by);
            if (n >= LAN_PW_TRIES) return res(77, "Wrong restore password. That was the " + std::to_string(LAN_PW_TRIES) + "th wrong one in a row: remote restores of this PC are now blocked for 15 minutes.");
            return res(20, "Wrong restore password (" + std::to_string(LAN_PW_TRIES - n) + " more tr" + (LAN_PW_TRIES - n == 1 ? "y" : "ies") + " before a 15-minute block).");
        }
        lanPwOk();
        std::string list; lanSelf(L"list --tsv", list); std::string drive;
        for (auto& l : lanSplit(list, '\n')) { auto f = lanSplit(l, '\t'); if (f.size() >= 3 && f[0] == a[1]) drive = f[2]; }
        if (drive.empty()) return res(6, "No snapshot #" + a[1] + " on this PC.");
        wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH);
        std::string target = a.size() > 3 ? a[3] : "";
        if (!target.empty() && !lanDriveArg(target)) return res(1, "bad target");
        if (_wcsnicmp(fromUtf8(target.empty() ? drive : target).c_str(), win, 2) == 0) {
            int rc = lanSelf(L"restore-at-boot", out);
            auditWrite(L"console", rc == 0 ? L"ok" : L"fail(" + std::to_wstring(rc) + L")", L"restore " + fromUtf8(a[1]) + L" (Windows drive) -> restore at next start (from " + by + L")");
            return res(rc, rc == 0 ? "The Windows drive cannot be restored while Windows runs. That PC now opens SnapKit Restore at its next restart (the restore password is asked there).\n" + out : out);
        }
        std::wstring args = L"restore " + fromUtf8(a[1]) + L" --yes" + (target.empty() ? L"" : L" --target " + fromUtf8(target));
        if (!lanJobStart(args, L"restore #" + fromUtf8(a[1]) + L" (" + fromUtf8(target.empty() ? drive : target) + L")", by, pw)) return res(9, "could not start the restore");
        SecureZeroMemory(&pw[0], pw.size() * sizeof(wchar_t));
        return res(0, "started");
    }
    return res(1, "unknown command");
}
static void lanServe(SOCKET c, const std::string& ip) {
    lanTimeouts(c, 3000);                    // sec fix 13: 3 s to say who it is (was 20 s, one connection at a time)
    std::string f; if (!lanRecvFrame(c, f, 4096)) return;
    auto t = lanSplit(f, ' ');
    if (t.size() >= 2 && t[0] == "SKLAN1") { lanSendFrame(c, "SKLAN1 ERR update"); return; }   // a console with an older SnapKit
    if (t.size() < 2 || t[0] != "SKLAN2") return;
    ClCfg cfg; std::string aid;
    { LanLock lk(&g_lanCs); clLoadKv(lanAgentPath(), cfg); aid = lanAgentId(cfg); }
    uint8_t epkC[64], epkA[64], zh[32];
    if (t[1] == "PAIR" && t.size() >= 6 && lanHex(t[2], 16) && lanHex(t[3], 32) && lanPoint(t[4], epkC)) {   // PAIR cid nc epkC name
        std::wstring cname = lanUnhexS(t[5]);
        std::string code = cfg.get("code"); uint64_t exp = _strtoui64(cfg.get("code_exp").c_str(), nullptr, 10);
        if (code.empty() || nowFt() > exp) { lanSendFrame(c, "SKLAN2 ERR nocode"); return; }
        skc::Ecdh eph;
        if (!eph.generate(epkA) || !eph.agree(epkC, zh)) { lanSendFrame(c, "SKLAN2 ERR key"); return; }
        std::string na = lanRand(32), salt = lanRand(16);
        if (!lanSendFrame(c, "SKLAN2 PCHAL " + aid + " " + na + " " + salt + " " + hexOf(epkA, 64) + " " + lanHexS(lanName()))) return;
        lanTimeouts(c, 10000);               // the console computes PBKDF2 (slow PCs: about a second)
        std::string g; if (!lanRecvFrame(c, g, 4096)) return;
        auto p = lanSplit(g, ' ');
        std::string tr = t[2] + "|" + aid + "|" + t[3] + "|" + na + "|" + salt + "|" + t[4] + "|" + hexOf(epkA, 64);
        uint8_t kp[32], km[32], want[32], got[32] = {0}; std::vector<uint8_t> gb2;
        skc::pbkdf2(code.data(), code.size(), (const uint8_t*)tr.data(), tr.size(), LAN_PAIR_ITERS, kp, 32);
        lanMac(zh, "SKLAN2-PAIR", hexOf(kp, 32), km);       // the code alone is not enough: the ECDH secret is mixed in
        lanMac(km, "SKLAN2-PAIR-C", tr, want);
        bool ok = p.size() >= 3 && p[0] == "SKLAN2" && p[1] == "PPROOF" && skc::hexDec(p[2], gb2) && gb2.size() == 32;
        if (ok) { memcpy(got, gb2.data(), 32); ok = skc::ctEqual(want, got, 32); }
        LanLock lk(&g_lanCs);
        ClCfg cur; clLoadKv(lanAgentPath(), cur);   // re-read: the admin may have made a new code meanwhile
        if (!ok) {
            int tries = atoi(cur.get("code_tries").c_str()) + 1;
            if (tries >= 5) { cur.v.erase("code"); cur.v.erase("code_exp"); cur.v.erase("code_tries"); } else cur.v["code_tries"] = std::to_string(tries);
            lanSave(lanAgentPath(), cur);
            auditWrite(L"console", L"fail(73)", L"pairing with a wrong code from " + cname + L" (" + fromUtf8(ip) + L")" + (tries >= 5 ? L" - code cancelled after 5 tries" : L""));
            lanSendFrame(c, "SKLAN2 ERR badcode"); SecureZeroMemory(kp, 32); SecureZeroMemory(km, 32); SecureZeroMemory(zh, 32); Sleep(1000); return;
        }
        uint8_t K[32], proofA[32]; lanMac(km, "SKLAN2-KEY", tr, K); lanMac(km, "SKLAN2-PAIR-A", tr, proofA);
        cur.v.erase("code"); cur.v.erase("code_exp"); cur.v.erase("code_tries");
        cur.v["c." + t[2]] = hexOf(K, 32) + "|" + t[5] + "|" + std::to_string(nowFt()) + "|2";
        lanSave(lanAgentPath(), cur);
        lanSendFrame(c, "SKLAN2 POK " + hexOf(proofA, 32) + " " + lanHexS(lanName()));
        auditWrite(L"console", L"ok", L"paired with office console " + cname + L" (" + fromUtf8(ip) + L")");
        SecureZeroMemory(kp, 32); SecureZeroMemory(km, 32); SecureZeroMemory(K, 32); SecureZeroMemory(zh, 32);
        return;
    }
    if (t[1] == "HELLO" && t.size() >= 5 && lanHex(t[2], 16) && lanHex(t[3], 32) && lanPoint(t[4], epkC)) {   // HELLO cid nc epkC
        std::string e = cfg.get(("c." + t[2]).c_str());
        auto ev = lanSplit(e, '|'); std::vector<uint8_t> K;
        if (e.empty() || !skc::hexDec(ev[0], K) || K.size() != 32) { lanSendFrame(c, "SKLAN2 ERR unpaired"); return; }
        if (ev.size() < 4 || ev[3] != "2") { lanSendFrame(c, "SKLAN2 ERR repair"); return; }   // made by an older version: pair again
        std::wstring by = (ev.size() > 1 ? lanUnhexS(ev[1]) : L"?") + L" " + fromUtf8(ip);
        skc::Ecdh eph;
        if (!eph.generate(epkA) || !eph.agree(epkC, zh)) { lanSendFrame(c, "SKLAN2 ERR key"); return; }
        std::string na = lanRand(32);
        if (!lanSendFrame(c, "SKLAN2 CHAL " + aid + " " + na + " " + hexOf(epkA, 64))) return;
        LanSess s; s.agent = true; lanSessKey(K.data(), t[2] + "|" + aid + "|" + t[3] + "|" + na + "|" + t[4] + "|" + hexOf(epkA, 64), zh, s.key);
        SecureZeroMemory(zh, 32);
        std::string ef, req;
        lanTimeouts(c, 5000);
        if (!lanRecvFrame(c, ef, 1u << 20)) return;
        if (!lanOpen(s, ef, req)) { auditWrite(L"console", L"fail(72)", L"refused a command that was not made with the pairing key (" + fromUtf8(ip) + L")"); Sleep(1000); return; }
        lanTimeouts(c, 120000);              // authenticated: a report / status may take a while
        auto args = lanSplit(req, '\n');
        std::string resp;
        LanLock lk(&g_lanCs);                // one command at a time (jobs, agent.dat)
        if (!args.empty() && args[0] == "unpair") {
            ClCfg cur; clLoadKv(lanAgentPath(), cur); cur.v.erase("c." + t[2]); lanSave(lanAgentPath(), cur);
            auditWrite(L"console", L"ok", L"unpaired by office console " + by);
            resp = "0\nunpaired";
        } else resp = lanDo(args, by);
        std::string out; if (lanSeal(s, resp, out)) lanSendFrame(c, out);
        SecureZeroMemory(s.key, 32); SecureZeroMemory(K.data(), K.size());
        return;
    }
    lanSendFrame(c, "SKLAN2 ERR what");
}
struct LanConn { SOCKET s; std::string ip; uint32_t addr; };
static volatile LONG g_lanActive = 0, g_lanServed = 0;
static std::map<uint32_t, int> g_lanPerIp;
static DWORD WINAPI lanConnThread(LPVOID p) {
    std::unique_ptr<LanConn> c((LanConn*)p);
    lanServe(c->s, c->ip); shutdown(c->s, SD_SEND); closesocket(c->s);
    { LanLock lk(&g_lanCntCs); if (--g_lanPerIp[c->addr] <= 0) g_lanPerIp.erase(c->addr); }
    InterlockedIncrement(&g_lanServed); InterlockedDecrement(&g_lanActive);
    return 0;
}
static int lanAgentRun(int tcpPort, int udpPort, int forSeconds) {
    std::wstring mxName = L"Global\\SnapKitLanAgent-" + std::to_wstring(tcpPort);
    HANDLE mx = CreateMutexW(adminSa(), TRUE, mxName.c_str());
    if (mx && GetLastError() == ERROR_ALREADY_EXISTS) { pr(L"The LAN agent is already running (port %d).\n", tcpPort); CloseHandle(mx); return 0; }
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    if (!lanWsa()) { epr(L"ERROR: Winsock\n"); return 1; }
    lanLockInit();
    HRESULT hi = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    std::string aid; { LanLock lk(&g_lanCs); ClCfg c; clLoadKv(lanAgentPath(), c); aid = lanAgentId(c); }
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    BOOL one = TRUE;
    setsockopt(u, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&one, sizeof(one)); setsockopt(l, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&one, sizeof(one));
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons((u_short)udpPort); bool okU = bind(u, (sockaddr*)&a, sizeof(a)) == 0;
    a.sin_port = htons((u_short)tcpPort); bool okT = bind(l, (sockaddr*)&a, sizeof(a)) == 0 && listen(l, 16) == 0;
    if (!okU || !okT) { epr(L"ERROR: cannot listen on UDP %d / TCP %d (another program uses it?)\n", udpPort, tcpPort); closesocket(u); closesocket(l); if (mx) CloseHandle(mx); return 1; }
    pr(L"SnapKit LAN agent \"%ls\" listening: discovery UDP %d, commands TCP %d (encrypted, paired consoles only, private networks only).\n", lanName().c_str(), udpPort, tcpPort);
    DWORD start = GetTickCount(); int refusedNet = 0, refusedBusy = 0; std::wstring why;
    while (!(forSeconds > 0 && (GetTickCount() - start) / 1000 >= (DWORD)forSeconds)) {
        fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs); FD_SET(l, &rs);
        timeval tv{1, 0};
        int n = select(0, &rs, nullptr, nullptr, &tv);
        { LanLock lk(&g_lanCs); lanJobPoll(); }
        if (n <= 0) continue;
        if (FD_ISSET(u, &rs)) {
            char b[512]; sockaddr_in from{}; int fl = sizeof(from);
            int k = recvfrom(u, b, sizeof(b) - 1, 0, (sockaddr*)&from, &fl);
            // only a padded question (64+ bytes) gets an answer, and the answer is shorter: no amplification
            if (k >= 64) {
                std::string m(b, (size_t)k); auto t = lanSplit(m, ' ');
                if (t.size() >= 3 && t[0] == "SKLAN1" && t[1] == "DISCOVER" && lanHex(t[2], 8) && lanNetAllowed(from.sin_addr.s_addr, why) && lanRateOk(from.sin_addr.s_addr)) {
                    std::string r = "SKLAN1 HERE2 " + t[2] + " " + std::to_string(tcpPort) + " " + lanHereTag(aid, t[2]);
                    if ((int)r.size() < k) sendto(u, r.data(), (int)r.size(), 0, (sockaddr*)&from, fl);
                }
            }
        }
        if (FD_ISSET(l, &rs)) {
            sockaddr_in from{}; int fl = sizeof(from);
            SOCKET c = accept(l, (sockaddr*)&from, &fl);
            if (c != INVALID_SOCKET) {
                uint32_t ad = from.sin_addr.s_addr; bool ok = lanNetAllowed(ad, why);
                if (!ok) ++refusedNet;
                else {
                    LanLock lk(&g_lanCntCs);
                    if (g_lanActive >= 16 || (!lanIsLoop(ad) && g_lanPerIp[ad] >= 4)) { ok = false; ++refusedBusy; }
                    else { ++g_lanPerIp[ad]; InterlockedIncrement(&g_lanActive); }
                }
                if (!ok) { closesocket(c); continue; }
                char ip[64] = {0}; inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
                LanConn* cc = new LanConn{ c, ip, ad };
                HANDLE th = CreateThread(nullptr, 64 * 1024, lanConnThread, cc, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
                if (th) CloseHandle(th);
                else { closesocket(c); { LanLock lk(&g_lanCntCs); if (--g_lanPerIp[ad] <= 0) g_lanPerIp.erase(ad); } InterlockedDecrement(&g_lanActive); delete cc; }
            }
        }
    }
    closesocket(u); closesocket(l);
    for (int i = 0; i < 100 && g_lanActive > 0; ++i) Sleep(100);
    if (SUCCEEDED(hi)) CoUninitialize();
    if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
    pr(L"LAN agent stopped (%ld connection(s), %d refused: not a private network, %d refused: too many at once).\n", (long)g_lanServed, refusedNet, refusedBusy);
    return 0;
}

// ---- console side ----------------------------------------------------------------------------------------------
struct LanPeer { std::string id, key; std::wstring name; std::string ip; int port = LAN_TCP; bool v2 = false; };
static std::string lanConsoleId(ClCfg& c) {
    if (!lanHex(c.get("id"), 16)) { c.v["id"] = lanRand(16); lanSave(lanConsolePath(), c); }
    return c.get("id");
}
static std::vector<LanPeer> lanPeers(const ClCfg& c) {
    std::vector<LanPeer> v;
    for (auto& kv : c.v) {
        if (kv.first.compare(0, 2, "a.") != 0) continue;
        auto f = lanSplit(kv.second, '|'); if (f.size() < 4) continue;
        LanPeer p; p.id = kv.first.substr(2); p.key = f[0]; p.name = lanUnhexS(f[1]); p.ip = f[2]; p.port = atoi(f[3].c_str()); p.v2 = f.size() > 4 && f[4] == "2"; v.push_back(p);
    }
    std::sort(v.begin(), v.end(), [](const LanPeer& a, const LanPeer& b) { return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0 || (_wcsicmp(a.name.c_str(), b.name.c_str()) == 0 && a.port < b.port); });
    return v;
}
static void lanPutPeer(ClCfg& c, const LanPeer& p) { c.v["a." + p.id] = p.key + "|" + lanHexS(p.name) + "|" + p.ip + "|" + std::to_string(p.port) + (p.v2 ? "|2" : ""); }
static int lanConnect(const std::string& ip, int port, SOCKET& s, std::wstring& why) {
    if (!lanWsa()) { why = L"Winsock"; return 71; }
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons((u_short)port);
    std::string cip = ip;
    { wchar_t via[64] = {0};   // tests: SK_LAN_VIA=host:port sends every connection through a relay (tamper / capture checks)
      if (skHookVar(L"SK_LAN_VIA", via, 64)) { std::string v = toUtf8(via); size_t q = v.find(':'); if (q != std::string::npos) { cip = v.substr(0, q); a.sin_port = htons((u_short)atoi(v.substr(q + 1).c_str())); } } }
    if (inet_pton(AF_INET, cip.c_str(), &a.sin_addr) != 1) { closesocket(s); why = L"bad address " + fromUtf8(ip); return 71; }
    u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);
    connect(s, (sockaddr*)&a, sizeof(a));
    fd_set ws, es; FD_ZERO(&ws); FD_ZERO(&es); FD_SET(s, &ws); FD_SET(s, &es); timeval tv{3, 0};
    int n = select(0, nullptr, &ws, &es, &tv);
    if (n <= 0 || FD_ISSET(s, &es)) { closesocket(s); why = L"cannot reach " + fromUtf8(ip) + L":" + std::to_wstring(port) + L" (PC off, agent off, or firewall)"; return 71; }
    nb = 0; ioctlsocket(s, FIONBIO, &nb); lanTimeouts(s, 120000);
    return 0;
}
// one encrypted command to a paired PC; returns the remote result code, or 70 (not paired there) / 71 (cannot reach) / 72 (wrong key)
static int lanCall(const std::string& cid, const LanPeer& p, const std::vector<std::string>& req, std::string& body, std::wstring& why) {
    body.clear();
    if (!p.v2) { why = L"this pairing was made by an older SnapKit - pair that PC again (stronger pairing since sec fix 14)"; return 70; }
    SOCKET s; if (int rc = lanConnect(p.ip, p.port, s, why)) return rc;
    std::string nc = lanRand(32), f;
    int rc = 72;
    skc::Ecdh eph; uint8_t epkC[64], epkA[64], zh[32];
    if (!eph.generate(epkC)) { closesocket(s); why = L"cannot make a session key (Windows CNG)"; return 71; }
    if (lanSendFrame(s, "SKLAN2 HELLO " + cid + " " + nc + " " + hexOf(epkC, 64)) && lanRecvFrame(s, f, 4096)) {
        auto t = lanSplit(f, ' ');
        if (t.size() >= 3 && t[1] == "ERR" && t[2] == "unpaired") { rc = 70; why = L"that PC does not know this console any more - pair it again"; }
        else if (t.size() >= 3 && t[1] == "ERR" && t[2] == "repair") { rc = 70; why = L"that PC needs a new pairing (stronger pairing since sec fix 14) - pair it again"; }
        else if (t.size() >= 3 && t[1] == "ERR" && t[0] == "SKLAN1") { rc = 71; why = L"that PC runs an older SnapKit - update SnapKit there"; }
        else if (t.size() >= 5 && t[0] == "SKLAN2" && t[1] == "CHAL" && t[2] == p.id && lanHex(t[3], 32) && lanPoint(t[4], epkA) && eph.agree(epkA, zh)) {
            std::vector<uint8_t> K; skc::hexDec(p.key, K);
            LanSess ss; if (K.size() == 32) lanSessKey(K.data(), cid + "|" + p.id + "|" + nc + "|" + t[3] + "|" + hexOf(epkC, 64) + "|" + t[4], zh, ss.key);
            SecureZeroMemory(zh, 32);
            std::string r; for (size_t i = 0; i < req.size(); ++i) r += (i ? "\n" : "") + req[i];
            std::string e, in, plain;
            if (lanSeal(ss, r, e) && lanSendFrame(s, e) && lanRecvFrame(s, in, 64u << 20)) {
                if (lanOpen(ss, in, plain)) { size_t nl = plain.find('\n'); rc = atoi(plain.substr(0, nl).c_str()); body = nl == std::string::npos ? "" : plain.substr(nl + 1); }
                else why = L"the answer was not made with the pairing key (refused)";
            } else why = L"that PC refused the command: the pairing key does not match - pair it again";
            SecureZeroMemory(ss.key, 32);
        } else if (t.size() >= 3 && t[1] == "CHAL" && t[2] != p.id) why = L"a different PC answers at " + fromUtf8(p.ip) + L" - scan again";
        else if (t.size() >= 2 && t[0] == "SKLAN2" && t[1] == "CHAL") why = L"that PC sent an invalid session key (refused)";
        else why = L"not a SnapKit agent at " + fromUtf8(p.ip);
    } else { rc = 71; why = L"connection to " + fromUtf8(p.ip) + L" was closed (older SnapKit there? update it)"; }
    closesocket(s);
    return rc;
}
struct LanFound { std::string id, ip; int port = LAN_TCP; std::wstring name; std::string ver; std::string tag, nonce; };
// known = paired PCs (id): a "HERE2" answer carries only a tag; the PC is recognised when the tag matches one of them
static std::vector<LanFound> lanDiscover(const std::vector<int>& ports, const std::vector<std::string>& extra, int waitMs, const std::vector<LanPeer>& known = {}) {
    std::vector<LanFound> out; if (!lanWsa()) return out;
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); BOOL one = TRUE; setsockopt(u, SOL_SOCKET, SO_BROADCAST, (const char*)&one, sizeof(one));
    sockaddr_in me{}; me.sin_family = AF_INET; bind(u, (sockaddr*)&me, sizeof(me));
    std::vector<uint32_t> targets = { htonl(INADDR_BROADCAST), htonl(INADDR_LOOPBACK) };
    { INTERFACE_INFO ii[32]; DWORD got = 0;      // directed broadcast of every LAN adapter (x.y.z.255 for a /24)
      if (WSAIoctl(u, SIO_GET_INTERFACE_LIST, nullptr, 0, ii, sizeof(ii), &got, nullptr, nullptr) == 0)
          for (DWORD i = 0; i < got / sizeof(INTERFACE_INFO); ++i) {
              if (!(ii[i].iiFlags & IFF_UP) || (ii[i].iiFlags & IFF_LOOPBACK) || !(ii[i].iiFlags & IFF_BROADCAST)) continue;
              uint32_t ad = ii[i].iiAddress.AddressIn.sin_addr.s_addr, mk = ii[i].iiNetmask.AddressIn.sin_addr.s_addr;
              targets.push_back(ad | ~mk);
          } }
    for (auto& e : extra) { in_addr x; if (inet_pton(AF_INET, e.c_str(), &x) == 1) targets.push_back(x.s_addr); }
    std::string nonce = lanRand(8), msg = "SKLAN1 DISCOVER " + nonce + " ";
    msg.append(96 - msg.size(), '.');        // sec fix 13: padded question; agents answer only 64+ bytes with fewer bytes
    for (int round = 0; round < 2; ++round)
        for (auto t : targets) for (int p : ports) { sockaddr_in d{}; d.sin_family = AF_INET; d.sin_port = htons((u_short)p); d.sin_addr.s_addr = t; sendto(u, msg.data(), (int)msg.size(), 0, (sockaddr*)&d, sizeof(d)); }
    DWORD t0 = GetTickCount();
    while ((int)(GetTickCount() - t0) < waitMs) {
        fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs); timeval tv{0, 200000};
        if (select(0, &rs, nullptr, nullptr, &tv) <= 0) continue;
        char b[600]; sockaddr_in from{}; int fl = sizeof(from);
        int k = recvfrom(u, b, sizeof(b) - 1, 0, (sockaddr*)&from, &fl); if (k <= 0) continue;
        auto t = lanSplit(std::string(b, (size_t)k), ' ');
        char ip[64] = {0}; inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
        LanFound f; f.ip = ip;
        if (t.size() >= 5 && t[0] == "SKLAN1" && t[1] == "HERE2" && t[2] == nonce && lanHex(t[4], 8)) {   // sec fix 13 agents
            f.port = atoi(t[3].c_str()); f.tag = t[4]; f.nonce = nonce;
            for (auto& p : known) if (lanHereTag(p.id, nonce) == f.tag) { f.id = p.id; f.name = p.name; }
        } else if (t.size() >= 7 && t[0] == "SKLAN1" && t[1] == "HERE" && t[2] == nonce && lanHex(t[3], 16)) {   // older agents
            f.id = t[3]; f.port = atoi(t[4].c_str()); f.name = lanUnhexS(t[5]); f.ver = t[6];
        } else continue;
        if (f.port <= 0 || f.port > 65535) continue;
        bool dup = false;
        for (auto& o : out) if ((f.id.empty() ? o.tag == f.tag && !o.tag.empty() : o.id == f.id) && o.port == f.port) { dup = true; if (o.ip.compare(0, 4, "127.") == 0 && f.ip.compare(0, 4, "127.") != 0) o.ip = f.ip; }
        if (!dup) out.push_back(f);
    }
    closesocket(u);
    std::sort(out.begin(), out.end(), [](const LanFound& a, const LanFound& b) { return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0 || (_wcsicmp(a.name.c_str(), b.name.c_str()) == 0 && a.port < b.port); });
    return out;
}
static std::vector<int> lanPortsArg(const std::vector<std::wstring>& a) {
    std::vector<int> v;
    for (size_t i = 0; i + 1 < a.size(); ++i) if (a[i] == L"--ports") for (auto& p : lanSplit(toUtf8(a[i + 1]), ',')) if (atoi(p.c_str()) > 0) v.push_back(atoi(p.c_str()));
    wchar_t e[128] = {0}; if (v.empty() && skHookVar(L"SK_LAN_PORTS", e, 128)) for (auto& p : lanSplit(toUtf8(e), ',')) if (atoi(p.c_str()) > 0) v.push_back(atoi(p.c_str()));
    if (v.empty()) v.push_back(_wtoi(setting(L"lanudp", std::to_wstring(LAN_UDP)).c_str()));
    return v;
}
static std::wstring lanOpt(const std::vector<std::wstring>& a, const wchar_t* name) { for (size_t i = 0; i + 1 < a.size(); ++i) if (a[i] == name) return a[i + 1]; return L""; }
static std::vector<std::wstring> lanPos(const std::vector<std::wstring>& a) {   // positional args without --opt value pairs
    std::vector<std::wstring> v;
    for (size_t i = 0; i < a.size(); ++i) { if (a[i] == L"--ports" || a[i] == L"--to" || a[i] == L"--port" || a[i] == L"--udp" || a[i] == L"--minutes") { ++i; continue; } v.push_back(a[i]); }
    return v;
}
// pick a paired PC by list number, name, IP, IP:port or id prefix
static int lanPick(const std::vector<LanPeer>& v, const std::wstring& w) {
    std::string s = toUtf8(w);
    if (!s.empty() && s[0] == '#') s = s.substr(1);
    if (!s.empty() && s.find_first_not_of("0123456789") == std::string::npos && s.size() < 4) { int i = atoi(s.c_str()); return i >= 1 && i <= (int)v.size() ? i - 1 : -1; }
    int hit = -1, n = 0;
    for (size_t i = 0; i < v.size(); ++i) {
        std::string ipport = v[i].ip + ":" + std::to_string(v[i].port);
        if (_wcsicmp(v[i].name.c_str(), w.c_str()) == 0 || s == ipport || (s.size() >= 6 && v[i].id.compare(0, s.size(), s) == 0)) return (int)i;
        if (s == v[i].ip) { hit = (int)i; ++n; }
    }
    return n == 1 ? hit : -1;
}
static std::map<std::string, std::string> lanKv(const std::string& body) {
    std::map<std::string, std::string> m;
    for (auto& l : lanSplit(body, '\n')) { size_t t = l.find('\t'); if (t != std::string::npos) { std::string v = l.substr(t + 1); while (!v.empty() && v.back() == '\r') v.pop_back(); m[l.substr(0, t)] = v; } }
    return m;
}
static int cmdConsole(const std::vector<std::wstring>& a, const std::wstring& storeOpt, const std::wstring& target, bool yes) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    ClCfg c; clLoadKv(lanConsolePath(), c);
    std::string cid = lanConsoleId(c);
    auto peers = lanPeers(c);
    auto pos = lanPos(a);
    std::wstring why;
    if (sub == L"scan") {
        std::vector<std::string> extra; std::wstring to = g_opt.dsTo; if (!to.empty()) extra.push_back(toUtf8(to));
        auto f = lanDiscover(lanPortsArg(a), extra, 2500, peers);
        bool changed = false;
        if (!g_opt.tsv) pr(L"SnapKit PCs found on the LAN:\n  #  Name                 Address              Paired\n");
        for (size_t i = 0; i < f.size(); ++i) {
            bool paired = false;
            for (auto& p : peers) if (!f[i].id.empty() && p.id == f[i].id) {
                paired = true;
                if (p.ip != f[i].ip || p.port != f[i].port) {   // sec fix 13: move a paired PC only after it proved the key at the new address
                    LanPeer q = p; q.ip = f[i].ip; q.port = f[i].port; std::string body; std::wstring w2;
                    if (lanCall(cid, q, {"ping"}, body, w2) == 0) { lanPutPeer(c, q); changed = true; }
                    else { f[i].ip = p.ip; f[i].port = p.port; }
                }
                f[i].name = p.name;
            }
            if (!paired) f[i].id.clear();               // an unpaired PC shows no name or id (older agents sent them)
            if (!paired) f[i].name.clear();
            if (g_opt.tsv) pr(L"%zu\t%ls\t%ls\t%d\t%ls\t%ls\t%ls\n", i + 1, f[i].name.c_str(), fromUtf8(f[i].ip).c_str(), f[i].port, paired ? L"paired" : L"new", fromUtf8(f[i].ver).c_str(), fromUtf8(f[i].id).c_str());
            else pr(L"%3zu  %-20ls %-20ls %ls\n", i + 1, paired ? f[i].name.c_str() : L"(new PC)", (fromUtf8(f[i].ip) + L":" + std::to_wstring(f[i].port)).c_str(), paired ? L"yes" : L"no - its name shows after pairing");
        }
        if (changed) lanSave(lanConsolePath(), c);
        if (!g_opt.tsv) pr(f.empty() ? L"No SnapKit PC answered. Is the LAN agent on there ('snapkit agent on')?\n" : L"%zu PC(s). Pair a new one: on that PC press \"Allow an office console\" (or 'snapkit agent pair'), then 'snapkit console pair <name|address> <code>'.\n", f.size());
        return 0;
    }
    if (sub == L"pair") {
        if (pos.size() < 3) { epr(L"usage: snapkit console pair <name|address[:port]> <code>\n"); return 1; }
        std::string where = toUtf8(pos[1]), ip = where; int port = LAN_TCP; std::wstring name;
        size_t colon = where.find(':'); if (colon != std::string::npos) { ip = where.substr(0, colon); port = atoi(where.substr(colon + 1).c_str()); }
        in_addr x; if (!lanWsa()) return 71;
        if (inet_pton(AF_INET, ip.c_str(), &x) != 1) {     // sec fix 13: discovery no longer tells names - pair by address
            epr(L"ERROR: give the address of that PC (like 192.168.1.20), as shown by Find PCs / 'snapkit console scan'. Its name is shown only after pairing.\n");
            return 71;
        }
        std::string code = lanNormCode(pos[2]);
        if (code.size() != LAN_CODE_LEN) { epr(L"ERROR: the pairing code has 12 letters/digits (like ABCD-EFGH-JKLM), shown on that PC.\n"); return 73; }
        SOCKET s; if (int rc = lanConnect(ip, port, s, why)) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
        std::string nc = lanRand(32), f; int rc = 72;
        skc::Ecdh eph; uint8_t epkC[64], epkA[64], zh[32];
        if (!eph.generate(epkC)) { closesocket(s); epr(L"ERROR: cannot make a key (Windows CNG).\n"); return 71; }
        if (lanSendFrame(s, "SKLAN2 PAIR " + cid + " " + nc + " " + hexOf(epkC, 64) + " " + lanHexS(lanName())) && lanRecvFrame(s, f, 4096)) {
            auto t = lanSplit(f, ' ');
            if (t.size() >= 3 && t[0] == "SKLAN1") { rc = 71; why = L"that PC runs an older SnapKit - update SnapKit there first"; }
            else if (t.size() >= 3 && t[1] == "ERR" && t[2] == "nocode") { rc = 74; why = L"no pairing code is active on that PC - press \"Allow an office console\" there (or 'snapkit agent pair') and try within 10 minutes"; }
            else if (t.size() >= 3 && t[1] == "ERR") { rc = 74; why = L"that PC refused the pairing (" + fromUtf8(t[2]) + L")"; }
            else if (t.size() >= 7 && t[0] == "SKLAN2" && t[1] == "PCHAL" && lanHex(t[2], 16) && lanHex(t[3], 32) && lanHex(t[4], 16) && lanPoint(t[5], epkA) && eph.agree(epkA, zh)) {
                std::string tr = cid + "|" + t[2] + "|" + nc + "|" + t[3] + "|" + t[4] + "|" + hexOf(epkC, 64) + "|" + t[5];
                uint8_t kp[32], km[32], proof[32], wantA[32], K[32];
                skc::pbkdf2(code.data(), code.size(), (const uint8_t*)tr.data(), tr.size(), LAN_PAIR_ITERS, kp, 32);
                lanMac(zh, "SKLAN2-PAIR", hexOf(kp, 32), km);
                lanMac(km, "SKLAN2-PAIR-C", tr, proof); lanMac(km, "SKLAN2-PAIR-A", tr, wantA); lanMac(km, "SKLAN2-KEY", tr, K);
                std::string g;
                if (lanSendFrame(s, "SKLAN2 PPROOF " + hexOf(proof, 32)) && lanRecvFrame(s, g, 4096)) {
                    auto q = lanSplit(g, ' '); std::vector<uint8_t> pa;
                    if (q.size() >= 3 && q[1] == "POK" && skc::hexDec(q[2], pa) && pa.size() == 32 && skc::ctEqual(pa.data(), wantA, 32)) {
                        LanPeer p; p.id = t[2]; p.key = hexOf(K, 32); p.name = lanUnhexS(t[6]); p.ip = ip; p.port = port; p.v2 = true; name = p.name;
                        lanPutPeer(c, p); rc = lanSave(lanConsolePath(), c) ? 0 : 1;
                    } else if (q.size() >= 3 && q[2] == "badcode") { rc = 73; why = L"wrong pairing code (after 5 wrong tries the code is cancelled on that PC)"; }
                    else why = L"that PC did not prove the code";
                } else { rc = 71; why = L"connection closed"; }
                SecureZeroMemory(kp, 32); SecureZeroMemory(km, 32); SecureZeroMemory(K, 32); SecureZeroMemory(zh, 32);
            } else why = L"not a SnapKit agent (or an invalid key)";
        } else { rc = 71; why = L"connection closed"; }
        closesocket(s);
        if (rc) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
        pr(L"Paired with %ls (%ls:%d). A shared key is stored encrypted on both PCs; every connection gets its own one-time key (ECDH P-256) and everything is encrypted (AES-256-GCM).\n", name.c_str(), fromUtf8(ip).c_str(), port);
        auditWrite(L"console", L"ok", L"paired with " + name + L" (" + fromUtf8(ip) + L")");
        return 0;
    }
    if (sub == L"list") {
        if (!g_opt.tsv) pr(peers.empty() ? L"No PCs paired yet ('snapkit console scan', then 'snapkit console pair').\n" : L"  #  Name                 Address\n");
        for (size_t i = 0; i < peers.size(); ++i)
            pr(g_opt.tsv ? L"%zu\t%ls\t%ls\t%d\t%ls\n" : L"%3zu  %-20ls %ls:%d\n", i + 1, peers[i].name.c_str(), fromUtf8(peers[i].ip).c_str(), peers[i].port, fromUtf8(peers[i].id).c_str());
        return 0;
    }
    if (sub == L"status") {   // every paired PC (or one): live status over the encrypted channel
        std::vector<size_t> which;
        if (pos.size() >= 2) { int i = lanPick(peers, pos[1]); if (i < 0) { epr(L"ERROR: no paired PC %ls ('snapkit console list').\n", pos[1].c_str()); return 70; } which.push_back((size_t)i); }
        else for (size_t i = 0; i < peers.size(); ++i) which.push_back(i);
        if (!g_opt.tsv) pr(peers.empty() ? L"No PCs paired yet ('snapkit console scan', then 'snapkit console pair').\n" : L"");
        int worst = 0;
        for (size_t i : which) {
            std::string body; int rc = lanCall(cid, peers[i], {"status"}, body, why);
            auto m = lanKv(body);
            std::wstring st = rc == 0 ? L"online" : rc == 71 ? L"offline" : rc == 70 ? L"unpaired" : L"refused";
            if (rc) worst = rc;
            auto g = [&](const char* k) { auto it = m.find(k); return it == m.end() ? std::wstring() : fromUtf8(it->second); };
            if (g_opt.tsv) pr(L"%zu\t%ls\t%ls\t%d\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", i + 1, peers[i].name.c_str(), fromUtf8(peers[i].ip).c_str(), peers[i].port, st.c_str(),
                              g("snapshots").c_str(), g("last").c_str(), g("shield").c_str(), g("rescue").c_str(), g("watch").c_str(), g("health").c_str(), g("alerts").c_str(),
                              g("lastalert").c_str(), g("password").c_str(), g("job").c_str(), g("ver").c_str(), g("os").c_str());
            else {
                pr(L"#%zu %ls (%ls:%d): %ls\n", i + 1, peers[i].name.c_str(), fromUtf8(peers[i].ip).c_str(), peers[i].port, rc == 0 ? L"ONLINE" : (st + L" - " + why).c_str());
                if (rc == 0) pr(L"    %ls, SnapKit %ls\n    Snapshots: %ls, last: %ls\n    Shield: %ls  Boot-fail rescue: %ls  Install watcher: %ls  Restore password: %ls\n    Disk health: %ls  Alerts: %ls%ls\n    Job: %ls\n",
                                g("os").c_str(), g("ver").c_str(), g("snapshots").c_str(), g("last").empty() ? L"none" : g("last").c_str(), g("shield").c_str(), g("rescue").c_str(), g("watch").c_str(),
                                g("password").c_str(), g("health").c_str(), g("alerts").c_str(), g("lastalert").empty() ? L"" : (L" (last: " + g("lastalert") + L")").c_str(), g("job").c_str());
            }
        }
        return which.size() == 1 ? worst : 0;
    }
    // ---- commands for one PC
    if (sub == L"remove" || sub == L"snapshot" || sub == L"snapshots" || sub == L"restore" || sub == L"alerts" || sub == L"health" || sub == L"report") {
        if (pos.size() < 2) { epr(L"usage: snapkit console %ls <pc> ...\n", sub.c_str()); return 1; }
        int i = lanPick(peers, pos[1]); if (i < 0) { epr(L"ERROR: no paired PC %ls ('snapkit console list').\n", pos[1].c_str()); return 70; }
        const LanPeer& p = peers[(size_t)i];
        std::vector<std::string> req; std::string body; int rc;
        if (sub == L"remove") {
            rc = lanCall(cid, p, {"unpair"}, body, why);
            c.v.erase("a." + p.id); lanSave(lanConsolePath(), c);
            pr(L"%ls removed from this console%ls.\n", p.name.c_str(), rc == 0 ? L" (and that PC forgot this console)" : L" (that PC was not reachable: remove the console there with 'snapkit agent unpair')");
            auditWrite(L"console", L"ok", L"removed " + p.name);
            return 0;
        }
        if (sub == L"snapshot") { req = {"snapshot"}; for (size_t k = 2; k < pos.size(); ++k) req.push_back(toUtf8(pos[k])); if (!storeOpt.empty()) { req.push_back("--store"); req.push_back(toUtf8(storeOpt)); } }
        else if (sub == L"snapshots") req = {"list"};
        else if (sub == L"alerts") req = {"alerts", pos.size() > 2 ? toUtf8(pos[2]) : "50"};
        else if (sub == L"health") req = {"health"};
        else if (sub == L"report") { if (pos.size() < 3) { epr(L"usage: snapkit console report <pc> <file.pdf> [--lang en|ar]\n"); return 1; } req = {"report", lower(g_opt.lang) == L"ar" ? "ar" : "en"}; }
        else {   // restore <pc> <#> [--target X:] - needs that PC's restore password
            if (pos.size() < 3) { epr(L"usage: snapkit console restore <pc> <#> [--target X:] [--yes]   (that PC's restore password: --password, SK_PASSWORD or typed)\n"); return 1; }
            std::wstring pw;
            if (!getPassword(pw, L"Restore password of that PC: ")) { epr(L"ERROR: a remote restore needs that PC's restore password (--password, SK_PASSWORD, or typed).\n"); return 20; }
            if (!yes) {
                pr(L"Restore snapshot #%ls on %ls? Files on that drive go back to the snapshot. Type YES: ", pos[2].c_str(), p.name.c_str());
                wchar_t ans[16] = {0}; if (!stdinIsConsole() || !fgetws(ans, 16, stdin) || _wcsnicmp(ans, L"YES", 3) != 0) { pr(L"Cancelled (use --yes in scripts).\n"); return 1; }
            }
            req = {"restore", toUtf8(pos[2]), lanHexS(pw)}; if (!target.empty()) req.push_back(toUtf8(target));
            SecureZeroMemory(&pw[0], pw.size() * sizeof(wchar_t));
        }
        rc = lanCall(cid, p, req, body, why);
        if (rc == 70 || rc == 71 || (rc == 72 && body.empty())) { epr(L"ERROR: %ls\n", why.c_str()); return rc; }
        if (sub == L"report" && rc == 0) {
            if (!writeBytes(pos[2], body.data(), body.size())) { epr(L"ERROR: cannot write %ls\n", pos[2].c_str()); return 9; }
            pr(L"Health report of %ls saved: %ls (%zu bytes)\n", p.name.c_str(), pos[2].c_str(), body.size());
            return 0;
        }
        std::wstring w = fromUtf8(body);
        if (sub == L"snapshots" && !g_opt.tsv && rc == 0) {
            pr(L"Snapshots on %ls:\n #  Date              Drive  Label\n", p.name.c_str());
            for (auto& l : lanSplit(body, '\n')) { auto f = lanSplit(l, '\t'); if (f.size() >= 5) pr(L"%2ls  %ls  %-5ls  %ls\n", fromUtf8(f[0]).c_str(), fromUtf8(f[1]).c_str(), fromUtf8(f[2]).c_str(), fromUtf8(f[4]).c_str()); }
        } else if ((sub == L"snapshot" || sub == L"restore") && rc == 0 && body == "started")
            pr(L"%ls started on %ls. Follow it with 'snapkit console status %ls'.\n", sub == L"snapshot" ? L"Snapshot" : L"Restore", p.name.c_str(), pos[1].c_str());
        else pr(rc ? L"%ls: %ls\n" : L"%ls%ls", rc ? p.name.c_str() : L"", w.c_str());
        if (sub != L"snapshots" && sub != L"alerts" && sub != L"health") auditWrite(L"console", rc == 0 ? L"ok" : L"fail(" + std::to_wstring(rc) + L")", sub + L" on " + p.name + (sub == L"restore" ? L" #" + pos[2] : L""));
        return rc;
    }
    epr(L"usage: snapkit console scan [--ports P,..] [--to IP] | pair <pc|address[:port]> <code> | list | status [pc] [--tsv]\n"
        L"       | snapshot <pc> [C: ..] | snapshots <pc> | restore <pc> <#> [--target X:] [--yes] | alerts <pc> [N] | health <pc> | report <pc> <file.pdf> [--lang ar] | remove <pc>\n");
    return 1;
}
static int lanFirewall(bool add, int tcpPort, int udpPort) {
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring netsh = L"\"" + std::wstring(sys) + L"\\netsh.exe\" advfirewall firewall ";
    std::string o; runProcess(netsh + L"delete rule name=\"" + LAN_FW + L"\"", &o);
    if (!add) return 0;
    int rc = 0;
    for (int udp = 0; udp < 2; ++udp) {
        o.clear();
        rc |= runProcess(netsh + L"add rule name=\"" + LAN_FW + L"\" dir=in action=allow protocol=" + (udp ? L"UDP" : L"TCP") + L" localport=" + std::to_wstring(udp ? udpPort : tcpPort) +
                         L" remoteip=localsubnet profile=private,domain program=\"" + lanExe() + L"\" enable=yes description=\"SnapKit LAN console agent - Developed by Anis Ansari\"", &o);
    }
    return rc;
}
static int cmdAgent(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    int tcp = _wtoi(lanOpt(a, L"--port").c_str()), udp = _wtoi(lanOpt(a, L"--udp").c_str());
    if (tcp <= 0) tcp = _wtoi(setting(L"lanport", std::to_wstring(LAN_TCP)).c_str());
    if (udp <= 0) udp = _wtoi(setting(L"lanudp", std::to_wstring(LAN_UDP)).c_str());
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring schtasks = L"\"" + std::wstring(sys) + L"\\schtasks.exe\"";
    auto pos = lanPos(a);
    if (sub == L"run") return lanAgentRun(tcp, udp, pos.size() >= 2 ? _wtoi(pos[1].c_str()) : 0);
    if (sub == L"pair") {
        int mins = _wtoi(lanOpt(a, L"--minutes").c_str()); if (mins <= 0 || mins > 60) mins = 10;
        uint8_t r[10]; skc::randomBytes(r, 10); std::string code = skc::base32Enc(r, 10).substr(0, LAN_CODE_LEN);   // sec fix 14: 60 bits
        ClCfg c; clLoadKv(lanAgentPath(), c); lanAgentId(c);
        c.v["code"] = code; c.v["code_exp"] = std::to_string(nowFt() + (uint64_t)mins * 60 * 10000000ull); c.v.erase("code_tries");
        if (!lanSave(lanAgentPath(), c)) { epr(L"ERROR: cannot save the pairing code.\n"); return 1; }
        std::wstring shown = fromUtf8(code.substr(0, 4) + "-" + code.substr(4, 4) + "-" + code.substr(8));
        if (g_opt.tsv) pr(L"%ls\t%d\t%ls\n", shown.c_str(), mins, lanName().c_str());
        else pr(L"Pairing code for this PC (%ls):\n\n    %ls\n\nType it on the office console PC within %d minutes (Office console -> Add PC). It works once.\nPAIR-CODE: %ls\n", lanName().c_str(), shown.c_str(), mins, shown.c_str());
        auditWrite(L"console", L"ok", L"pairing code made on this PC");
        return 0;
    }
    if (sub == L"unpair") {
        ClCfg c; clLoadKv(lanAgentPath(), c);
        std::wstring who = pos.size() >= 2 ? pos[1] : L"all"; int n = 0;
        for (auto it = c.v.begin(); it != c.v.end();) {
            if (it->first.compare(0, 2, "c.") == 0) { auto f = lanSplit(it->second, '|'); std::wstring nm = f.size() > 1 ? lanUnhexS(f[1]) : L"";
                if (_wcsicmp(who.c_str(), L"all") == 0 || _wcsicmp(who.c_str(), nm.c_str()) == 0) { it = c.v.erase(it); ++n; continue; } }
            ++it;
        }
        c.v.erase("code"); c.v.erase("code_exp"); lanSave(lanAgentPath(), c);
        pr(L"%d office console(s) removed from this PC.\n", n);
        auditWrite(L"console", L"ok", L"agent unpair " + who);
        return n || _wcsicmp(who.c_str(), L"all") == 0 ? 0 : 70;
    }
    if (sub == L"firewall") { bool add = pos.size() < 2 || lower(pos[1]) != L"remove"; int rc = lanFirewall(add, tcp, udp); pr(add ? L"Firewall: SnapKit LAN agent allowed on Private + Domain networks (local subnet only).\n" : L"Firewall rules removed.\n"); return rc ? 4 : 0; }
    if (sub == L"on") {
        std::wstring args = L"agent run --quiet" + (tcp != LAN_TCP ? L" --port " + std::to_wstring(tcp) : L"") + (udp != LAN_UDP ? L" --udp " + std::to_wstring(udp) : L"");
        if (int rc = createTask(LAN_TASK, L"<BootTrigger><Enabled>true</Enabled></BootTrigger>", args, true)) return rc;
        int fw = lanFirewall(true, tcp, udp);
        std::string out; runProcess(schtasks + L" /run /tn \"" + std::wstring(LAN_TASK) + L"\"", &out);
        saveSetting(L"lanagent", L"on");
        pr(L"LAN agent ON (starts with Windows, low priority). Firewall: Private + Domain networks only%ls.\n", fw ? L" (FAILED to add the rule)" : L"");
        return fw ? 4 : 0;
    }
    if (sub == L"refresh") {   // sec fix 13: setup / update: keep the agent on only while it is needed
        ClCfg c; clLoadKv(lanAgentPath(), c); size_t cons = 0;
        for (auto& kv : c.v) if (kv.first.compare(0, 2, "c.") == 0) ++cons;
        bool code = !c.get("code").empty() && nowFt() < _strtoui64(c.get("code_exp").c_str(), nullptr, 10);
        bool on = lower(setting(L"lanagent", L"off")) == L"on";
        if (on && (cons || code)) { pr(L"LAN agent stays ON (%zu paired office console(s)).\n", cons); return cmdAgent({L"on"}); }
        std::string o2;
        runProcess(schtasks + L" /end /tn \"" + std::wstring(LAN_TASK) + L"\"", &o2); runProcess(schtasks + L" /delete /f /tn \"" + std::wstring(LAN_TASK) + L"\"", &o2);
        lanFirewall(false, tcp, udp); saveSetting(L"lanagent", L"off");
        pr(on ? L"LAN agent turned OFF: no office console is paired with this PC. Press \"Allow an office console\" to use it.\n"
              : L"LAN agent is off (it starts only when you press \"Allow an office console\").\n");
        return 0;
    }
    if (sub == L"off") {
        std::string out; runProcess(schtasks + L" /end /tn \"" + std::wstring(LAN_TASK) + L"\"", &out); runProcess(schtasks + L" /delete /f /tn \"" + std::wstring(LAN_TASK) + L"\"", &out);
        lanFirewall(false, tcp, udp); saveSetting(L"lanagent", L"off");
        pr(L"LAN agent OFF (task + firewall rules removed). Pairings are kept.\n");
        return 0;
    }
    if (sub == L"status") {
        ClCfg c; clLoadKv(lanAgentPath(), c);
        std::vector<std::wstring> cons;
        for (auto& kv : c.v) if (kv.first.compare(0, 2, "c.") == 0) { auto f = lanSplit(kv.second, '|'); cons.push_back(f.size() > 1 ? lanUnhexS(f[1]) : L"?"); }
        bool code = !c.get("code").empty() && nowFt() < _strtoui64(c.get("code_exp").c_str(), nullptr, 10);
        std::wstring on = setting(L"lanagent", L"off");
        if (g_opt.tsv) { std::wstring l; for (auto& x : cons) l += (l.empty() ? L"" : L",") + x; pr(L"%ls\t%zu\t%ls\t%ls\t%d\t%d\t%ls\n", on.c_str(), cons.size(), l.c_str(), code ? L"code" : L"nocode", tcp, udp, lanName().c_str()); }
        else {
            pr(L"LAN agent: %ls   (this PC: %ls, TCP %d, UDP %d)\nPaired office consoles: %zu\n", on == L"on" ? L"ON" : L"off", lanName().c_str(), tcp, udp, cons.size());
            for (auto& x : cons) pr(L"  - %ls\n", x.c_str());
            if (code) pr(L"A pairing code is active.\n");
        }
        return on == L"on" ? 0 : 1;
    }
    epr(L"usage: snapkit agent on | off | refresh | status [--tsv] | pair [--minutes N] | unpair [console|all] | firewall [remove] | run [--port P] [--udp U] [seconds]\n");
    return 1;
}
#else
static int cmdConsole(const std::vector<std::wstring>&, const std::wstring&, const std::wstring&, bool) { return 1; }
static int cmdAgent(const std::vector<std::wstring>&) { return 1; }
#endif

// ---------------------------------------------------------------- 0.7: licensing (offline signed keys) + 15-day trial
// Keys: ECDSA P-256 chain master -> credit pack -> activation key (src/sk_lic.h). ONLY the master PUBLIC key is in this program;
// no private key and no key-making secret is ever built into SnapKit, setup or the boot screen.
// Every key is bound to this PC's motherboard (SMBIOS system UUID + board serial, fallbacks for blank OEM values); the Windows disk
// serial is carried too but a disk-only change (clone to SSD, new disk) is tolerated and logged.
// Trial: SK_TRIAL_DAYS (15) full days from install, then EVERYTHING that uses snapshots stops until a key is activated.
// Licensing never touches snapshot files: images are not encrypted or bound with any licence / machine key, nothing is deleted,
// and activating a key (here or on another PC) unlocks them again. The trial / licence markers are separate small files.
#if SKF_LICENSE
enum LicState { LS_LICENSED = 0, LS_TRIAL, LS_ENDED, LS_CLOCK, LS_PCCHANGED, LS_CHANGED, LS_DUPLICATE, LS_BLOCKED };   // 0.7 F2: duplicate / blocked = signed online answer
static const wchar_t* LIC_STATE_WORD[] = { L"licensed", L"trial", L"ended", L"clock", L"pcchanged", L"changed", L"duplicate", L"blocked" };
// 0.7 F2 online activation + update (W3_online.cpp)
static int onlBlockKind(uint32_t serial);
static int onlActivate(const std::string& lic, uint32_t serial, bool offlineOnly);
static int onlCheck(bool force, bool quiet);
static int cmdLicenseOnline(const std::vector<std::wstring>& a);
static void onlStatusFields(uint32_t serial, std::wstring& state, std::wstring& confirmed);
static std::string g_selfHashHex;   // this engine file's own SHA-256 (sent with the update check)
// exit codes
static const int LIC_RC_ENDED = 80, LIC_RC_CLOCK = 81, LIC_RC_BADKEY = 82, LIC_RC_RANGE = 83, LIC_RC_EXPIRED = 84, LIC_RC_WRONGPC = 85,
                 LIC_RC_CAP = 86, LIC_RC_CHANGED = 87;

static bool licTestBuild() { return SK_LIC_MASTER_IS_TEST != 0; }
// sec fix 20 (audit M9): the licence test switches (trial bypass, clock shift, fake SMBIOS / disk serial, caps, tag) exist
// only in TEST builds. In a release build they are compiled out: their names and the bypass marker file name are not in the
// program, so there is nothing to find or switch on. (Offline licensing limits that stay: see product/docs/LICENSING-SECURITY.md.)
#if SK_LIC_MASTER_IS_TEST
static std::wstring licTestEnv(const wchar_t* name) {          // test-only switches
    wchar_t b[1024] = {0}; DWORD n = GetEnvironmentVariableW(name, b, 1024);
    return (n && n < 1024) ? std::wstring(b) : L"";
}
static bool licTestEnvSet(const wchar_t* name) { wchar_t b[4]; SetLastError(0); return GetEnvironmentVariableW(name, b, 4) > 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND; }
static bool licBypass() {                                       // CI only: the other feature tests run without trial limits
    std::wstring e = licTestEnv(L"SK_LIC_TEST_BYPASS");
    if (e == L"1") return true;
    if (e == L"0") return false;
    wchar_t sd[8] = L"C:"; GetEnvironmentVariableW(L"SystemDrive", sd, 8);
    return fileExists(std::wstring(sd) + L"\\snapkit-lic-test-bypass.txt");
}
#else
#define licTestEnv(name) std::wstring()
#define licTestEnvSet(name) false
static bool licBypass() { return false; }
#endif
static std::wstring licTag() { return licTestEnv(L"SK_LIC_TEST_TAG"); }
static uint64_t licNow() {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) / 10000000ull) - 11644473600ull;
    std::wstring s = licTestEnv(L"SK_LIC_SHIFT_DAYS");
    if (!s.empty()) t = (uint64_t)((int64_t)t + (int64_t)(_wtof(s.c_str()) * 86400.0));
    return t;
}
static bool licInPE() {
    if (licTestEnv(L"SK_LIC_TEST_PE") == L"1") return true;
    HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0, KEY_READ, &k) == ERROR_SUCCESS) { RegCloseKey(k); return true; }
    return false;
}

// ---- this PC: motherboard + Windows disk
struct LicMachine { uint8_t board[8] = {0}; uint8_t disk[4] = {0}; std::wstring boardSrc, diskSrc; bool weak = false; };
static std::string licTrim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= ' ') ++a;
    while (b > a && (unsigned char)s[b - 1] <= ' ') --b;
    std::string r = s.substr(a, b - a);
    for (auto& c : r) c = (char)toupper((unsigned char)c);
    return r;
}
// blank / placeholder OEM values ("To be filled by O.E.M.", "Default string", "System Serial Number", "0", "None", ...)
static bool licJunk(const std::string& v) {
    if (v.size() < 3) return true;
    bool same = true; for (char c : v) if (c != v[0]) same = false;
    if (same) return true;
    static const char* bad[] = { "O.E.M", "OEM", "DEFAULT", "SERIAL", "NOT SPECIFIED", "NOT APPLICABLE", "NONE", "N/A", "TO BE FILLED", "0123456789",
                                 "123456789", "XXXX", "UNKNOWN", "INVALID", "EMPTY", "NOT AVAILABLE", "CHASSIS", "SYSTEM PRODUCT", "BASE BOARD" };
    for (auto* b : bad) if (v.find(b) != std::string::npos) return true;
    return false;
}
static std::vector<uint8_t> licSmbios() {
    std::vector<uint8_t> t;
    std::wstring fake = licTestEnv(L"SK_LIC_TEST_SMBIOS");      // test: raw SMBIOS structure table from a file
    if (!fake.empty()) { readBytes(fake, t, 1 << 20); return t; }
    const DWORD RSMB = 0x52534D42;
    UINT n = GetSystemFirmwareTable(RSMB, 0, nullptr, 0);
    if (!n) return t;
    std::vector<uint8_t> raw(n);
    if (GetSystemFirmwareTable(RSMB, 0, raw.data(), n) != n || n < 8) return t;
    uint32_t len = skl::get32(raw.data() + 4);                  // RawSMBIOSData: Used20CallingMethod, Major, Minor, DmiRevision, Length, data
    if (8ull + len > n) len = n - 8;
    t.assign(raw.begin() + 8, raw.begin() + 8 + len);
    return t;
}
static void licReadBoard(LicMachine& m) {
    std::vector<uint8_t> t = licSmbios();
    std::string uuid, bbSerial, sysSerial, bbMfr, bbProd, cpuId;
    size_t p = 0;
    while (p + 4 <= t.size()) {
        uint8_t type = t[p], len = t[p + 1];
        if (len < 4 || p + len > t.size()) break;
        std::vector<std::string> strs;                          // strings follow the formatted part, ended by a double zero
        size_t q = p + len;
        if (q + 1 < t.size() && !t[q] && !t[q + 1]) q += 2;     // no strings: just the double zero
        else while (q < t.size()) {
            size_t e = q; while (e < t.size() && t[e]) ++e;
            strs.push_back(std::string((const char*)&t[q], e - q)); q = e + 1;
            if (q >= t.size() || !t[q]) { ++q; break; }
        }
        auto str = [&](size_t off) -> std::string { if (off >= len) return ""; uint8_t i = t[p + off]; return (i && i <= strs.size()) ? licTrim(strs[i - 1]) : ""; };
        if (type == 1) {
            if (len >= 0x19) {
                const uint8_t* u = &t[p + 8]; bool z = true, f = true;
                for (int i = 0; i < 16; ++i) { if (u[i]) z = false; if (u[i] != 0xFF) f = false; }
                static const uint8_t junkU[16] = {0x03,0x00,0x02,0x00,0x04,0x00,0x05,0x00,0x00,0x06,0x00,0x07,0x00,0x08,0x00,0x09};
                if (!z && !f && memcmp(u, junkU, 16) != 0) uuid = skc::hexEnc(u, 16);
            }
            sysSerial = str(7);
        } else if (type == 2) { bbMfr = str(4); bbProd = str(5); bbSerial = str(7); }
        else if (type == 4 && cpuId.empty() && len >= 0x10) { bool z = true; for (int i = 0; i < 8; ++i) if (t[p + 8 + i]) z = false; if (!z) cpuId = skc::hexEnc(&t[p + 8], 8); }
        else if (type == 127) break;
        p = q;
    }
    std::string id; std::wstring src;
    if (!uuid.empty()) { id += "U:" + uuid; src = L"SMBIOS system UUID"; }
    if (!licJunk(bbSerial)) { id += "|B:" + bbSerial; src += src.empty() ? L"board serial" : L" + board serial"; }
    if (id.empty() && !licJunk(sysSerial)) { id = "S:" + sysSerial; src = L"system serial"; }
    if (id.empty() && (!bbProd.empty() || !cpuId.empty())) { id = "F:" + bbMfr + "/" + bbProd + "/" + cpuId; src = L"fallback: board model + CPU id (blank OEM serials)"; m.weak = true; }
    if (id.empty()) {                                           // last resort: Windows installation id
        wchar_t g[128] = {0}; DWORD sz = sizeof(g); HKEY k;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) { RegQueryValueExW(k, L"MachineGuid", nullptr, nullptr, (BYTE*)g, &sz); RegCloseKey(k); }
        id = "G:" + toUtf8(g); src = L"fallback: Windows installation id (no SMBIOS ids)"; m.weak = true;
    }
    uint8_t h[32]; std::string in = "SKBOARD1|" + id; skc::sha256(in.data(), in.size(), h); memcpy(m.board, h, 8);
    m.boardSrc = src;
}
static void licReadDisk(LicMachine& m) {
    std::string serial;
    if (licTestEnvSet(L"SK_LIC_TEST_DISKSERIAL")) serial = licTrim(toUtf8(licTestEnv(L"SK_LIC_TEST_DISKSERIAL")));
    else {
        wchar_t wd[MAX_PATH] = {0}; GetWindowsDirectoryW(wd, MAX_PATH);
        std::wstring vol = std::wstring(L"\\\\.\\") + wd[0] + L":";
        HANDLE hv = CreateFileW(vol.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hv != INVALID_HANDLE_VALUE) {
            uint8_t eb[512]; DWORD br = 0;
            if (DeviceIoControl(hv, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, eb, sizeof(eb), &br, nullptr) && ((VOLUME_DISK_EXTENTS*)eb)->NumberOfDiskExtents > 0) {
                DWORD dn = ((VOLUME_DISK_EXTENTS*)eb)->Extents[0].DiskNumber;
                HANDLE hd = CreateFileW((L"\\\\.\\PhysicalDrive" + std::to_wstring(dn)).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (hd != INVALID_HANDLE_VALUE) {
                    STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
                    std::vector<uint8_t> ob(4096);
                    if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), ob.data(), (DWORD)ob.size(), &br, nullptr)) {
                        auto* d = (STORAGE_DEVICE_DESCRIPTOR*)ob.data();
                        if (d->SerialNumberOffset && d->SerialNumberOffset < br) serial = licTrim(std::string((const char*)ob.data() + d->SerialNumberOffset));
                    }
                    CloseHandle(hd);
                }
            }
            CloseHandle(hv);
        }
    }
    std::string id; 
    if (!licJunk(serial)) { id = "D:" + serial; m.diskSrc = L"disk serial"; }
    else {
        wchar_t wd[MAX_PATH] = {0}; GetWindowsDirectoryW(wd, MAX_PATH); std::wstring root = std::wstring(1, wd[0]) + L":\\";
        DWORD vs = 0; GetVolumeInformationW(root.c_str(), nullptr, 0, &vs, nullptr, nullptr, nullptr, 0);
        char b[16]; snprintf(b, sizeof(b), "%08lX", (unsigned long)vs); id = std::string("V:") + b; m.diskSrc = L"fallback: Windows volume serial (blank disk serial)";
    }
    uint8_t h[32]; std::string in = "SKDISK1|" + id; skc::sha256(in.data(), in.size(), h); memcpy(m.disk, h, 4);
}
static const LicMachine& licMachine() {
    static LicMachine m; static bool done = false;
    if (!done) { licReadBoard(m); licReadDisk(m); done = true; }
    return m;
}
static std::wstring licBoardHex(const LicMachine& m) { return fromUtf8(skc::hexEnc(m.board, 8)); }

// ---- anti-tamper: the engine checks its own file against the SHA-256 stamped in at build time (tools/stamp_selfhash.py).
// Hash = whole file up to the Authenticode certificate table, with the PE checksum, the certificate directory entry and the
// 32-byte stamp itself zeroed (so signing the release later does not break it).
static volatile uint8_t g_selfSlot[48] __attribute__((used)) = { 'S','K','S','E','L','F','H','A','S','H','-','V','1',0,0,0 };
// fix selfcheck (2026-12-24, real Win10 32-bit PC with New 2): the check used to open its own file with FILE_SHARE_READ only.
// Any other program holding the file open with write or DELETE access at that moment (antivirus / backup / indexer scan,
// SnapKitSetup replacing files, a second SnapKit start) made CreateFile fail with a sharing violation, and a file that could
// not be READ was reported as "changed or damaged" - a genuine install stopped. Now: opened with every share flag (+ backup
// semantics), retried for up to ~6 s, and a file that cannot be read is NOT tampering (3 = could not check; work goes on, the
// reason goes to license.log). Only a real content mismatch (or a missing / broken stamp area) is 1 = changed.
static std::wstring g_selfWhy;      // the plain reason behind the last result (path, Windows error or the two hashes)
static bool licReadSelf(const std::wstring& path, std::vector<uint8_t>& f, DWORD& err) {
    err = 0;
    for (int attempt = 0; attempt < 25; ++attempt) {
        if (attempt) Sleep(attempt < 5 ? 100 : 250);
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) { err = GetLastError(); if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return false; continue; }
        LARGE_INTEGER sz{}; bool ok = GetFileSizeEx(h, &sz) != 0 && sz.QuadPart > 0 && sz.QuadPart <= (64ll << 20);
        if (ok) { f.resize((size_t)sz.QuadPart); ok = readAll(h, f.data(), (DWORD)f.size()); }
        if (!ok) err = GetLastError() ? GetLastError() : ERROR_READ_FAULT;
        CloseHandle(h);
        if (ok) return true;
    }
    return false;
}
static std::wstring licWinErr(DWORD e) {
    wchar_t* m = nullptr; std::wstring t = L"Windows error " + std::to_wstring(e);
    if (FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, MAKELANGID(LANG_ENGLISH, SUBLANG_DEFAULT), (LPWSTR)&m, 0, nullptr) && m) {
        std::wstring x = m; LocalFree(m); while (!x.empty() && (x.back() == L'\r' || x.back() == L'\n' || x.back() == L' ' || x.back() == L'.')) x.pop_back(); t += L": " + x;
    }
    return t;
}
static int licSelfCheck() {                                     // 0 ok, 1 changed, 2 not stamped, 3 could not be read (not tampering)
    static int cached = -1;
    if (cached >= 0) return cached;
    uint8_t want[32]; bool zero = true;
    for (int i = 0; i < 32; ++i) { want[i] = g_selfSlot[16 + i]; if (want[i]) zero = false; }
    if (zero) { g_selfWhy = L"this build has no self-check stamp"; return cached = 2; }
    wchar_t self[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring me = self;
#if SK_LIC_MASTER_IS_TEST
    { std::wstring alt = licTestEnv(L"SK_LIC_TEST_SELFPATH"); if (!alt.empty()) me = alt; }   // CI: hold / read another copy
#endif
    std::vector<uint8_t> f; DWORD err = 0;
    if (!licReadSelf(me, f, err)) { g_selfWhy = L"could not read the program file " + me + L" to check it (" + licWinErr(err) + L")"; return cached = 3; }
    if (f.size() < 0x200) { g_selfWhy = L"the program file " + me + L" is too small (" + std::to_wstring(f.size()) + L" bytes)"; return cached = 1; }
    uint32_t pe = skl::get32(&f[0x3C]);
    if ((size_t)pe + 0x100 > f.size() || memcmp(&f[pe], "PE\0\0", 4) != 0) { g_selfWhy = L"the program file " + me + L" is not a valid Windows program any more"; return cached = 1; }
    size_t opt = pe + 24; uint16_t magic = skl::get16(&f[opt]);
    size_t dirs = opt + (magic == 0x20b ? 112 : 96), sec = dirs + 4 * 8;
    uint32_t certOff = skl::get32(&f[sec]);
    size_t end = (certOff && certOff <= f.size()) ? certOff : f.size();
    memset(&f[opt + 64], 0, 4); memset(&f[sec], 0, 8);
    uint8_t mark[16]; for (int i = 0; i < 16; ++i) mark[i] = g_selfSlot[i];   // the slot itself is the only copy of the marker in the file
    size_t at = std::string::npos;
    for (size_t i = 0; i + 48 <= end; ++i) if (f[i] == mark[0] && memcmp(&f[i], mark, 16) == 0) { at = i; break; }
    if (at == std::string::npos) { g_selfWhy = L"the self-check area of " + me + L" is missing (the file is a different program)"; return cached = 1; }
    uint8_t onDisk[32]; memcpy(onDisk, &f[at + 16], 32);
    memset(&f[at + 16], 0, 32);
    uint8_t h[32]; skc::sha256(f.data(), end, h);
    g_selfHashHex = skc::hexEnc(h, 32);
    if (skc::ctEqual(h, want, 32)) { g_selfWhy.clear(); return cached = 0; }
    g_selfWhy = L"the content of " + me + L" (" + std::to_wstring(f.size()) + L" bytes) is not the original build: SHA-256 " + fromUtf8(g_selfHashHex.substr(0, 16)) +
                L"..., the build stamp says " + fromUtf8(skc::hexEnc(want, 8)) + L"..." + (memcmp(onDisk, want, 32) ? L" (the file on disk is another SnapKit build than the running one)" : L"");
    return cached = 1;
}

// ---- sealed markers (trial record). Sealed with AES-256-GCM under a key derived from the motherboard id: machine-bound,
// readable after a SnapKit reinstall, a Windows reinstall and from WinPE on the same PC. (Not a signature: see PLAN gaps.)
static const uint8_t LIC_PEPPER[32] = { 0x5b,0x13,0xc7,0x8e,0x21,0xf4,0x6a,0x90,0x3d,0xb2,0x47,0xe1,0x0c,0x99,0x72,0x5f,
                                        0xa8,0x36,0xde,0x04,0x6b,0xc1,0x18,0x8d,0xf0,0x2e,0x57,0xb9,0x43,0x7a,0xe6,0x95 };
static void licSealKey(const uint8_t board[8], uint8_t k[32]) {
    skc::Sha256 s; const char* d = "SNAPKIT-SEAL-1"; s.update(d, strlen(d)); s.update(LIC_PEPPER, 32); s.update(board, 8); s.final(k);
}
#pragma pack(push, 1)
struct LicTrial { char magic[4]; uint32_t ver; uint8_t board[8]; uint64_t start, lastSeen; uint32_t snaps, rollbacks; uint64_t rollbackAt; uint8_t pad[16]; };
#pragma pack(pop)
static bool licSeal(const LicTrial& t, std::vector<uint8_t>& out) {
    uint8_t k[32]; licSealKey(t.board, k);
    skc::Gcm g; if (!g.setKey(k)) return false;
    out.assign(4 + 12 + sizeof(t) + 16, 0); memcpy(out.data(), "SKT1", 4);
    if (!skc::randomBytes(out.data() + 4, 12)) return false;
    memcpy(out.data() + 16, &t, sizeof(t));
    return g.encrypt(out.data() + 4, "SKTRIAL1", 8, out.data() + 16, sizeof(t), out.data() + 16 + sizeof(t));
}
// 1 ok, 0 missing / not a marker, -1 sealed for another motherboard (or changed)
static int licUnseal(const std::vector<uint8_t>& in, const uint8_t board[8], LicTrial& t) {
    if (in.size() != 4 + 12 + sizeof(LicTrial) + 16 || memcmp(in.data(), "SKT1", 4) != 0) return 0;
    uint8_t k[32]; licSealKey(board, k);
    skc::Gcm g; if (!g.setKey(k)) return -1;
    std::vector<uint8_t> b(in.begin() + 16, in.begin() + 16 + sizeof(LicTrial));
    if (!g.decrypt(in.data() + 4, "SKTRIAL1", 8, b.data(), b.size(), in.data() + 16 + sizeof(LicTrial))) return -1;
    memcpy(&t, b.data(), sizeof(t));
    return (memcmp(t.magic, "SKTR", 4) == 0 && memcmp(t.board, board, 8) == 0) ? 1 : -1;
}
// locations (uninstall.cmd removes only %ProgramData%\SnapKit; the other three stay, so a reinstall never restarts the trial)
static std::wstring licDirPersist() { std::wstring p = pdDir(); return p.empty() ? L"" : p.substr(0, p.size() - 7) + L"SnapKitLicense"; }   // %ProgramData%\SnapKitLicense
static std::wstring licRegKey() { return L"SOFTWARE\\Classes\\SnapKit.License" + licTag(); }
static std::vector<std::wstring> licLocalStores() {
    std::vector<std::wstring> v; for (auto& s : allStores()) if (!isUnc(s)) v.push_back(s); return v;
}
static std::wstring licStoreTrialName(const LicMachine& m) { return L"\\sk-trial-" + licBoardHex(m) + licTag() + L".dat"; }
static std::wstring licStoreKeyName(const LicMachine& m) { return L"\\sk-license-" + licBoardHex(m) + licTag() + L".txt"; }
static bool licRegGet(const wchar_t* name, std::vector<uint8_t>& out) {
    HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, licRegKey().c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return false;
    DWORD sz = 0, ty = 0; bool ok = false;
    if (RegQueryValueExW(k, name, nullptr, &ty, nullptr, &sz) == ERROR_SUCCESS && sz && sz < 8192) { out.resize(sz); ok = RegQueryValueExW(k, name, nullptr, &ty, out.data(), &sz) == ERROR_SUCCESS; }
    RegCloseKey(k); return ok;
}
static bool licRegSet(const wchar_t* name, const std::vector<uint8_t>& v) {
    HKEY k; if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, licRegKey().c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS) return false;
    bool ok = RegSetValueExW(k, name, 0, REG_BINARY, v.data(), (DWORD)v.size()) == ERROR_SUCCESS; RegCloseKey(k); return ok;
}
static void licRegDel(const wchar_t* name) { HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, licRegKey().c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) { RegDeleteValueW(k, name); RegCloseKey(k); } }
static bool licWriteHidden(const std::wstring& path, const void* p, size_t n) {
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    bool ok = writeBytes(path, p, n);
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    return ok;
}
static std::vector<std::wstring> licTrialPaths(bool withStores) {
    const LicMachine& m = licMachine();
    std::vector<std::wstring> v;
    if (!licInPE()) { v.push_back(pdDir() + L"\\trial" + licTag() + L".dat"); v.push_back(licDirPersist() + L"\\trial" + licTag() + L".dat"); }
    if (withStores) for (auto& s : licLocalStores()) v.push_back(s + licStoreTrialName(m));
    return v;
}

// ---- licence verification
struct LicKeyInfo { skl::Pack pack; skl::Key key; bool diskChanged = false; std::string text; };
static int licVerifyText(const std::string& text, LicKeyInfo& ki, uint64_t now, std::wstring& why, bool checkBoard = true) {
    const LicMachine& m = licMachine();
    std::vector<uint8_t> mpub;
    if (!skc::hexDec(SK_LIC_MASTER_PUBKEY_HEX, mpub) || mpub.size() != 64) { why = L"bad built-in master key"; return LIC_RC_BADKEY; }
    if (!skl::licParse(text, ki.pack, ki.key)) { why = L"this is not a SnapKit activation key (wrong length or characters)"; return LIC_RC_BADKEY; }
    uint8_t h[32];
    skl::packHashToSign(ki.pack, h);
    if (!skc::ecdsaVerify(mpub.data(), h, ki.pack.sig)) { why = L"the credit pack inside the key is not signed by SnapKit (changed or fake)"; return LIC_RC_BADKEY; }
    if (ki.pack.first > ki.pack.last || ki.pack.quota == 0 || (uint64_t)ki.pack.last - ki.pack.first + 1 > ki.pack.quota) { why = L"the credit pack has an invalid serial range"; return LIC_RC_BADKEY; }
    skl::keyHashToSign(ki.pack, ki.key, h);
    if (!skc::ecdsaVerify(ki.pack.pub, h, ki.key.sig)) { why = L"the key signature is wrong (changed or not made by this distributor)"; return LIC_RC_BADKEY; }
    if (ki.key.serial < ki.pack.first || ki.key.serial > ki.pack.last) { why = L"the key's serial number is outside the distributor's credit pack"; return LIC_RC_RANGE; }
    if (ki.key.expiry && skl::dayOf(now) > ki.key.expiry) { why = L"this key has expired"; return LIC_RC_EXPIRED; }
    if (checkBoard && memcmp(ki.key.board, m.board, 8) != 0) { why = L"this key was made for a different PC (motherboard)"; return LIC_RC_WRONGPC; }
    ki.diskChanged = memcmp(ki.key.disk, m.disk, 4) != 0;
    ki.text = text;
    return 0;
}
static std::vector<std::string> licCandidates() {
    std::vector<std::string> v; std::vector<uint8_t> b;
    const LicMachine& m = licMachine();
    if (!licInPE()) {
        if (readBytes(licDirPersist() + L"\\license" + licTag() + L".txt", b, 8192)) v.push_back(std::string(b.begin(), b.end()));
        if (licRegGet(L"K", b)) v.push_back(std::string(b.begin(), b.end()));
    }
    for (auto& s : licLocalStores()) if (readBytes(s + licStoreKeyName(m), b, 8192)) v.push_back(std::string(b.begin(), b.end()));
    return v;
}

struct LicStatus {
    int state = LS_TRIAL; int daysLeft = 0; uint32_t snaps = 0; uint64_t start = 0, now = 0; bool haveKey = false; LicKeyInfo ki; bool weak = false;
    std::wstring note;
    // vss writers fix round (2026-12-23): the plain reason behind a state, for the status / Activate screen / license.log
    std::wstring reason;              // trial | licensed | ended | clock | key-other-pc | trial-data-damaged | changed | duplicate | blocked
    std::wstring why;                 // one EN line with the dates
    uint64_t lastSeen = 0;
    bool created = false;             // no trial record existed before this check (a new trial started now)
};
static std::wstring licDate(uint64_t unixSec) {
    if (!unixSec) return L"";
    time_t t = (time_t)unixSec; struct tm g = *gmtime(&t);
    wchar_t b[16]; swprintf(b, 16, L"%04d-%02d-%02d", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday); return b;
}
static uint32_t licMaxSnaps() { std::wstring e = licTestEnv(L"SK_LIC_TEST_MAXSNAPS"); return e.empty() ? (uint32_t)SK_TRIAL_MAX_SNAPS : (uint32_t)_wtoi(e.c_str()); }
static uint64_t licMaxMB() { std::wstring e = licTestEnv(L"SK_LIC_TEST_MAXMB"); return e.empty() ? (uint64_t)SK_TRIAL_MAX_SNAP_MB : (uint64_t)_wtoi64(e.c_str()); }

static LicStatus licEval(bool writeBack = true) {
    LicStatus st; st.now = licNow();
    const LicMachine& m = licMachine(); st.weak = m.weak;
    int selfRc = licSelfCheck();
    if (selfRc == 1 || (selfRc == 2 && !licTestBuild())) {
        st.state = LS_CHANGED; st.reason = L"changed"; st.why = g_selfWhy;
        return st;
    }
    if (selfRc == 3) {                                          // fix selfcheck: could not READ the file (in use / locked) - not tampering
        st.note = L"Note: the program file self-check could not run this time (" + g_selfWhy + L"). SnapKit keeps working; it checks again at the next start.";
        if (!licInPE() && !licBypass()) appendLog(L"license.log", nowText() + L"  self-check skipped: " + g_selfWhy);
    }
    bool otherPcKey = false;
    for (auto& c : licCandidates()) {
        LicKeyInfo ki; std::wstring why;
        int rc = licVerifyText(c, ki, st.now, why);
        if (rc == 0) { st.haveKey = true; st.ki = ki; break; }
        if (rc == LIC_RC_WRONGPC) otherPcKey = true;
    }
    if (st.haveKey) {
        st.state = LS_LICENSED;
        int bk = onlBlockKind(st.ki.key.serial);                // 0.7 F2: the server said duplicate / blacklisted (signed marker)
        if (bk) st.state = bk == 2 ? LS_BLOCKED : LS_DUPLICATE;
        if (st.ki.diskChanged && !licInPE()) {                  // disk-only change (clone / new disk): keep working, log once per disk
            std::wstring flag = licDirPersist() + L"\\disk-" + fromUtf8(skc::hexEnc(m.disk, 4)) + licTag() + L".seen";
            if (!fileExists(flag)) {
                secMkdir(licDirPersist()); writeBytes(flag, "1", 1);
                appendLog(L"license.log", nowText() + L"  Windows disk changed (motherboard unchanged) - licence still valid, serial " + std::to_wstring(st.ki.key.serial));
                auditWrite(L"license", L"ok", L"disk changed, same motherboard - licence kept");
            }
            st.note = L"Windows disk changed since activation (motherboard is the same) - the licence stays valid.";
        }
    }
    // ---- trial record (merged from every copy)
    LicTrial t{}; bool have = false, foreign = false;
    auto merge = [&](const std::vector<uint8_t>& b, bool local) {
        LicTrial x{}; int r = licUnseal(b, m.board, x);
        if (r < 0 && local) foreign = true;
        if (r <= 0) return;
        if (!have) { t = x; have = true; return; }
        t.start = std::min(t.start, x.start); t.lastSeen = std::max(t.lastSeen, x.lastSeen); t.snaps = std::max(t.snaps, x.snaps);
        t.rollbacks = std::max(t.rollbacks, x.rollbacks); if (x.rollbackAt) t.rollbackAt = std::max(t.rollbackAt, x.rollbackAt);
    };
    int nCopies = 0; std::vector<uint8_t> b;
    auto paths = licTrialPaths(true);
    size_t nLocal = licInPE() ? 0 : 2;
    for (size_t i = 0; i < paths.size(); ++i) if (readBytes(paths[i], b, 4096)) { merge(b, i < nLocal); ++nCopies; }
    if (!licInPE() && licRegGet(L"T", b)) { merge(b, true); ++nCopies; }
    bool created = false;
    if (!have) {
        memcpy(t.magic, "SKTR", 4); t.ver = 1; memcpy(t.board, m.board, 8);
        t.start = st.now;
        // first start without any marker: the oldest snapshot in this PC's stores counts as the start (markers deleted by hand)
        for (auto& s : licLocalStores()) for (auto& e : listImages(s)) {
            uint64_t u = e.h.createdFileTime / 10000000ull; if (u > 11644473600ull) u -= 11644473600ull; else continue;
            if (u > skl::DAY0_UNIX && u < t.start) t.start = u;
        }
        t.lastSeen = st.now; created = true;
    }
    bool dirty = created;
    const uint64_t TOL = 6 * 3600;
    if (st.now + TOL < t.lastSeen) { if (!t.rollbackAt) { t.rollbackAt = t.lastSeen; ++t.rollbacks; dirty = true; } }
    else { if (t.rollbackAt) { t.rollbackAt = 0; dirty = true; } if (st.now > t.lastSeen + 600) { t.lastSeen = st.now; dirty = true; } }
    uint64_t eff = std::max(st.now, t.lastSeen);
    uint64_t end = t.start + (uint64_t)SK_TRIAL_DAYS * 86400ull;
    st.start = t.start; st.snaps = t.snaps; st.lastSeen = t.lastSeen; st.created = created;
    st.daysLeft = eff >= end ? 0 : (int)((end - eff + 86399) / 86400);
    if (!st.haveKey) {
        if (otherPcKey) st.state = LS_PCCHANGED;
        else if (t.rollbackAt) st.state = LS_CLOCK;
        else if (eff >= end) st.state = LS_ENDED;
        else if (created && foreign) { st.state = LS_PCCHANGED; dirty = false; }   // hardware changed: never a fresh trial
        else if (created && licInPE()) { st.state = LS_TRIAL; dirty = false; }
        else st.state = LS_TRIAL;
        if (licInPE() && !created) { /* WinPE: read only */ }
    }
    // plain reason + dates (shown by 'license status', the window app's Activate screen and license.log)
    switch (st.state) {
    case LS_LICENSED: st.reason = L"licensed"; break;
    case LS_TRIAL:    st.reason = L"trial"; st.why = L"trial started " + licDate(t.start) + L", ends " + licDate(end); break;
    case LS_ENDED:    st.reason = L"ended"; st.why = L"trial started " + licDate(t.start) + L" and ended " + licDate(end); break;
    case LS_CLOCK:    st.reason = L"clock"; st.why = L"the PC clock says " + licDate(st.now) + L", but SnapKit already saw " + licDate(t.rollbackAt ? t.rollbackAt : t.lastSeen) + L" on this PC"; break;
    case LS_PCCHANGED:
        if (otherPcKey) { st.reason = L"key-other-pc"; st.why = L"the activation key saved on this PC was made for another PC (motherboard)"; }
        else { st.reason = L"trial-data-damaged"; st.why = L"the trial data on this PC cannot be read with this PC's motherboard id (damaged, or from another PC / older hardware)"; }
        break;
    case LS_DUPLICATE: st.reason = L"duplicate"; break;
    case LS_BLOCKED:   st.reason = L"blocked"; break;
    default: break;
    }
    if (writeBack && dirty && !licInPE()) {
        std::vector<uint8_t> sealed;
        if (licSeal(t, sealed)) {
            CreateDirectoryW(pdDir().c_str(), nullptr);
            std::wstring pdir = licDirPersist();
            secMkdir(pdir); SetFileAttributesW(pdir.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
            auto p = licTrialPaths(false);
            for (auto& x : p) licWriteHidden(x, sealed.data(), sealed.size());
            licRegSet(L"T", sealed);
            // the store copy is written when the trial starts, on a new day and on a snapshot count change - never after the trial ended
            bool storeToo = created || st.state == LS_TRIAL;
            if (storeToo) for (auto& s : licLocalStores()) {
                std::wstring f = s + licStoreTrialName(m); std::vector<uint8_t> old; LicTrial o{};
                bool same = readBytes(f, old, 4096) && licUnseal(old, m.board, o) == 1 && o.start == t.start && o.snaps == t.snaps && o.lastSeen / 86400 == t.lastSeen / 86400 && o.rollbackAt == t.rollbackAt;
                if (!same) licWriteHidden(f, sealed.data(), sealed.size());
            }
        }
    }
    (void)nCopies;
    return st;
}
static void licAddSnaps(int n) {                                 // trial snapshot counter (used only when the cap switch is on)
    if (n <= 0 || licBypass()) return;
    LicStatus s = licEval(false);
    if (s.state != LS_TRIAL) return;
    const LicMachine& m = licMachine();
    // re-read the merged record and write it back with the new count
    LicTrial t{}; bool have = false; std::vector<uint8_t> b;
    for (auto& p : licTrialPaths(true)) if (readBytes(p, b, 4096)) { LicTrial x{}; if (licUnseal(b, m.board, x) == 1) { if (!have || x.snaps > t.snaps) { uint64_t st0 = have ? std::min(t.start, x.start) : x.start; t = x; t.start = st0; } have = true; } }
    if (licRegGet(L"T", b)) { LicTrial x{}; if (licUnseal(b, m.board, x) == 1) { if (!have || x.snaps > t.snaps) { uint64_t st0 = have ? std::min(t.start, x.start) : x.start; t = x; t.start = st0; } have = true; } }
    if (!have) return;
    t.snaps += (uint32_t)n;
    std::vector<uint8_t> sealed; if (!licSeal(t, sealed)) return;
    for (auto& p : licTrialPaths(true)) licWriteHidden(p, sealed.data(), sealed.size());
    licRegSet(L"T", sealed);
}

// one license.log line per state change (and at most one per day for the same state), so a support log shows WHY
static void licLogState(const LicStatus& s, const wchar_t* where) {
    if (licInPE() || licBypass()) return;
    std::wstring pd = pdDir(); if (pd.empty()) return;
    std::wstring line = std::wstring(LIC_STATE_WORD[s.state]) + L" (" + s.reason + L")" + (s.why.empty() ? L"" : L": " + s.why);
    std::wstring key = licDate(licNow()) + L" " + line, f = pd + L"\\license-last" + licTag() + L".txt";
    std::vector<uint8_t> b; std::string k8 = toUtf8(key);
    if (readBytes(f, b, 4096) && std::string(b.begin(), b.end()) == k8) return;
    CreateDirectoryW(pd.c_str(), nullptr);
    writeBytes(f, k8.data(), k8.size());
    appendLog(L"license.log", nowText() + L"  " + where + L": " + line);
}

// ---- messages (GUI shows its own EN + AR text for these exit codes)
static int licStopCode(const LicStatus& s) {
    switch (s.state) { case LS_ENDED: return LIC_RC_ENDED; case LS_CLOCK: return LIC_RC_CLOCK; case LS_PCCHANGED: return LIC_RC_WRONGPC; case LS_CHANGED: return LIC_RC_CHANGED; case LS_DUPLICATE: return 88; case LS_BLOCKED: return 89; default: return 0; }
}
static void licStopMessage(const LicStatus& s) {
    switch (s.state) {
    case LS_ENDED: epr(L"Trial ended - activate to restore or take snapshots. Your snapshots are safe and kept; activating a key unlocks them.\n"
                       L"  snapkit license request   (this PC's request code)   ->   snapkit license activate <key>\n"); break;
    case LS_CLOCK: epr(L"The PC clock was set back (it is earlier than SnapKit last saw). Set the correct date and time - SnapKit works again then.\n"); break;
    case LS_PCCHANGED: epr(L"This PC's motherboard changed, so the licence (or trial) of the old PC does not apply. Activate a key for this PC:\n"
                           L"  snapkit license request   ->   send the code to your distributor   ->   snapkit license activate <key>\n"); break;
    case LS_CHANGED: epr(L"This SnapKit program file is not the original file from setup: its content was changed or damaged. Reinstall SnapKit from the original setup, or run SnapKitSetup.exe /update (it puts back the original program files). Your snapshots are safe.\n"); break;
    case LS_DUPLICATE: epr(L"This activation key is activated on another PC (one key = one PC). SnapKit is stopped on this PC until it has its own key. Your snapshots are safe and kept.\n"); break;
    case LS_BLOCKED: epr(L"This activation key is blocked by SnapKit (used on too many PCs). Contact your seller or Anis Ansari, anis.ansari1991@gmail.com. Your snapshots are safe and kept.\n"); break;
    default: break;
    }
}
// what still runs without a licence (after the trial): licence commands, information, setup / settings, turning things OFF
static bool licFree(const std::wstring& cmd, const std::vector<std::wstring>& a) {
    std::wstring s0 = a.empty() ? L"" : lower(a[0]);
    static const wchar_t* freeCmds[] = { L"license", L"licenses", L"about", L"--version", L"help", L"selftest", L"list", L"info", L"stores", L"volumes", L"disks",
        L"diskof", L"checkdisk", L"copy-boot", L"store-init", L"store-plan", L"store-map", L"config", L"exclude", L"retention", L"schedule", L"password",
        L"reset-request", L"reset-apply", L"secure", L"cert-clean", L"menu-ask", L"boot-unlock", L"pc-key", L"store-register", L"nas-add", L"nas-list", L"nas-remove", L"audit", L"verify-log", L"timing-log", L"space", L"update", L"online", L"snapshot-why", L"store-part", L"progfiles" };   // update / online check themselves
    for (auto* c : freeCmds) if (cmd == c) return true;
    static const wchar_t* offSubs[] = { L"status", L"off", L"remove", L"clear", L"disconnect", L"unpair", L"list" };
    if (cmd == L"agent" || cmd == L"shield" || cmd == L"watch" || cmd == L"rescue" || cmd == L"boot-key" || cmd == L"telegram" || cmd == L"cloud" || cmd == L"console")
        for (auto* o : offSubs) if (s0 == o) return true;
    if (cmd.empty()) return true;
    return false;
}
// the gate before every command (and again inside create / restore)
static int licGate(const std::wstring& cmd, const std::vector<std::wstring>& a, int newSnaps, const std::vector<std::wstring>* drives) {
    if (licBypass() || licFree(cmd, a)) return 0;
    LicStatus s = licEval(true);
    if (s.state == LS_LICENSED) return 0;
    if (s.state != LS_TRIAL) { licStopMessage(s); if (!s.why.empty()) epr(L"Reason: %ls.\n", s.why.c_str()); licLogState(s, cmd.c_str()); return licStopCode(s); }
    if (newSnaps > 0) {
        uint32_t cap = licMaxSnaps();
        if (cap && s.snaps + (uint32_t)newSnaps > cap) {
            epr(L"Trial limit: %u of %u trial snapshots used. Activate SnapKit to take more snapshots.\n", s.snaps, cap);
            return LIC_RC_CAP;
        }
        uint64_t mb = licMaxMB();
        if (mb && drives) for (auto& d : *drives) {
            std::wstring root = d.substr(0, 2) + L"\\"; ULARGE_INTEGER fr{}, tot{};
            if (GetDiskFreeSpaceExW(root.c_str(), &fr, &tot, nullptr) && (tot.QuadPart - fr.QuadPart) / (1024 * 1024) > mb) {
                epr(L"Trial limit: drive %ls has more than %llu MB of data. Activate SnapKit to snapshot it.\n", d.c_str(), (unsigned long long)mb);
                return LIC_RC_CAP;
            }
        }
    }
    return 0;
}
static void licGuard(const wchar_t* what) {                      // second check placed inside create / restore themselves
    if (licBypass()) return;
    LicStatus s = licEval(false);
    if (s.state == LS_LICENSED || s.state == LS_TRIAL) return;
    licStopMessage(s); if (s.state == LS_CHANGED && !s.why.empty()) epr(L"Reason: %ls.\n", s.why.c_str()); epr(L"(%ls refused)\n", what);
    ExitProcess((UINT)licStopCode(s));
}

// ---- snapkit license status | activate <key|file> | request | remove
static std::wstring licDayText(uint16_t d) {
    if (!d) return L"never";
    time_t t = (time_t)(skl::DAY0_UNIX + (uint64_t)d * 86400ull); struct tm g = *gmtime(&t);
    wchar_t b[16]; swprintf(b, 16, L"%04d-%02d-%02d", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday); return b;
}
static std::wstring licRequestCode() { skl::Request r; const LicMachine& m = licMachine(); memcpy(r.board, m.board, 8); memcpy(r.disk, m.disk, 4); return fromUtf8(skl::requestText(r)); }
static int cmdLicense(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    const LicMachine& m = licMachine();
    if (sub == L"request") {
        pr(L"Request code: %ls\n", licRequestCode().c_str());
        if (!g_opt.tsv) pr(L"Send this code to your SnapKit distributor (or Anis Ansari, anis.ansari1991@gmail.com). The key you get back works only on this PC.\n");
        return 0;
    }
    if (sub == L"init") {                                       // install.cmd: the trial starts at install (before the first snapshot)
        if (licBypass()) { pr(L"Licence: test bypass (CI TEST build).\n"); return 0; }
        LicStatus s = licEval(true);
        if (s.state == LS_TRIAL) {
            bool fresh = s.created;
            pr(fresh ? L"Licence: 15-day trial started on %ls, it ends %ls.\n" : L"Licence: trial already running on this PC since %ls (a reinstall does not restart it), it ends %ls.\n",
               licDate(s.start).c_str(), licDate(s.start + (uint64_t)SK_TRIAL_DAYS * 86400ull).c_str());
            appendLog(L"license.log", nowText() + (fresh ? L"  install: trial started " : L"  install: trial already running since ") + licDate(s.start) + L", ends " + licDate(s.start + (uint64_t)SK_TRIAL_DAYS * 86400ull));
        } else if (s.state == LS_LICENSED) pr(L"Licence: activated on this PC.\n");
        else { pr(L"Licence: NOT running on this PC - %ls (%ls).\n", LIC_STATE_WORD[s.state], s.why.c_str()); licLogState(s, L"install"); }
        return 0;
    }
    if (sub == L"machine") {                                     // which ids the binding uses (no raw serials shown)
        pr(L"Motherboard: %ls  (%ls)\nWindows disk: %ls  (%ls)\nRequest code: %ls\n", licBoardHex(m).c_str(), m.boardSrc.c_str(),
           fromUtf8(skc::hexEnc(m.disk, 4)).c_str(), m.diskSrc.c_str(), licRequestCode().c_str());
        return 0;
    }
    if (sub == L"activate") {
        if (a.size() < 2) { epr(L"usage: snapkit license activate <key | key file>\n"); return 1; }
        if (licSelfCheck() == 1) { LicStatus x; x.state = LS_CHANGED; x.why = g_selfWhy; licStopMessage(x); epr(L"Reason: %ls.\n", x.why.c_str()); return LIC_RC_CHANGED; }
        bool offlineOnly = false; std::vector<std::wstring> parts;
        for (size_t i = 1; i < a.size(); ++i) { if (lower(a[i]) == L"--offline") offlineOnly = true; else parts.push_back(a[i]); }
        if (parts.empty()) { epr(L"usage: snapkit license activate <key | key file> [--offline]\n"); return 1; }
        std::string text = toUtf8(parts[0]);
        std::vector<uint8_t> fb;
        if (fileExists(parts[0]) && readBytes(parts[0], fb, 8192)) text.assign(fb.begin(), fb.end());
        for (size_t i = 1; i < parts.size(); ++i) text += toUtf8(parts[i]);   // key pasted as several arguments
        LicKeyInfo ki; std::wstring why;
        int rc = licVerifyText(text, ki, licNow(), why);
        if (rc) {
            epr(L"Activation refused: %ls.\n", why.c_str());
            if (rc == LIC_RC_WRONGPC) epr(L"This PC's request code is %ls - ask for a key made for it.\n", licRequestCode().c_str());
            auditWrite(L"license-activate", L"fail(" + std::to_wstring(rc) + L")", why);
            return rc;
        }
        std::string clean = skl::licText(ki.pack, ki.key);
        // 0.7 F2: ask the activation server first (one key = one PC); no server / no internet -> offline activation as before
        int orc = onlActivate(clean, ki.key.serial, offlineOnly);
        if (orc == 88 || orc == 89) { auditWrite(L"license-activate", L"fail(" + std::to_wstring(orc) + L")", L"refused by the activation server"); return orc; }
        std::wstring dir = licDirPersist(); secMkdir(dir); SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        bool ok = writeBytes(dir + L"\\license" + licTag() + L".txt", clean.data(), clean.size());
        ok = licRegSet(L"K", std::vector<uint8_t>(clean.begin(), clean.end())) || ok;
        for (auto& s : licLocalStores()) licWriteHidden(s + licStoreKeyName(m), clean.data(), clean.size());   // WinPE boot restore reads this copy
        if (!ok) { epr(L"ERROR: the licence could not be saved (run as Administrator).\n"); return 1; }
        pr(L"SnapKit activated. Edition: %hs, serial %u, distributor %u, valid until: %ls.\n", skl::editionName(ki.key.edition), ki.key.serial, ki.pack.dist, licDayText(ki.key.expiry).c_str());
        if (ki.diskChanged) pr(L"Note: the Windows disk differs from the request code (motherboard matches) - accepted.\n");
        pr(orc == 0 ? L"Activated online: the SnapKit server confirmed this key for this PC.\n"
                    : L"Activated offline. It is confirmed online automatically when this PC has internet (light daily check).\n");
        pr(L"All snapshots on this PC can be restored again.\n");
        auditWrite(L"license-activate", L"ok", L"serial " + std::to_wstring(ki.key.serial) + L" distributor " + std::to_wstring(ki.pack.dist));
        return 0;
    }
    if (sub == L"remove") {
        DeleteFileW((licDirPersist() + L"\\license" + licTag() + L".txt").c_str());
        licRegDel(L"K");
        for (auto& s : licLocalStores()) { std::wstring f = s + licStoreKeyName(m); SetFileAttributesW(f.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(f.c_str()); }
        pr(L"Licence removed from this PC (snapshots are not touched).\n");
        auditWrite(L"license-remove", L"ok", L"");
        return 0;
    }
    if (sub == L"online") return cmdLicenseOnline(a);
    if (sub == L"check") { bool force = false; for (auto& x : a) if (lower(x) == L"--force" || lower(x) == L"--now") force = true; return onlCheck(force, g_opt.quiet); }
    if (sub != L"status") { epr(L"usage: snapkit license status [--tsv] | activate <key|file> [--offline] | request | remove | machine | online [--tsv] | check [--force]\n"); return 1; }
    LicStatus s; if (licBypass()) s.daysLeft = SK_TRIAL_DAYS; else s = licEval(true);   // bypass: CI test builds only
    uint32_t cap = licMaxSnaps();
    if (g_opt.tsv) {
        // state  daysLeft  trialDays  snapsUsed  snapsMax  edition  serial  distributor  expiry  requestCode  boardSource  diskChanged  online  onlineConfirmed
        //   + (2026-12-23) reason  trialStart  trialEnd  lastSeen  why(EN)
        std::wstring ost = L"off", oconf; if (!licBypass()) onlStatusFields(s.haveKey ? s.ki.key.serial : 0, ost, oconf);
        pr(L"%ls\t%d\t%d\t%u\t%u\t%hs\t%u\t%u\t%ls\t%ls\t%ls\t%d\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", LIC_STATE_WORD[s.state], s.daysLeft, SK_TRIAL_DAYS, s.snaps, cap,
           s.haveKey ? skl::editionName(s.ki.key.edition) : "", s.haveKey ? s.ki.key.serial : 0, s.haveKey ? s.ki.pack.dist : 0,
           s.haveKey ? licDayText(s.ki.key.expiry).c_str() : L"", licRequestCode().c_str(), m.boardSrc.c_str(), s.haveKey && s.ki.diskChanged ? 1 : 0, ost.c_str(), oconf.c_str(),
           licBypass() ? L"bypass" : s.reason.c_str(), licDate(s.start).c_str(), s.start ? licDate(s.start + (uint64_t)SK_TRIAL_DAYS * 86400ull).c_str() : L"",
           licDate(s.lastSeen).c_str(), s.why.c_str());
        if (!licBypass() && s.state != LS_TRIAL && s.state != LS_LICENSED) licLogState(s, L"status");
        return 0;
    }
    pr(L"SnapKit %ls - %ls\n", SK_VER_SHOW, SK_CREDIT);
    switch (s.state) {
    case LS_LICENSED: pr(L"Status: ACTIVATED - %hs edition, serial %u, distributor %u, valid until %ls.\n", skl::editionName(s.ki.key.edition), s.ki.key.serial, s.ki.pack.dist, licDayText(s.ki.key.expiry).c_str()); break;
    case LS_TRIAL:
        pr(L"Status: TRIAL - %d of %d days left.\n", s.daysLeft, SK_TRIAL_DAYS);
        if (cap) pr(L"Trial snapshots: %u of %u used (%u left).\n", s.snaps, cap, s.snaps >= cap ? 0 : cap - s.snaps);
        break;
    case LS_ENDED: pr(L"Status: TRIAL ENDED - activate to restore or take snapshots (your snapshots are kept).\n"); break;
    case LS_CLOCK: pr(L"Status: STOPPED - the PC clock was set back. Correct the date and time.\n"); break;
    case LS_PCCHANGED: pr(L"Status: NOT ACTIVATED for this PC (motherboard changed) - activate a key made for this PC.\n"); break;
    case LS_CHANGED: pr(L"Status: STOPPED - this SnapKit program file is not the original file from setup (its content was changed or damaged); reinstall SnapKit or run SnapKitSetup.exe /update.\n"); break;
    case LS_DUPLICATE: pr(L"Status: STOPPED - this key (serial %u) is activated on another PC; this PC needs its own key (snapshots are kept).\n", s.ki.key.serial); break;
    case LS_BLOCKED: pr(L"Status: STOPPED - this key (serial %u) is blocked by SnapKit (snapshots are kept).\n", s.ki.key.serial); break;
    }
    if (!s.note.empty()) pr(L"%ls\n", s.note.c_str());
    if (!s.why.empty() && !licBypass()) pr(L"Reason: %ls.\n", s.why.c_str());
    if (!licBypass() && s.state != LS_TRIAL && s.state != LS_LICENSED) licLogState(s, L"status");
    if (s.haveKey && !licBypass()) {
        std::wstring ost, oconf; onlStatusFields(s.ki.key.serial, ost, oconf);
        pr(L"Online: %ls\n", ost == L"ok" ? (L"confirmed by the SnapKit server" + (oconf.empty() ? L"" : L" (" + oconf + L")")).c_str() : ost == L"off" ? L"offline activation (no server in this build)" :
                             ost == L"duplicate" ? L"key activated on another PC" : ost == L"blocked" ? L"key blocked" : L"not yet confirmed (checked automatically when online)");
    }
    pr(L"Request code (for a key bound to this PC): %ls\n", licRequestCode().c_str());
    if (m.weak) pr(L"Note: this PC has blank motherboard serials; SnapKit uses %ls.\n", m.boardSrc.c_str());
#if SK_LIC_MASTER_IS_TEST
    pr(L"NOTE: this build uses the TEST licence master key (CI build).\n");
#endif
    return s.state == LS_LICENSED || s.state == LS_TRIAL ? 0 : licStopCode(s);
}
#else
static int licGate(const std::wstring&, const std::vector<std::wstring>&, int, const std::vector<std::wstring>*) { return 0; }
static void licGuard(const wchar_t*) {}
static void licAddSnaps(int) {}
#endif

// ---------------------------------------------------------------- 0.7 feature 2: online activation + auto update
// Server: server/ (Cloudflare Worker, free tier). Nothing here is required: without a server URL or without internet SnapKit
// keeps the offline activation (0.7 F1) and simply tries again later.
//  * Online activation: "license activate" asks the server first (key + this PC's motherboard id + a random install id).
//    One key = one machine: the server binds the serial to the first motherboard; another motherboard with the same serial
//    is refused (duplicate) and after a few such PCs the serial is blacklisted (leaked key). Offline activation stays the
//    fallback when the server cannot be reached; it is confirmed later by the light daily check.
//  * Every answer is signed by the SERVER key (ECDSA P-256, only its PUBLIC half is in SnapKit) and carries our nonce, so
//    a fake server or a replayed old answer is ignored. A duplicate / blacklisted answer stops the licence (exit 88 / 89):
//    small signed marker files, snapshot files are never opened, changed or deleted; "Activate" again after Anis unblocks.
//  * Auto update: a manifest (version, URL, size, SHA-256) signed OFFLINE with Anis's UPDATE key; the setup file is
//    downloaded, its size + SHA-256 checked, then SnapKitSetup.exe /update replaces only the program files.
//    A changed SnapKit (self-hash fails) or a blocked key gets no update (checked here and on the server).
#if SKF_LICENSE
static const int LIC_RC_DUPLICATE = 88, LIC_RC_BLOCKED = 89;
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 0x00000200
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif
static std::wstring onlUrl() {
    std::wstring u = setting(L"onlineapi", fromUtf8(SK_ONLINE_URL_STR));
    while (!u.empty() && (u.back() == L'/' || u.back() == L' ')) u.pop_back();
    return lower(u) == L"off" ? L"" : u;
}
static uint64_t onlNow() { return licNow(); }
static std::string onlHex(const void* p, size_t n) { return skc::hexEnc((const uint8_t*)p, n); }
// ---- one HTTP(S) request; short time limits so a PC without internet never waits long. sink: body -> file (downloads)
struct OnResp { int code = 0; std::string body; DWORD err = 0; uint64_t got = 0; };
static int onlHttp(const std::wstring& method, const std::wstring& url, const std::string& body, OnResp& r, HANDLE sink = INVALID_HANDLE_VALUE, DWORD recvMs = 30000) {
    r = OnResp();
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    std::vector<wchar_t> host(512), path(8192);
    uc.lpszHostName = host.data(); uc.dwHostNameLength = 511; uc.lpszUrlPath = path.data(); uc.dwUrlPathLength = 8191;
    std::vector<wchar_t> extra(8192); uc.lpszExtraInfo = extra.data(); uc.dwExtraInfoLength = 8191;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) { r.err = GetLastError(); return 0; }
    std::wstring full = std::wstring(path.data()) + extra.data();
    HINTERNET s = WinHttpOpen((L"SnapKit/" + std::wstring(SK_VER) + L" (Anis Ansari)").c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) { r.err = GetLastError(); return 0; }
    skTlsSet(s);   // sec fix 26
    WinHttpSetTimeouts(s, 8000, 8000, 15000, (int)recvMs);
    if (HINTERNET c = WinHttpConnect(s, host.data(), uc.nPort, 0)) {
        DWORD fl = uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
        if (HINTERNET q = WinHttpOpenRequest(c, method.c_str(), full.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, fl)) {
            const wchar_t* hdr = body.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : L"Content-Type: application/json\r\n";
            if (WinHttpSendRequest(q, hdr, body.empty() ? 0 : (DWORD)-1L, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) && WinHttpReceiveResponse(q, nullptr)) {
                DWORD sc = 0, sz = sizeof(sc);
                WinHttpQueryHeaders(q, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sz, WINHTTP_NO_HEADER_INDEX);
                r.code = (int)sc;
                bool toFile = sink != INVALID_HANDLE_VALUE && r.code == 200;
                std::vector<char> b(1 << 16); DWORD n = 0;
                while (WinHttpReadData(q, b.data(), (DWORD)b.size(), &n) && n) {
                    if (toFile) { if (!writeAll(sink, b.data(), n)) { r.err = GetLastError(); break; } r.got += n; }
                    else if (r.body.size() < (1u << 20)) r.body.append(b.data(), n);
                }
            } else r.err = GetLastError();
            WinHttpCloseHandle(q);
        } else r.err = GetLastError();
        WinHttpCloseHandle(c);
    } else r.err = GetLastError();
    WinHttpCloseHandle(s);
    return r.code;
}
static std::wstring onlNetWhy(const OnResp& r) {
    if (r.code) return L"the SnapKit server answered HTTP " + std::to_wstring(r.code);
    if (r.err == 12175 || r.err == 12157) return L"secure connection (TLS) failed - on Windows 7 install update KB3140245 (TLS 1.2)";
    return L"no connection to the SnapKit server (WinHTTP error " + std::to_wstring(r.err) + L") - no internet?";
}
static std::string onlJsonField(const std::string& s, const char* key) {     // flat JSON, plain values only (token, sig, status, why)
    std::string k = std::string("\"") + key + "\""; size_t p = s.find(k); if (p == std::string::npos) return "";
    p = s.find(':', p + k.size()); if (p == std::string::npos) return "";
    ++p; while (p < s.size() && s[p] == ' ') ++p;
    if (p < s.size() && s[p] == '"') { size_t e = s.find('"', p + 1); return e == std::string::npos ? "" : s.substr(p + 1, e - p - 1); }
    size_t e = s.find_first_of(",}", p); return s.substr(p, e == std::string::npos ? std::string::npos : e - p);
}
// ---- state: %ProgramData%\SnapKitLicense (hidden; uninstall leaves it, like the licence itself)
static std::wstring onlStatePath() { return licDirPersist() + L"\\online" + licTag() + L".txt"; }
static std::map<std::wstring, std::wstring> onlLoad() {
    std::map<std::wstring, std::wstring> m;
    for (auto& l : readLines(onlStatePath())) { size_t e = l.find(L'='); if (e != std::wstring::npos) m[l.substr(0, e)] = l.substr(e + 1); }
    return m;
}
static void onlSave(const std::map<std::wstring, std::wstring>& m) {
    std::vector<std::wstring> v{L"# SnapKit online activation state - Developed by Anis Ansari - anis.ansari1991@gmail.com"};
    for (auto& kv : m) v.push_back(kv.first + L"=" + kv.second);
    secMkdir(licDirPersist()); SetFileAttributesW(licDirPersist().c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    writeLines(onlStatePath(), v);
}
static std::string onlInstId() {                                // random id of this installation (sent with every call)
    std::wstring p = licDirPersist() + L"\\inst" + licTag() + L".txt"; std::vector<uint8_t> b;
    if (readBytes(p, b, 64) && b.size() >= 32) { std::string s(b.begin(), b.begin() + 32); bool ok = true; for (char c : s) if (!isxdigit((unsigned char)c)) ok = false; if (ok) return s; }
    uint8_t r[16]; skc::randomBytes(r, 16); std::string s = onlHex(r, 16);
    secMkdir(licDirPersist()); writeBytes(p, s.data(), s.size());
    return s;
}
// ---- signed answers
struct OnAns { std::map<std::string, std::string> f; std::string token, sig; };
static bool onlVerify(const std::string& token, const std::string& sigHex) {
    std::vector<uint8_t> pub, sig;
    if (!skc::hexDec(SK_ONLINE_PUBKEY_HEX, pub) || pub.size() != 64 || !skc::hexDec(sigHex, sig) || sig.size() != 64) return false;
    skc::Sha256 h; const char* d = "SNAPKIT-ONLINE-1"; h.update(d, strlen(d)); h.update(token.data(), token.size());
    uint8_t dg[32]; h.final(dg);
    return skc::ecdsaVerify(pub.data(), dg, sig.data());
}
static bool onlParse(const std::string& token, const std::string& sig, OnAns& a) {
    if (!onlVerify(token, sig)) return false;
    a.token = token; a.sig = sig; a.f.clear();
    size_t st = 0;
    while (st <= token.size()) {
        size_t e = token.find(';', st); if (e == std::string::npos) e = token.size();
        std::string kv = token.substr(st, e - st); size_t q = kv.find('=');
        if (q != std::string::npos) a.f[kv.substr(0, q)] = kv.substr(q + 1);
        st = e + 1;
    }
    return a.f["v"] == "1" && !a.f["st"].empty();
}
// ---- block markers: the signed duplicate / blacklisted answer, kept where the licence copies are (never in a snapshot file)
static std::wstring onlBlockStoreName() { return L"\\sk-block-" + licBoardHex(licMachine()) + licTag() + L".dat"; }
static std::vector<std::wstring> onlBlockPaths() {
    std::vector<std::wstring> v;
    if (!licInPE()) v.push_back(licDirPersist() + L"\\online-block" + licTag() + L".dat");
    for (auto& s : licLocalStores()) v.push_back(s + onlBlockStoreName());
    return v;
}
// 0 none, 1 duplicate (key used on another PC), 2 blacklisted - for this serial and this motherboard, signed by the server
static int onlBlockKind(uint32_t serial) {
    std::vector<std::string> texts; std::vector<uint8_t> b;
    for (auto& p : onlBlockPaths()) if (readBytes(p, b, 4096)) texts.push_back(std::string(b.begin(), b.end()));
    if (!licInPE() && licRegGet(L"B", b)) texts.push_back(std::string(b.begin(), b.end()));
    std::string board = toUtf8(licBoardHex(licMachine()));
    for (auto& t : texts) {
        size_t nl = t.find('\n'); if (nl == std::string::npos) continue;
        std::string tok = t.substr(0, nl), sig = t.substr(nl + 1); while (!sig.empty() && (sig.back() == '\n' || sig.back() == '\r' || sig.back() == ' ')) sig.pop_back();
        OnAns a; if (!onlParse(tok, sig, a)) continue;
        if (strtoul(a.f["serial"].c_str(), nullptr, 10) != serial || a.f["board"] != board) continue;
        if (a.f["st"] == "blacklisted") return 2;
        if (a.f["st"] == "duplicate") return 1;
    }
    return 0;
}
static void onlBlockWrite(const OnAns& a) {
    std::string t = a.token + "\n" + a.sig + "\n";
    secMkdir(licDirPersist());
    for (auto& p : onlBlockPaths()) licWriteHidden(p, t.data(), t.size());
    licRegSet(L"B", std::vector<uint8_t>(t.begin(), t.end()));
}
static void onlBlockClear() {
    for (auto& p : onlBlockPaths()) { SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL); DeleteFileW(p.c_str()); }
    licRegDel(L"B");
}
// ---- ask the server. 0 = signed answer in a; -1 no server configured; -2 no connection / server error; -3 answer not genuine
static int onlClaim(const wchar_t* kind, const std::string& lic, OnAns& a, std::wstring& why) {
    std::wstring base = onlUrl();
    if (base.empty()) { why = L"no SnapKit activation server is set up in this build"; return -1; }
    uint8_t nb[16]; skc::randomBytes(nb, 16); std::string nonce = onlHex(nb, 16);
    const LicMachine& m = licMachine();
    std::string body = "{\"lic\":\"" + lic + "\",\"board\":\"" + toUtf8(licBoardHex(m)) + "\",\"disk\":\"" + onlHex(m.disk, 4) + "\",\"inst\":\"" + onlInstId() +
                       "\",\"nonce\":\"" + nonce + "\",\"ver\":\"" + toUtf8(SK_VER) + "\"}";
    OnResp r;
    if (onlHttp(L"POST", base + L"/v1/" + kind, body, r) != 200) { why = onlNetWhy(r); return -2; }
    if (!onlParse(onlJsonField(r.body, "token"), onlJsonField(r.body, "sig"), a)) { why = L"the answer is not signed by the SnapKit server (ignored)"; return -3; }
    if (a.f["nonce"] != nonce || a.f["board"] != toUtf8(licBoardHex(m))) { why = L"the answer was not made for this request (ignored)"; return -3; }
    return 0;
}
// apply a signed answer: ok -> confirmed (block markers removed); duplicate / blacklisted -> licence stops (markers written)
static int onlApply(const OnAns& a, uint32_t serial) {
    auto st = onlLoad(); std::string s = a.f.at("st");
    uint64_t now = onlNow(), next = strtoull(a.f.count("next") ? a.f.at("next").c_str() : "86400", nullptr, 10);
    st[L"serial"] = std::to_wstring(serial); st[L"lasttry"] = std::to_wstring(now); st[L"why"] = fromUtf8(a.f.count("why") ? a.f.at("why") : "");
    if (s == "ok") {
        bool was = onlBlockKind(serial) != 0;
        onlBlockClear();
        st[L"state"] = L"ok"; st[L"confirmed"] = std::to_wstring(now); st[L"next"] = std::to_wstring(now + (next < 3600 ? 3600 : next));
        onlSave(st);
        if (was) { appendLog(L"license.log", nowText() + L"  online: key " + std::to_wstring(serial) + L" unblocked by the server"); auditWrite(L"license-online", L"ok", L"unblocked"); }
        return 0;
    }
    if (s == "duplicate" || s == "blacklisted") {
        onlBlockWrite(a);
        st[L"state"] = s == "duplicate" ? L"duplicate" : L"blocked"; st[L"next"] = std::to_wstring(now + 86400);
        onlSave(st);
        appendLog(L"license.log", nowText() + L"  online: key " + std::to_wstring(serial) + L" " + fromUtf8(s) + L" - " + st[L"why"]);
        auditWrite(L"license-online", fromUtf8(s), st[L"why"]);
        return s == "duplicate" ? LIC_RC_DUPLICATE : LIC_RC_BLOCKED;
    }
    st[L"state"] = L"invalid"; st[L"next"] = std::to_wstring(now + 86400); onlSave(st);   // server does not know the key (misconfigured): offline licence kept
    return 0;
}
static void onlRefuseMsg(int rc, const std::wstring& why) {
    if (rc == LIC_RC_DUPLICATE) epr(L"This activation key is already activated on another PC (one key works on one PC only). %ls\n"
                                    L"Ask your SnapKit seller for a key for this PC. Your snapshots are safe and kept.\n", why.c_str());
    else epr(L"This activation key is blocked by SnapKit (%ls). Contact your seller or Anis Ansari, anis.ansari1991@gmail.com. Your snapshots are safe and kept.\n", why.c_str());
}
// called by "license activate" after the offline checks passed. 0 = activated online, 1 = offline fallback, 88/89 = refused
static int onlActivate(const std::string& lic, uint32_t serial, bool offlineOnly) {
    if (offlineOnly) { auto st = onlLoad(); st[L"state"] = L"pending"; st[L"serial"] = std::to_wstring(serial); st[L"next"] = L"0"; onlSave(st); return 1; }
    OnAns a; std::wstring why;
    int c = onlClaim(L"activate", lic, a, why);
    if (c == 0) {
        int rc = onlApply(a, serial);
        if (rc) { onlRefuseMsg(rc, fromUtf8(a.f["why"])); return rc; }
        if (a.f["st"] == "ok") return 0;
        why = L"the server does not accept this key (" + fromUtf8(a.f["why"]) + L") - kept as an offline activation";
    }
    auto st = onlLoad(); st[L"state"] = c == -1 ? L"off" : L"pending"; st[L"serial"] = std::to_wstring(serial); st[L"lasttry"] = std::to_wstring(onlNow());
    st[L"next"] = std::to_wstring(onlNow() + 3600); st[L"why"] = why; onlSave(st);
    if (c != -1) pr(L"Online activation not possible now: %ls.\n", why.c_str());
    return 1;
}
// light check (daily task / GUI): only when licensed and due (or force). 0 ok / nothing to do, 88/89 = stopped now
static int onlCheck(bool force, bool quiet) {
    if (licBypass()) return 0;
    LicStatus s = licEval(false);
    if (!s.haveKey) { if (!quiet) pr(L"Online check: no activation key on this PC (trial) - nothing to check.\n"); return 0; }
    auto st = onlLoad();
    uint64_t now = onlNow(), next = _wcstoui64(st[L"next"].c_str(), nullptr, 10);
    if (!force && next && now < next && st[L"serial"] == std::to_wstring(s.ki.key.serial)) { if (!quiet) pr(L"Online check: not due yet.\n"); return 0; }
    OnAns a; std::wstring why;
    int c = onlClaim(L"check", s.ki.text.empty() ? "" : skl::licText(s.ki.pack, s.ki.key), a, why);
    if (c != 0) {
        st[L"lasttry"] = std::to_wstring(now); st[L"why"] = why; if (st[L"state"].empty() || st[L"state"] == L"off") st[L"state"] = c == -1 ? L"off" : L"pending";
        st[L"next"] = std::to_wstring(now + 6 * 3600); onlSave(st);
        if (!quiet) pr(L"Online check: %ls. SnapKit keeps working and tries again later.\n", why.c_str());
        return 0;
    }
    int rc = onlApply(a, s.ki.key.serial);
    if (rc) { onlRefuseMsg(rc, fromUtf8(a.f["why"])); return rc; }
    if (!quiet) pr(L"Online check: licence confirmed by the SnapKit server.\n");
    return 0;
}
static std::wstring onlDate(const std::wstring& unixText) {
    uint64_t u = _wcstoui64(unixText.c_str(), nullptr, 10); if (!u) return L"";
    time_t t = (time_t)u; struct tm g = *gmtime(&t); wchar_t b[24]; swprintf(b, 24, L"%04d-%02d-%02d %02d:%02d UTC", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour, g.tm_min); return b;
}
// for "license status --tsv": online state (off|none|ok|pending|duplicate|blocked|invalid) + confirmed date
static void onlStatusFields(uint32_t serial, std::wstring& state, std::wstring& confirmed) {
    auto st = onlLoad(); confirmed = L"";
    if (onlUrl().empty()) { state = L"off"; return; }
    if (!serial || st[L"serial"] != std::to_wstring(serial)) { state = L"none"; return; }
    int bk = onlBlockKind(serial);
    state = bk == 2 ? L"blocked" : bk == 1 ? L"duplicate" : (st[L"state"].empty() ? L"pending" : st[L"state"]);
    if (state == L"blocked" || state == L"duplicate") return;
    confirmed = onlDate(st[L"confirmed"]).substr(0, 10);
}
// ---------------------------------------------------------------- auto update
static std::wstring updDir() { return pdDir() + L"\\update"; }
static std::vector<int> updVer(const std::string& v) { std::vector<int> o; size_t st = 0; while (st < v.size()) { o.push_back(atoi(v.c_str() + st)); size_t d = v.find('.', st); if (d == std::string::npos) break; st = d + 1; } while (o.size() < 4) o.push_back(0); return o; }
static int updCmp(const std::string& a, const std::string& b) { auto x = updVer(a), y = updVer(b); for (size_t i = 0; i < 4; ++i) if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1; return 0; }
struct UpdInfo { std::string state = "error", version, url, sha, notesEn, notesAr, minver; uint64_t size = 0; std::wstring why; std::string text; };
// manifest: "SKUPD1\n" key=value lines, "sig=<hex>" last; signature by the UPDATE key over SHA-256("SNAPKIT-UPDATE-1" | text before "sig=")
static bool updParse(const std::string& text, UpdInfo& u, std::wstring& why) {
    size_t sp = text.rfind("\nsig=");
    if (text.compare(0, 7, "SKUPD1\n") != 0 || sp == std::string::npos) { why = L"not a SnapKit update manifest"; return false; }
    std::string body = text.substr(0, sp + 1), sigHex = text.substr(sp + 5);
    while (!sigHex.empty() && (sigHex.back() == '\n' || sigHex.back() == '\r' || sigHex.back() == ' ')) sigHex.pop_back();
    std::vector<uint8_t> pub, sig;
    if (!skc::hexDec(SK_UPDATE_PUBKEY_HEX, pub) || pub.size() != 64 || !skc::hexDec(sigHex, sig) || sig.size() != 64) { why = L"update manifest signature missing"; return false; }
    skc::Sha256 h; const char* d = "SNAPKIT-UPDATE-1"; h.update(d, strlen(d)); h.update(body.data(), body.size()); uint8_t dg[32]; h.final(dg);
    if (!skc::ecdsaVerify(pub.data(), dg, sig.data())) { why = L"the update manifest is NOT signed by SnapKit - refused"; return false; }
    size_t st = 7;
    while (st < body.size()) {
        size_t e = body.find('\n', st); if (e == std::string::npos) e = body.size();
        std::string l = body.substr(st, e - st); if (!l.empty() && l.back() == '\r') l.pop_back();
        size_t q = l.find('='); if (q != std::string::npos) {
            std::string k = l.substr(0, q), v = l.substr(q + 1);
            if (k == "version") u.version = v; else if (k == "url") u.url = v; else if (k == "sha256") u.sha = v; else if (k == "size") u.size = strtoull(v.c_str(), nullptr, 10);
            else if (k == "notes_en") u.notesEn = v; else if (k == "notes_ar") u.notesAr = v; else if (k == "minver") u.minver = v;
        }
        st = e + 1;
    }
    std::vector<uint8_t> sh;
    if (u.version.empty() || u.url.empty() || !skc::hexDec(u.sha, sh) || sh.size() != 32 || !u.size) { why = L"update manifest is incomplete"; return false; }
    u.text = text;
    return true;
}
static int updCheck(UpdInfo& u) {                                 // 0 = answered (u.state: uptodate|available|none), else exit code
    if (licSelfCheck() == 1) { u.state = "refused"; u.why = L"this SnapKit program file was changed - updates are refused. Reinstall SnapKit from the original setup"; return LIC_RC_CHANGED; }
    LicStatus s; if (!licBypass()) s = licEval(false);
    if (s.haveKey) { int bk = onlBlockKind(s.ki.key.serial); if (bk) { u.state = "refused"; u.why = bk == 2 ? L"this activation key is blocked - no updates" : L"this activation key is activated on another PC - no updates"; return bk == 2 ? LIC_RC_BLOCKED : LIC_RC_DUPLICATE; } }
    std::wstring base = onlUrl();
    if (base.empty()) { u.state = "error"; u.why = L"no SnapKit update server is set up in this build"; return 2; }
    const LicMachine& m = licMachine();
    wchar_t q[600];
    swprintf(q, 600, L"/v1/update?raw=1&ver=%ls&arch=%ls&serial=%u&board=%ls&inst=%hs&self=%hs", SK_VER, sizeof(void*) == 8 ? L"64" : L"32",
             s.haveKey ? s.ki.key.serial : 0, licBoardHex(m).c_str(), onlInstId().c_str(), g_selfHashHex.c_str());
    OnResp r; int code = onlHttp(L"GET", base + q, "", r);
    if (code == 404) { u.state = "none"; u.why = L"no update has been published yet"; return 0; }
    if (code == 403) {
        std::string st = onlJsonField(r.body, "status"); u.state = "refused"; u.why = L"the SnapKit server refused the update: " + fromUtf8(onlJsonField(r.body, "why"));
        return st == "modified" ? LIC_RC_CHANGED : st == "duplicate" ? LIC_RC_DUPLICATE : LIC_RC_BLOCKED;
    }
    if (code != 200) { u.state = "error"; u.why = onlNetWhy(r); return 2; }
    std::wstring why;
    if (!updParse(r.body, u, why)) { u.state = "error"; u.why = why; return 3; }
    if (!u.minver.empty() && updCmp(toUtf8(SK_VER), u.minver) < 0) { u.state = "error"; u.why = L"this update needs SnapKit " + fromUtf8(u.minver) + L" or newer - install it with the full setup"; return 3; }
    u.state = updCmp(u.version, toUtf8(SK_VER)) > 0 ? "available" : "uptodate";
    if (u.state == "available") {
        CreateDirectoryW(pdDir().c_str(), nullptr); CreateDirectoryW(updDir().c_str(), nullptr);
        writeBytes(updDir() + L"\\manifest.txt", u.text.data(), u.text.size());
    }
    return 0;
}
static std::wstring updField(const std::string& s) { std::wstring w = fromUtf8(s); for (auto& c : w) if (c == L'\t' || c == L'\r' || c == L'\n') c = L' '; return w; }
static void updPrint(const UpdInfo& u) {
    if (g_opt.tsv) {   // state  current  latest  size  notes_en  notes_ar  why
        pr(L"%hs\t%ls\t%ls\t%llu\t%ls\t%ls\t%ls\n", u.state.c_str(), SK_VER, updField(u.version).c_str(), (unsigned long long)u.size, updField(u.notesEn).c_str(), updField(u.notesAr).c_str(), u.why.c_str());
        return;
    }
    if (u.state == "available") pr(L"Update available: SnapKit %hs (you have %ls), %.1f MB.\n%ls%ls", u.version.c_str(), SK_VER, u.size / 1048576.0,
                                   u.notesEn.empty() ? L"" : (L"What is new: " + fromUtf8(u.notesEn)).c_str(), u.notesEn.empty() ? L"" : L"\n");
    else if (u.state == "uptodate") pr(L"SnapKit %ls is up to date.\n", SK_VER);
    else if (u.state == "none") pr(L"SnapKit %ls - %ls.\n", SK_VER, u.why.c_str());
    else epr(L"Update check: %ls.\n", u.why.c_str());
}
static bool updSha(const std::wstring& path, uint8_t out[32], uint64_t& size) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    skc::Sha256 s; std::vector<uint8_t> b(1 << 20); DWORD n = 0; size = 0;
    while (ReadFile(h, b.data(), (DWORD)b.size(), &n, nullptr) && n) { s.update(b.data(), n); size += n; }
    CloseHandle(h); s.final(out); return true;
}
static std::wstring selfDir() { wchar_t p[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, p, MAX_PATH); std::wstring s = p; size_t i = s.find_last_of(L'\\'); return i == std::wstring::npos ? L"." : s.substr(0, i); }
// download + verify + start SnapKitSetup.exe /update (wait: wait for it and return its exit code)
static int updInstall(bool wait) {
    UpdInfo u; int rc = updCheck(u);
    if (rc) { updPrint(u); return rc; }
    if (u.state != "available") { updPrint(u); return 0; }
    std::wstring url = fromUtf8(u.url);
    if (!url.empty() && url[0] == L'/') url = onlUrl() + url;                // file hosted by the SnapKit server itself (KV)
    if (lower(url).compare(0, 8, L"https://") != 0 && lower(url).compare(0, 7, L"http://") != 0) { epr(L"Update: bad download address.\n"); return 3; }
    CreateDirectoryW(pdDir().c_str(), nullptr); CreateDirectoryW(updDir().c_str(), nullptr);
    std::wstring part = updDir() + L"\\SnapKitSetup-" + fromUtf8(u.version) + L".part", exe = updDir() + L"\\SnapKitSetup-" + fromUtf8(u.version) + L".exe";
    for (auto& v : u.version) if (!(isalnum((unsigned char)v) || v == '.' || v == '-')) { epr(L"Update: bad version text.\n"); return 3; }
    pr(L"Downloading SnapKit %hs (%.1f MB)...\n", u.version.c_str(), u.size / 1048576.0);
    HANDLE h = CreateFileW(part.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { epr(L"Update: cannot write %ls (run as Administrator).\n", part.c_str()); return 1; }
    OnResp r; int code = onlHttp(L"GET", url, "", r, h, 120000); CloseHandle(h);
    if (code != 200 || r.err) { DeleteFileW(part.c_str()); epr(L"Update download failed: %ls.\n", onlNetWhy(r).c_str()); return 2; }
    uint8_t dg[32]; uint64_t sz = 0; std::vector<uint8_t> want; skc::hexDec(u.sha, want);
    if (!updSha(part, dg, sz) || sz != u.size || !skc::ctEqual(dg, want.data(), 32)) {
        DeleteFileW(part.c_str());
        epr(L"Update refused: the downloaded file does not match the signed manifest (size %llu / %llu, SHA-256 %hs). Nothing was installed.\n",
            (unsigned long long)sz, (unsigned long long)u.size, skc::hexEnc(dg, 32).c_str());
        auditWrite(L"update", L"fail", L"hash mismatch " + fromUtf8(u.version));
        return 4;
    }
    char mz[2] = {0}; DWORD got = 0;
    HANDLE hm = CreateFileW(part.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hm != INVALID_HANDLE_VALUE) { ReadFile(hm, mz, 2, &got, nullptr); CloseHandle(hm); }
    if (got != 2 || mz[0] != 'M' || mz[1] != 'Z') { DeleteFileW(part.c_str()); epr(L"Update refused: not a program file.\n"); return 4; }
    DeleteFileW(exe.c_str());
    if (!MoveFileW(part.c_str(), exe.c_str())) { epr(L"Update: cannot prepare %ls.\n", exe.c_str()); return 1; }
    pr(L"Verified: size and SHA-256 match the signed manifest.\n");
    if (licTestEnv(L"SK_UPD_TEST_NOLAUNCH") == L"1") { pr(L"(test) setup not started: %ls\n", exe.c_str()); return 0; }
    std::wstring dir = setting(L"updatedir", selfDir()), log = updDir() + L"\\update.log";
    std::wstring cmd = L"\"" + exe + L"\" /update /dir \"" + dir + L"\" /log \"" + log + L"\"";
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE; PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cl(cmd.begin(), cmd.end()); cl.push_back(0);
    if (!CreateProcessW(nullptr, cl.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | (wait ? 0 : DETACHED_PROCESS), nullptr, updDir().c_str(), &si, &pi)) {
        epr(L"Update: could not start the setup (error %lu).\n", GetLastError()); return 1;
    }
    appendLog(L"update.log", nowText() + L"  installing SnapKit " + fromUtf8(u.version) + L" over " + std::wstring(SK_VER) + L" in " + dir);
    auditWrite(L"update", L"start", fromUtf8(u.version));
    DWORD x = 0;
    if (wait) { WaitForSingleObject(pi.hProcess, 15 * 60 * 1000); GetExitCodeProcess(pi.hProcess, &x); }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    if (wait) { pr(x == 0 ? L"SnapKit %hs is installed. Restart SnapKit to use it.\n" : L"The update setup stopped with code %hs.\n", x == 0 ? u.version.c_str() : std::to_string(x).c_str()); return x ? 5 : 0; }
    pr(L"The update is being installed in the background (log: %ls). Restart SnapKit when it is done.\n", log.c_str());
    return 0;
}
// ---------------------------------------------------------------- scheduled light check (once a day, background priority)
static std::wstring onlTaskName() { return L"SnapKit Online Check"; }
static int onlTask(bool on) {
    wchar_t self[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring cmd;
    if (on) {
        std::string inst = onlInstId(); unsigned mins = (unsigned)(strtoul(inst.substr(0, 4).c_str(), nullptr, 16) % 420);   // spread over 10:00-16:59
        wchar_t st[8]; swprintf(st, 8, L"%02u:%02u", 10 + mins / 60, mins % 60);
        cmd = L"schtasks /create /f /tn \"" + onlTaskName() + L"\" /sc daily /st " + st + L" /ru SYSTEM /rl HIGHEST /tr \"\\\"" + std::wstring(self) + L"\\\" online tick\"";
    } else cmd = L"schtasks /delete /f /tn \"" + onlTaskName() + L"\"";
    std::wstring full = cmd;                                     // schtasks.exe directly (no console output: handles are not inherited)
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{}; std::vector<wchar_t> cl(full.begin(), full.end()); cl.push_back(0);
    DWORD x = 1;
    if (CreateProcessW(nullptr, cl.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) { WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    return (int)x;
}
static int pfCheckAll(bool repair, const std::wstring& dirArg);
static int onlTick() {
    SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);   // low CPU + disk priority: never slows the PC
    { bool t = g_opt.tsv; g_opt.tsv = true; pfCheckAll(true, L""); g_opt.tsv = t; }   // self-repair: the daily task checks + repairs the program files
    int rc = onlCheck(false, true);
    uint64_t now = onlNow(), last = _wcstoui64(setting(L"updatelast", L"0").c_str(), nullptr, 10);
    uint64_t every = (uint64_t)_wtoi(setting(L"updatehours", L"24").c_str()) * 3600; if (every < 3600) every = 3600;
    if (lower(setting(L"autoupdate", L"on")) != L"off" && now >= last + every && !onlUrl().empty()) {
        saveSetting(L"updatelast", std::to_wstring(now));
        UpdInfo u; int c = updCheck(u);
        if (c == 0 && u.state == "available") { appendLog(L"update.log", nowText() + L"  automatic update to " + fromUtf8(u.version)); updInstall(false); }
    }
    return rc;
}
// ---------------------------------------------------------------- commands
static int cmdOnline(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]);
    if (sub == L"tick") return onlTick();
    if (sub == L"task") { bool on = a.size() < 2 || lower(a[1]) != L"off"; int x = onlTask(on); pr(L"Online check task %ls%ls.\n", on ? L"on" : L"off", x ? L" (schtasks failed)" : L""); return x ? 1 : 0; }
    if (sub == L"status") {
        std::vector<std::wstring> b{L"online"}; return cmdLicenseOnline(b);
    }
    if (sub == L"server") {                                       // where the activation / update server is (default: built in)
        if (a.size() >= 2) { std::wstring v = lower(a[1]) == L"default" ? L"" : a[1]; saveSetting(L"onlineapi", v); }
        pr(L"Activation / update server: %ls\n", onlUrl().empty() ? L"(none - offline activation only)" : onlUrl().c_str()); return 0;
    }
    epr(L"usage: snapkit online status [--tsv] | server <https://...|default|off> | task on|off | tick\n"); return 1;
}
static int cmdLicenseOnline(const std::vector<std::wstring>&) {
    LicStatus s; if (!licBypass()) s = licEval(false);
    auto st = onlLoad(); std::wstring state, conf; onlStatusFields(s.haveKey ? s.ki.key.serial : 0, state, conf);
    if (g_opt.tsv) {   // state  confirmed  lastTry  nextCheck  server  why
        pr(L"%ls\t%ls\t%ls\t%ls\t%ls\t%ls\n", state.c_str(), onlDate(st[L"confirmed"]).c_str(), onlDate(st[L"lasttry"]).c_str(), onlDate(st[L"next"]).c_str(), onlUrl().c_str(), st[L"why"].c_str());
        return 0;
    }
    pr(L"SnapKit online activation - %ls\nServer: %ls\n", SK_CREDIT, onlUrl().empty() ? L"(none set up - offline activation only)" : onlUrl().c_str());
    if (!s.haveKey) pr(L"Status: no activation key on this PC (trial or ended).\n");
    else if (state == L"ok") pr(L"Status: CONFIRMED ONLINE (key %u) - last confirmed %ls. Next light check after %ls.\n", s.ki.key.serial, onlDate(st[L"confirmed"]).c_str(), onlDate(st[L"next"]).c_str());
    else if (state == L"duplicate") pr(L"Status: STOPPED - this key is activated on another PC. Your snapshots are safe.\n");
    else if (state == L"blocked") pr(L"Status: STOPPED - this key is blocked by SnapKit. Your snapshots are safe.\n");
    else if (state == L"off") pr(L"Status: offline activation (no server in this build).\n");
    else pr(L"Status: activated offline, not yet confirmed online (%ls). SnapKit keeps working and checks again automatically.\n", st[L"why"].empty() ? L"waiting for internet" : st[L"why"].c_str());
    return 0;
}
static int cmdUpdate(const std::vector<std::wstring>& a, bool yes) {
    std::wstring sub = a.empty() ? L"check" : lower(a[0]);
    bool wait = false; for (auto& x : a) if (lower(x) == L"--wait") wait = true;
    if (sub == L"check") { UpdInfo u; int rc = updCheck(u); updPrint(u); saveSetting(L"updatelast", std::to_wstring(onlNow())); return rc; }
    if (sub == L"install") {
        if (!yes && !g_opt.quiet) { epr(L"usage: snapkit update install --yes [--wait]   (downloads, checks the signature + SHA-256, installs)\n"); return 1; }
        return updInstall(wait);
    }
    if (sub == L"auto") {
        if (a.size() >= 2 && (lower(a[1]) == L"on" || lower(a[1]) == L"off")) { saveSetting(L"autoupdate", lower(a[1])); pr(L"Automatic updates: %ls\n", lower(a[1]).c_str()); return 0; }
        pr(L"Automatic updates: %ls\n", lower(setting(L"autoupdate", L"on")) == L"off" ? L"off" : L"on"); return 0;
    }
    if (sub == L"dir") {                                          // folder the update installs into (default: the folder of this engine)
        if (a.size() >= 2) saveSetting(L"updatedir", lower(a[1]) == L"default" ? L"" : a[1]);
        pr(L"Update installs into: %ls\n", setting(L"updatedir", selfDir()).c_str()); return 0;
    }
    epr(L"usage: snapkit update check [--tsv] | install --yes [--wait] | auto on|off|status | dir <folder|default>\n"); return 1;
}
#else
static int onlBlockKind(uint32_t) { return 0; }
#endif
// built-in crypto self test (CI): SHA-256, PBKDF2 (CNG vs own), AES-GCM (NIST vectors + tamper), ECDSA, base32
static int cmdSelftest() {
    int fails = 0;
    auto check = [&](const wchar_t* name, bool ok) { pr(L"%ls  %ls\n", ok ? L"PASS" : L"FAIL", name); if (!ok) ++fails; };
    uint8_t h[32]; skc::sha256("abc", 3, h);
    check(L"SHA-256 test vector", skc::hexEnc(h, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    uint8_t k1[32], k2[32]; bool cng = false;
    skc::pbkdf2("password", 8, (const uint8_t*)"salt", 4, 4096, k1, 32, &cng);
    skc::pbkdf2("password", 8, (const uint8_t*)"salt", 4, 4096, k2, 32, nullptr, true);
    check(L"PBKDF2-SHA256 test vector (system)", skc::hexEnc(k1, 32) == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    check(L"PBKDF2-SHA256 test vector (own fallback)", memcmp(k1, k2, 32) == 0);
    pr(L"      PBKDF2 engine: %ls\n", cng ? L"CNG BCryptDeriveKeyPBKDF2" : L"own implementation");
    uint8_t key[32] = {0}, nonce[12] = {0}, tag[16], data[16] = {0};
    skc::Gcm g; bool gk = g.setKey(key);
    check(L"AES-256-GCM key setup (CNG)", gk);
    g.encrypt(nonce, nullptr, 0, data, 0, tag);
    check(L"AES-256-GCM NIST test case 13", skc::hexEnc(tag, 16) == "530f8afbc74536b9a963b4f1c4cb738b");
    g.encrypt(nonce, nullptr, 0, data, 16, tag);
    check(L"AES-256-GCM NIST test case 14", skc::hexEnc(data, 16) == "cea7403d4d606b6e074ec5d3baf39d18" && skc::hexEnc(tag, 16) == "d0d1c8a799996bf0265b98b5d48ab919");
    check(L"AES-256-GCM decrypt", g.decrypt(nonce, nullptr, 0, data, 16, tag) && isZero(data, 16));
    data[3] ^= 1;
    check(L"AES-256-GCM tamper detected", !g.decrypt(nonce, nullptr, 0, data, 16, tag));
    uint8_t w[60], kk[32], kek[32] = {7};
    skc::randomBytes(key, 32);
    check(L"key wrap round trip", skc::wrapKey(kek, key, "T", w) && skc::unwrapKey(kek, w, "T", kk) && memcmp(kk, key, 32) == 0);
    check(L"key wrap wrong AAD refused", !skc::unwrapKey(kek, w, "X", kk));
    uint8_t priv[96], sig[64];
    bool gen = skc::ecdsaGenerate(priv);
    check(L"ECDSA P-256 sign + verify", gen && skc::ecdsaSign(priv, h, sig) && skc::ecdsaVerify(priv, h, sig));
    h[0] ^= 1;
    check(L"ECDSA P-256 wrong message refused", !skc::ecdsaVerify(priv, h, sig));
    std::vector<uint8_t> pub; check(L"built-in reset public key", skc::hexDec(SK_RESET_PUBKEY_HEX, pub) && pub.size() == 64);
    std::vector<uint8_t> d; std::string b32 = skc::base32Enc(priv, 19);
    check(L"base32 round trip", skc::base32Dec(skc::group(b32), d) && d.size() == 19 && memcmp(d.data(), priv, 19) == 0);
    check(L"random", skc::randomBytes(key, 32) && !isZero(key, 32));
    // ---- 0.5b
    {   // zstd round trip at the three levels + LZNT1 still decodes (old images)
        std::vector<uint8_t> src(1 << 20), cmp(ZSTD_compressBound(1 << 20)), back(1 << 20);
        for (size_t i = 0; i < src.size(); ++i) src[i] = (uint8_t)((i * 7) ^ (i >> 9));
        bool okz = true;
        for (int lv : {1, 7, 12, 19}) {
            size_t c = ZSTD_compress(cmp.data(), cmp.size(), src.data(), src.size(), lv);
            size_t d2 = ZSTD_isError(c) ? 0 : ZSTD_decompress(back.data(), back.size(), cmp.data(), c);
            okz = okz && !ZSTD_isError(c) && c < src.size() && d2 == src.size() && back == src;
        }
        check(L"zstd 1.5.7 round trip (fast / balanced / max)", okz && ZSTD_versionNumber() == 10507);
        ULONG wsb = 0, wsf = 0; pWs(FMT_LZNT1, &wsb, &wsf);
        std::vector<uint8_t> ws(wsb ? wsb : 4096); ULONG ol = 0, got = 0;
        LONG s1 = pCompress(FMT_LZNT1, src.data(), 65536, cmp.data(), (ULONG)cmp.size(), 4096, &ol, ws.data());
        LONG s2 = s1 >= 0 ? pDecompress(FMT_LZNT1, back.data(), 65536, cmp.data(), ol, &got) : -1;
        check(L"LZNT1 still decodes (0.4 / 0.5a images)", s1 >= 0 && s2 >= 0 && got == 65536 && memcmp(back.data(), src.data(), 65536) == 0);
        check(L"XXH64 test vector (chunk fingerprint)", xxh64("", 0) == 0xEF46DB3751D8E999ull && xxh64("abc", 3) == 0x44BC2CF5AD770999ull);
        check(L"level names", levelValue(L"fast") == 1 && levelValue(L"balanced") == 7 && levelValue(L"max") == 12 && levelName(12) == L"max");
    }
    if (SKF_EXCLUDE) check(L"exclude glob (* and ?, case-insensitive)", globMatchW(L"*.TMP", L"a.tmp") && globMatchW(L"Cache?", L"cache2") && !globMatchW(L"*.tmp", L"a.tmpx") && globMatchW(L"*", L""));
    if (SKF_EXCLUDE) {   ExclRule r; check(L"exclude rule parse", parseRule(L"keep D:\\Users\\*\\Documents", r) && r.keep && r.drive == L"D:" && r.parts.size() == 3); }
    if (SKF_GFS) {   // GFS: 60 daily snapshots, newest first -> 7 daily + 4 weekly + 12 monthly (overlapping), locked always kept
        std::vector<uint64_t> t; std::vector<bool> lk;
        uint64_t base = 133800000000000000ull;               // a fixed FILETIME
        for (int i = 0; i < 60; ++i) { t.push_back(base - (uint64_t)i * FT_DAY); lk.push_back(i == 45); }
        auto k = gfsSelect(t, lk, 7, 4, 12);
        int kept = 0; for (bool b : k) kept += b;
        bool firstWeek = true; for (int i = 0; i < 7; ++i) firstWeek = firstWeek && k[(size_t)i];
        check(L"GFS retention selection (7 daily / 4 weekly / 12 monthly, locked kept)", firstWeek && k[45] && kept >= 10 && kept <= 16);
        uint64_t now = base + FT_DAY / 2;   // manual / pre-install exempt for 7 days, scheduled / unknown never
        check(L"GFS exemption: manual + pre-install kept 7 days, scheduled not",
              gfsExempt(SO_MANUAL, base, now) && gfsExempt(SO_PREINSTALL, base - 6 * FT_DAY, now) && !gfsExempt(SO_SCHEDULED, base, now) &&
              !gfsExempt(SO_UNKNOWN, base, now) && !gfsExempt(SO_MANUAL, base - 8 * FT_DAY, now) && !gfsExempt(SO_PREINSTALL, base - 7 * FT_DAY, now));
    }
    if (SKF_HEALTH) {   // SMART judge: healthy, reallocated sectors, failing
        uint8_t d[512] = {0}, th[512] = {0};
        auto put = [&](int slot, uint8_t id, uint8_t val, uint8_t thr, uint64_t raw) {
            uint8_t* p = d + 2 + slot * 12; p[0] = id; p[1] = 1; p[3] = val; p[4] = val; for (int i = 0; i < 6; ++i) p[5 + i] = (uint8_t)(raw >> (8 * i));
            uint8_t* q = th + 2 + slot * 12; q[0] = id; q[1] = thr; };
        put(0, 5, 100, 10, 0); put(1, 9, 99, 0, 1234); put(2, 194, 60, 0, 38);
        std::vector<sksmart::Finding> f; int tc = -1; uint64_t poh = 0;
        int s0 = sksmart::judgeAta(sksmart::parseAta(d, th), false, f, &tc, &poh);
        put(0, 5, 100, 10, 24); f.clear();
        int s1 = sksmart::judgeAta(sksmart::parseAta(d, th), false, f, nullptr, nullptr);
        put(0, 5, 5, 10, 900); f.clear();
        int s2 = sksmart::judgeAta(sksmart::parseAta(d, th), false, f, nullptr, nullptr);
        check(L"SMART judge: healthy / reallocated = warning / below threshold = failing", s0 == sksmart::OK && tc == 38 && poh == 1234 && s1 == sksmart::WARNING && s2 == sksmart::FAILING);
        uint8_t lg[512] = {0}; lg[1] = (uint8_t)(313 & 0xFF); lg[2] = (uint8_t)(313 >> 8); lg[3] = 100; lg[4] = 10; lg[5] = 3;
        sksmart::NvmeHealth nh; f.clear();
        bool pn = sksmart::parseNvme(lg, nh); int sn = sksmart::judgeNvme(nh, f);
        lg[0] = 0x04; f.clear(); sksmart::parseNvme(lg, nh); int sn2 = sksmart::judgeNvme(nh, f);
        check(L"NVMe health log judge: healthy / critical warning = failing", pn && nh.tempC == 40 && sn == sksmart::OK && sn2 == sksmart::FAILING);
    }
    pr(L"%d failure(s)\n", fails);
    return fails ? 1 : 0;
}

static void usage() {
    pr(
L"SnapKit %ls - driver-free snapshot & restore\n"
L"%ls\n\n"
L"  snapkit create  <C:> [D: ...] | auto   [--keep N] [--desc \"label\"] [--store auto|<folder>|<X:>|\\\\nas\\share]\n"
L"                  [--level fast|balanced|max] [--full] [--no-exclude] [--background] [--encrypt] [--novss]\n"
L"                  [--tag manual|pre-install|scheduled]  (manual + pre-install: GFS keeps them 7 days)\n"
L"                  [--skip-if-unchanged]  (scheduled only: no new snapshot when nothing changed; config skipunchanged)\n"
L"  snapkit list    [--store ...] [--tsv]          (Type: full / inc<parent#>; full* = older LZNT1 image)\n"
L"  snapkit verify  <#|file>        snapkit verify-all [--log] [--notify]      snapkit verify-log [N]\n"
L"  snapkit timing-log [N] | last-restore [--tsv]   (how long each snapshot / restore took: start, end, GB, MB/s)\n"
L"  snapkit restore <#|file> [--target auto|<letter>] [--yes] [--no-keep] [--store ...] [--trust-unverified]\n"
L"  snapkit trust <#|file|all> [--yes]   snapkit trust-check <#>   (seal: snapshots not sealed by this PC - older format or\n"
L"                  another PC - are refused (exit 46) until trusted; a snapshot changed outside SnapKit is always refused (47))\n"
L"  snapkit delete  <#|file>        (an incremental's parent is merged into it, nothing is lost)\n"
L"  snapkit label   <#> \"text\"        snapkit lock <#>        snapkit unlock <#>\n"
L"  snapkit files   <#> [path]         snapkit extract <#> <path> <dest>\n"
L"  snapkit exclude list | add <path> [--keep] | remove <path> | defaults | clear\n"
L"  snapkit retention gfs [D W M] | keep N        snapkit prune [--dry-run]\n"
L"  snapkit config [key [value]]       (level, incremental, fullevery, retention, gfs, keep, notify, threads)\n"
L"  snapkit schedule snapshot daily HH:MM | verify weekly DAY HH:MM | health daily HH:MM | list | remove <kind|all>\n"
L"  snapkit store-init <X:> [--default] [--encrypt] [--for C:,D:]     snapkit store-map [<C:> <store>|auto]\n"
L"  snapkit store-plan [C: D:] [--init] [--apply]   snapkit store-move <from> <to> [--keep-old]   snapkit space [--notify]\n"
L"  snapkit nas-add \\\\server\\share [--user U] [--pass P] [--default] [--for C:]   nas-list | nas-remove <unc>\n"
L"  snapkit health [--notify] [--log]  (SMART / NVMe Disk Health Guard)\n"
L"  snapkit password set|clear|check|status [--password <current>] [--new <new>]\n"
L"  snapkit reset-request | reset-apply <code> [--new <password>]\n"
L"  snapkit boot-key on [--key F11|F12] [--menu N] | off | status      (a key at start opens SnapKit Restore)\n"
L"  snapkit rescue on | off | status | simulate N      (Windows fails to start twice -> SnapKit Restore opens)\n"
L"  snapkit clone <srcdisk> <dstdisk> [--dryrun] [--yes] [--novss]   (copy a whole disk to a new disk / SSD; target is ERASED)\n"
L"  snapkit hwfix <X:|auto|list> [--drivers <folder>] [--dryrun] [--yes] [--clear-mounts] [--undo]\n"
L"                  (restored Windows on DIFFERENT hardware: disk drivers on at boot, DISM drivers, drive letter, boot files)\n"
L"  snapkit datashift <#|E:|folder> [--user old=new ...] [--to X:] [--no-appdata] [--replace-appdata] [--report f] [--dryrun] [--yes]\n"
L"                  | --list-apps [--tsv] | --winget [--dryrun] [--yes]   (user files + app data to a new Windows; programs do not move)\n"
L"  snapkit report <file.pdf> [--lang en|ar]   (one-page health report: disks, snapshots, restores, audit, protection)\n"
L"  snapkit cloud connect [--client-id ID] [--device] | status | password | upload <#|latest> [--max-wait s] | list | download <#> [--store X:]\n"
L"                  | prune [--keep N] [--dry-run] | delete <#> | keep N | auto on|off | metered allow|pause | disconnect   (encrypted copy to YOUR Google Drive)\n"
L"  snapkit console scan | pair <pc> <code> | list | status [pc] [--tsv] | snapshot <pc> [C:] | snapshots <pc> | restore <pc> <#> [--target X:]\n"
L"                  | alerts <pc> | health <pc> | report <pc> <file.pdf> | remove <pc>   (office console: every SnapKit PC on the LAN, encrypted)\n"
L"  snapkit agent on | off | status | pair | unpair [console|all] | run   (this PC in the office console: pairing code, UDP 47610 + TCP 47611)\n"
L"  snapkit telegram set --chat <id> [--pin P] (token: SK_TG_TOKEN) | test | on | off | status | clear   (alerts + /status /snapshot)\n"
L"  snapkit shield on|off|status|threshold N|pause on|off|drives ..|protect-store|resume [pid]   (ransomware shield)\n"
L"  snapkit watch on|off|status|gap <min>|drives <C: D:|auto>|store <store|default>   (pre-install / Windows Update snapshot)\n"
L"  snapkit restore-deleted <#> [path] [--preview] [--tsv] [--changed-to <folder>] [--yes]   (only missing files back, no overwrite)\n"
L"  snapkit diff <#old> <#new|live> [path] [--tsv|--csv] [--out <file>] [--deep]   (files added / changed / deleted)\n"
L"  snapkit audit [N] [--tsv] | verify | export <file> [--csv]   (who / when / what; tamper-evident hash chain)\n"
L"  snapkit license status [--tsv] | activate <key|file> [--offline] | request | remove | machine | online | check [--force]\n"
L"                                     (15-day trial, then a key for this PC; online activation when there is internet)\n"
L"  snapkit update check [--tsv] | install --yes [--wait] | auto on|off     (signed automatic updates)\n"
L"  snapkit secure        (protect / repair SnapKit's folders and every store: SYSTEM + Administrators only)\n"
L"  snapkit cert-clean [--dryrun]   (remove the old SnapKit certificate from Windows' trusted stores; setup/update/uninstall do it)\n"
L"  snapkit store-register <X:|folder>   (let this PC's restore system use that store)   snapkit pc-key status\n"
L"  snapkit store-part find [X:] [--tsv] | plan <X:> | kept | ask-uninstall | delete --yes   (hidden store partition of an earlier install)\n"
L"  snapkit boot-unlock request | apply <code> | gate   (technician unlock of the restore system's command prompt)\n"
L"  snapkit store-encrypt on|off       snapkit stores | volumes | disks | info <#> | restore-at-boot | selftest | licenses | about\n\n"
L"Without --store, snapshots are listed from every store on the PC (hidden SNAPSTORE, marked drives, NAS stores).\n"
L"A restore password (if set) is needed for restore and delete: --password, SK_PASSWORD, or typed.\n"
L"Run as Administrator. Restore of the Windows drive is done from the boot menu or the Rescue USB.\n", SK_VER_SHOW, SK_CREDIT);
}

static std::vector<std::wstring> splitDrives(const std::wstring& a) {   // "C: D:" or "C:,D:"
    std::vector<std::wstring> v; size_t st = 0;
    while (st <= a.size()) { size_t e = a.find(L',', st); if (e == std::wstring::npos) e = a.size(); if (e > st) v.push_back(a.substr(st, e - st)); st = e + 1; }
    return v;
}

static int dispatch(const std::wstring& cmd, std::vector<std::wstring>& poss, const std::wstring& pos, const std::wstring& store, const std::wstring& target,
                    const std::wstring& desc, const std::wstring& passArg, int keep, bool yes, bool isDefault, bool usb, bool fixedOk, bool havePass, uint64_t need);
// sec fix 6 (H6): a crafted snapshot that still asks for too much memory ends with exit 49 and a message, never an abort
static int skMain(int argc, wchar_t** argv);
// ---------------------------------------------------------------- self-repair of the program files (2026-12-24, Anis)
// See src/sk_progfiles.h. The engine:
//   * at every start: when its OWN file fails the content check (a real change, not "could not read"), it takes the sealed
//     copy whose build stamp is its own, puts it in place (renamed aside first: works while it runs), runs itself again
//     with the same command line and returns that exit code. No sealed copy / a changed one -> the old stop (87) + "/update".
//   * snapkit progfiles check [--repair] [--tsv]   every program file (other engine, window app, scripts) against this
//     build's file table; --repair puts back a sealed copy (the window app, the daily task and "Check & repair" use it)
//   * snapkit progfiles status [--tsv]              the same check without repairing + the date of the last repair
//   * snapkit progfiles seal [--dir D] [--from S]... setup / update: sealed copies on the hidden store + %ProgramData%,
//                                                   from setup's own copy S first (New 4), the installed files last
//   * snapkit progfiles unseal | lock | unlock [--dir D]   uninstall / setup / update
// Exit codes: 0 all OK, 90 repaired (all OK now, or replaced at the next restart), 91 changed and no sealed copy,
//             92 changed and the sealed copy is changed too (refused), 93 a repair could not be written, 3 not possible here,
//             94 the antivirus blocks a program file (Windows error 225: it may be infected) and it could not be repaired
static volatile uint8_t g_fileTab[skpf::TAB_SIZE] __attribute__((used)) = { 'S','K','F','I','L','E','T','A','B','-','V','1',0,0,0,0 };
static const int PF_RC_REPAIRED = 90, PF_RC_NOSEALED = 91, PF_RC_SEALEDBAD = 92, PF_RC_FAILED = 93, PF_RC_BLOCKED = 94;
static void pfSelfMark(uint8_t m[16]) { for (int i = 0; i < 16; ++i) m[i] = g_selfSlot[i]; }
static void pfTabMark(uint8_t m[16]) { for (int i = 0; i < 16; ++i) m[i] = g_fileTab[i]; }
static skpf::Table pfMyTable() { std::vector<uint8_t> v(skpf::TAB_SIZE); for (size_t i = 0; i < v.size(); ++i) v[i] = g_fileTab[i]; return skpf::parseTable(v.data()); }
static bool pfMyStamp(uint8_t s[32]) { bool nz = false; for (int i = 0; i < 32; ++i) { s[i] = g_selfSlot[16 + i]; if (s[i]) nz = true; } return nz; }
static std::wstring pfShort(const uint8_t* h) { return skpf::hex(h, 8) + L"..."; }
static std::wstring pfSha(const std::vector<uint8_t>& f) { uint8_t h[32]; return skpf::sha256(f.data(), f.size(), h) ? skpf::hex(h, 32) : L"?"; }
static bool pfPE() { return skPeMode() || licInPE(); }
// the program files SnapKit keeps sealed copies of (the window app and scripts only when this build's table has them)
static std::vector<std::wstring> pfNames(const skpf::Table& my) {
    std::vector<std::wstring> v = { L"snapkit32.exe", L"snapkit64.exe" };
    for (const wchar_t* n : { L"SnapKit.exe", L"snapshot-now.cmd", L"schedule-daily.cmd", L"uninstall.cmd", L"make-rescue-usb.cmd" }) if (skpf::tableHash(my, n)) v.push_back(n);
    return v;
}
// is this content a good copy of <name> for THIS build? (engine: its own build stamp + the same file table; anything else:
// its hash is in the file table)
static bool pfGood(const std::wstring& name, const std::vector<uint8_t>& f, const skpf::Table& my, std::wstring& why, bool engine = false) {
    if (engine || skpf::isEngineName(name)) {
        uint8_t mk[16], st[32], h[32]; pfSelfMark(mk);
        int r = skpf::stampCheck(f, mk, st, h);
        if (r == 2) { why = L"it is not a SnapKit engine (no build stamp)"; return false; }
        if (r == 1) { why = L"its content does not match its build stamp (now SHA-256 " + pfShort(h) + L", stamp " + pfShort(st) + L")"; return false; }
        uint8_t tm[16]; pfTabMark(tm); skpf::Table t = skpf::readTable(f, tm);
        if (!t.ok || t.raw != my.raw) { why = L"it is another SnapKit build than this one"; return false; }
        return true;
    }
    const auto* want = skpf::tableHash(my, name);
    if (!want) { why = L"it is not one of this build's program files"; return false; }
    uint8_t h[32]; if (!skpf::contentHash(name, f, h)) { why = L"it is not a valid program file any more"; return false; }
    if (memcmp(h, want->data(), 32) != 0) { why = L"its content changed (SHA-256 " + pfShort(h) + L", this build has " + pfShort(want->data()) + L")"; return false; }
    return true;
}
// 0 found a good sealed copy, 1 no sealed copy at all, 2 sealed copies exist but none passes the checks (why).
// New 4 real PC fix: EVERY sealed place is tried (hidden store, %ProgramData%, another volume) and the first copy that
// matches this build's file table is used; a copy of another build (stale, from an earlier install) is skipped, and the
// reasons of all places are kept (the message used to name only the last one)
static int pfSealedCopy(const std::wstring& name, const std::wstring& dir, const skpf::Table& my, const uint8_t* wantStamp,
                        std::vector<uint8_t>& out, std::wstring& from, std::wstring& why) {
    bool any = false; bool pe = pfPE(); std::vector<std::wstring> reasons;
    auto note = [&](const std::wstring& w) { for (auto& x : reasons) if (x == w) return; reasons.push_back(w); };
    for (auto& s : skpf::sealedSets()) {
        if (!pe && !skpf::sameDir(s.dir, dir)) continue;
        std::vector<std::wstring> names; if (wantStamp) names = { L"snapkit32.exe", L"snapkit64.exe" }; else names = { name };
        for (auto& n : names) {
            auto it = s.sha.find(lower(n)); if (it == s.sha.end()) continue;
            std::wstring sp = s.folder + L"\\" + n + skpf::SEALED_EXT;
            std::vector<uint8_t> b;
            if (wantStamp) {   // the engine that runs now: only the sealed engine of exactly its own build
                uint8_t mk[16], st[32]; pfSelfMark(mk);
                if (!skpf::readFile(sp, b)) { any = true; note(L"the sealed copy " + sp + L" cannot be read"); continue; }
                if (skpf::stampCheck(b, mk, st) == 2 || memcmp(st, wantStamp, 32) != 0) {   // the other engine, or another build
                    uint8_t tm[16]; pfTabMark(tm); skpf::Table t = skpf::readTable(b, tm);
                    if (_wcsicmp(n.c_str(), name.c_str()) == 0 && t.ok && t.raw != my.raw) { any = true; note(L"the sealed copy " + sp + L" is of another SnapKit build (left from an earlier install)"); }
                    continue;
                }
            } else if (!skpf::readFile(sp, b)) { any = true; note(L"the sealed copy " + sp + L" cannot be read"); continue; }
            any = true;
            if (lower(pfSha(b)) != it->second) { note(L"the sealed copy " + sp + L" does not match its manifest (it was changed too)"); continue; }
            std::wstring w;
            if (!pfGood(wantStamp ? n : name, b, my, w)) { note(L"the sealed copy " + sp + (w == L"it is another SnapKit build than this one" ? L" is of another SnapKit build (left from an earlier install)" : L" was changed too: " + w)); continue; }
            out = b; from = s.folder; return 0;
        }
    }
    if (!any) { why = L"no sealed copy of " + name + L" was found (made by setup / update)"; return 1; }
    why.clear(); for (auto& r : reasons) why += (why.empty() ? L"" : L"; ") + r;
    if (why.empty()) why = L"no sealed copy of " + name + L" for this SnapKit build was found";
    return 2;
}
static void pfLog(const std::wstring& line, const std::wstring& auditResult, const std::wstring& auditDetail) {
    if (pfPE()) return;
    appendLog(L"progfiles.log", nowText() + L"  " + line);
    appendLog(L"license.log", nowText() + L"  program files: " + line);
    auditWrite(L"progfiles", auditResult, auditDetail);
}
static void pfNoticeOut(const std::wstring& path, const std::wstring& oldSha, const std::wstring& newSha) {
    epr(L"%ls\n%ls\n", skpf::NOTICE_EN, skpf::NOTICE_AR);
    epr(L"Repaired: %ls (changed SHA-256 %ls -> original %ls)\n", path.c_str(), oldSha.c_str(), newSha.c_str());
}
// replace one program file in the (locked) program folder: taken over while writing, locked again after it
static int pfReplace(const std::wstring& dir, const std::wstring& name, const std::vector<uint8_t>& clean, std::wstring& why) {
    bool pe = pfPE();
    if (!pe) skpf::unlockProgramDir(dir);
    std::wstring aside;
    int r;
    { skpf::Privs pv; r = skpf::replaceFile(dir + L"\\" + name, clean, aside, why); }
    if (!pe) skpf::lockProgramDir(dir);
    return r;
}
// one file: check and (repair) -> state ok | missing | changed | repaired | pending | nosealed | sealedbad | failed
struct PfRow { std::wstring name, state, detail, oldSha, newSha; };
static HANDLE pfMutex() { HANDLE m = CreateMutexW(nullptr, FALSE, L"Global\\SnapKitProgramFiles"); if (m) WaitForSingleObject(m, 60000); return m; }
static void pfUnmutex(HANDLE m) { if (m) { ReleaseMutex(m); CloseHandle(m); } }
static PfRow pfCheckOne(const std::wstring& dir, const std::wstring& name, const skpf::Table& my, bool repair, bool self) {
    PfRow r; r.name = name;
    std::wstring path = dir + L"\\" + name;
    std::vector<uint8_t> f; DWORD err = 0; bool have = skpf::readFile(path, f, &err);
#if SK_LIC_MASTER_IS_TEST
    { std::wstring b = licTestEnv(L"SK_PF_TEST_BLOCK"); if (!b.empty() && _wcsicmp(b.c_str(), name.c_str()) == 0) { have = false; err = 225; } }   // CI: Defender-style block
#endif
    // New 4 real PC fix: Windows error 225 = the antivirus blocks the file (it may be infected): its own state + plain message,
    // and with --repair it is replaced from the sealed copy like a changed file
    bool blocked = !have && skpf::isAvError(err);
    if (!have && !blocked && err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) { r.state = L"unreadable"; r.detail = L"could not be read now (" + licWinErr(err) + L") - not a change"; return r; }
    std::wstring why;
    if (have && pfGood(name, f, my, why, self)) { r.state = L"ok"; return r; }
    if (blocked) { r.state = L"blocked"; r.detail = std::wstring(skpf::AV_EN) + L" (Windows error " + std::to_wstring(err) + L")"; }
    else if (!have) { if (!skpf::isEngineName(name) && name != L"SnapKit.exe") { r.state = L"absent"; return r; } r.state = L"missing"; r.detail = L"the file is missing"; }
    else { r.state = L"changed"; r.detail = why; r.oldSha = pfSha(f); }
    if (!repair) return r;
    uint8_t ws[32]; bool useStamp = self && pfMyStamp(ws);
    std::vector<uint8_t> clean; std::wstring from, swhy;
    int s = pfSealedCopy(name, dir, my, useStamp ? ws : nullptr, clean, from, swhy);
    if (s == 1) { if (!blocked) r.state = L"nosealed"; r.detail += L"; " + swhy; return r; }
    if (s == 2) { if (!blocked) r.state = L"sealedbad"; r.detail += L"; " + swhy + L" - refused"; return r; }
    HANDLE mx = pfMutex();
    std::vector<uint8_t> again; std::wstring w2;
    if (!blocked && skpf::readFile(path, again) && pfGood(name, again, my, w2, self)) { pfUnmutex(mx); r.state = L"ok"; r.detail = L"repaired by another SnapKit start a moment ago"; return r; }
    std::wstring rwhy; int rr = pfReplace(dir, name, clean, rwhy);
    pfUnmutex(mx);
    r.newSha = pfSha(clean);
    if (rr < 0) { if (!blocked) r.state = L"failed"; r.detail += L"; " + rwhy; pfLog(path + L": REPAIR FAILED - " + rwhy, L"fail", name + L" " + rwhy); return r; }
    r.state = rr == 1 ? L"pending" : L"repaired";
    std::wstring was = blocked ? L"was blocked by the antivirus (Windows error " + std::to_wstring(err) + L", it may be infected)" : r.oldSha.empty() ? L"was missing" : L"was changed (SHA-256 " + r.oldSha + L")";
    std::wstring line = path + L" " + was + L", " +
                        (rr == 1 ? L"replaced at the next restart" : L"repaired") + L" from the sealed copy in " + from + L" (SHA-256 " + r.newSha + L")" + (rwhy.empty() ? L"" : L" - " + rwhy);
    pfLog(line, L"repaired", name + L" old " + (blocked ? L"blocked" : r.oldSha.empty() ? L"missing" : r.oldSha) + L" new " + r.newSha);
    if (!pfPE()) skpf::writeNotice(name);
    return r;
}
// ---- the engine's own file at start: repair from the sealed copy of its own build and run again
static bool pfStartCheck(int argc, wchar_t** argv, int& rcOut) {
    std::wstring dir = skExeDir();
#if SK_LIC_MASTER_IS_TEST
    { std::wstring hold = licTestEnv(L"SK_PF_TEST_HOLD"); if (!hold.empty()) Sleep((DWORD)_wtoi(hold.c_str()) * 1000); }   // CI: a running (in use) copy
#endif
    if (!skEnv(L"SK_PF_REPAIRED").empty()) { SetEnvironmentVariableW(L"SK_PF_REPAIRED", nullptr); if (!pfPE()) skpf::cleanupAside(dir); return false; }   // programs it starts check themselves again
    if (!licTestEnv(L"SK_LIC_TEST_SELFPATH").empty()) return false;   // CI: the self-check reads another copy
    // New 4 real PC fix: "progfiles seal" (setup / update) checks every copy it seals itself; it never repairs from (or
    // waits for) sealed copies that it is about to replace
    if (argc >= 3 && _wcsicmp(argv[1], L"progfiles") == 0 && _wcsicmp(argv[2], L"seal") == 0) return false;
    int sc = licSelfCheck();
    if (sc != 1) {
        if (!pfPE()) { WIN32_FIND_DATAW fd; HANDLE f = FindFirstFileW((dir + L"\\*.damaged-*").c_str(), &fd); if (f != INVALID_HANDLE_VALUE) { FindClose(f); skpf::cleanupAside(dir); } }
        return false;
    }
    skpf::Table my = pfMyTable(); uint8_t ws[32];
    wchar_t me[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, me, MAX_PATH);
    std::wstring name = skpf::baseName(me);
    if (!my.ok || !pfMyStamp(ws)) return false;
    PfRow r = pfCheckOne(dir, name, my, true, true);
    if (r.state != L"repaired") {
        if (r.state == L"nosealed" || r.state == L"sealedbad" || r.state == L"failed" || r.state == L"pending")
            epr(L"SnapKit could not repair its program file %ls: %ls. Run SnapKitSetup.exe /update (it puts back the original program files), then scan this PC for viruses.\n", me, r.detail.c_str());
        if (r.state == L"pending") epr(L"It is replaced at the next restart of the PC.\n");
        return false;
    }
    if (pfPE()) epr(L"This is the copy inside the SnapKit Restore system: it is repaired for this start only. In Windows, run SnapKitSetup.exe /refreshimage (or reinstall) to repair the restore system itself.\n"
                    L"هذه هي النسخة داخل نظام الاستعادة SnapKit Restore: تم إصلاحها لهذا التشغيل فقط. في ويندوز شغّل SnapKitSetup.exe /refreshimage (أو أعد التثبيت) لإصلاح نظام الاستعادة نفسه.\n");
    // run the repaired program with the same command line
    SetEnvironmentVariableW(L"SK_PF_REPAIRED", L"1");
    std::wstring cl = GetCommandLineW();
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE); si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    for (HANDLE h : { si.hStdInput, si.hStdOutput, si.hStdError }) if (h && h != INVALID_HANDLE_VALUE) SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    PROCESS_INFORMATION pi{}; std::vector<wchar_t> b(cl.begin(), cl.end()); b.push_back(0);
    if (!CreateProcessW(me, b.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) { pfNoticeOut(me, r.oldSha, r.newSha); epr(L"Could not start the repaired program (%ls). Start it again.\n", licWinErr(GetLastError()).c_str()); rcOut = PF_RC_REPAIRED; return true; }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD x = 1; GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    rcOut = (int)x;
    // New 4 real PC fix: one final message. When the program run again was a program-file check that could not repair
    // something, its "could not repair" message is the only one (never "repaired" and "could not repair" together)
    bool pfCmd = argc >= 2 && _wcsicmp(argv[1], L"progfiles") == 0;
    if (!(pfCmd && x >= (DWORD)PF_RC_NOSEALED && x <= (DWORD)PF_RC_BLOCKED)) pfNoticeOut(me, r.oldSha, r.newSha);
    return true;
}
// ---- seal: clean copies of every program file + manifest, owner SYSTEM, SYSTEM + Administrators read only
static bool pfClearFolder(const std::wstring& f) {
    skpf::Privs pv;
    skpf::setTree(f, WinBuiltinAdministratorsSid, skpf::DACL_OPEN, skpf::DACL_OPEN_F);
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((f + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) { do { std::wstring n = fd.cFileName; if (n != L"." && n != L"..") skpf::delPriv(f + L"\\" + n); } while (FindNextFileW(h, &fd)); FindClose(h); }
    return true;
}
typedef std::vector<std::pair<std::wstring, std::vector<uint8_t>>> PfFiles;
static std::string pfManifest(const skpf::Table& my, const std::wstring& dir, const PfFiles& files) {
    std::string man = "SNAPKIT-SEALED-1\r\nbuild=" + toUtf8(skpf::hex(my.build, 16)) + "\r\ndir=" + toUtf8(dir) + "\r\ndate=" + toUtf8(nowText()) + "\r\n";
    for (auto& f : files) man += "file=" + toUtf8(f.first) + "|" + toUtf8(pfSha(f.second)) + "|" + std::to_string(f.second.size()) + "\r\n";
    return man;
}
// one sealed folder written fresh (whatever was in it - also a copy of another build - is replaced)
static bool pfWriteSealedFolder(const std::wstring& t, const PfFiles& files, const std::string& man, DWORD& e) {
    skpf::Privs pv; e = 0;
    if (skpf::exists(t)) pfClearFolder(t);
    CreateDirectoryW(t.c_str(), nullptr);
    skpf::setSec(t, WinBuiltinAdministratorsSid, skpf::DACL_OPEN);
    bool good = skpf::exists(t);
    for (auto& f : files) if (good) good = skpf::writeAll(t + L"\\" + f.first + skpf::SEALED_EXT, f.second, e);
    if (good) { std::vector<uint8_t> m(man.begin(), man.end()); good = skpf::writeAll(t + L"\\manifest.txt", m, e); }
    int bad = skpf::setTree(t, WinLocalSystemSid, skpf::DACL_SEALED, skpf::DACL_SEALED_F);
    return good && !bad;
}
static bool pfFolderId(const std::wstring& f, std::pair<DWORD, uint64_t>& id) {
    HANDLE h = CreateFileW(f.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{}; bool got = GetFileInformationByHandle(h, &fi) != 0; CloseHandle(h);
    if (got) id = {fi.dwVolumeSerialNumber, ((uint64_t)fi.nFileIndexHigh << 32) | fi.nFileIndexLow};
    return got;
}
// where the sealed copies of this program folder go: the hidden store + %ProgramData%, and every other place that already
// holds sealed copies for this folder (New 4 real PC fix: a copy of ANOTHER build left there by an earlier install is
// replaced by this build's, not kept beside it). One entry per real folder.
static std::vector<std::wstring> pfSealTargets(const std::wstring& dir) {
    std::vector<std::wstring> c, out; std::vector<std::pair<DWORD, uint64_t>> ids;
    std::wstring sr = findStoreRoot(); if (!sr.empty()) c.push_back(sr + skpf::SEALED_DIR);
    std::wstring pd = skpf::programDataDir(); if (!pd.empty()) c.push_back(pd + L"\\" + skpf::SEALED_DIR);
    for (auto& s : skpf::sealedSets()) if (skpf::sameDir(s.dir, dir)) c.push_back(s.folder);
    for (auto& t : c) {
        bool dup = false; for (auto& o : out) if (_wcsicmp(o.c_str(), t.c_str()) == 0) dup = true;
        std::pair<DWORD, uint64_t> id; if (!dup && pfFolderId(t, id)) { for (auto& x : ids) if (x == id) dup = true; if (!dup) ids.push_back(id); }
        if (!dup) out.push_back(t);
    }
    return out;
}
// New 4 real PC fix (a virus changed SnapKit.exe + snapkit64.exe right after setup copied them, so "seal" refused them):
// setup / update now seal from their OWN copy (--from: the files unpacked from SnapKitSetup.exe, checked there, named
// <name>.sealed); the installed files are only the last place looked at. Every copy must match this build's file table.
static int pfSeal(const std::wstring& dir, const std::vector<std::wstring>& froms) {
    skpf::Table my = pfMyTable();
    if (!my.ok) { epr(L"This SnapKit build has no file table - nothing can be sealed.\n"); return 3; }
    // a changed engine file does not stop sealing any more: every copy sealed is checked against the build table here and
    // again whenever it is used, so a copy that is not the original can never be used
    if (licSelfCheck() == 1) epr(L"Note: this SnapKit engine file is itself changed (%ls) - only copies that match this build are sealed.\n", g_selfWhy.c_str());
#if SK_LIC_MASTER_IS_TEST
    {   // CI: a file infector changes installed program files right before they are sealed (the real PC of New 4)
        std::wstring inf = licTestEnv(L"SK_PF_TEST_INFECT");
        for (size_t p0 = 0; !inf.empty() && p0 <= inf.size();) {
            size_t e = inf.find(L',', p0); if (e == std::wstring::npos) e = inf.size();
            std::wstring n = inf.substr(p0, e - p0); p0 = e + 1;
            if (n.empty()) continue;
            std::vector<uint8_t> f; if (!skpf::readFile(dir + L"\\" + n, f)) continue;
            f.resize(f.size() + 4096, 0xE9); DWORD we = 0; skpf::writeAll(dir + L"\\" + n, f, we);
            epr(L"[test] %ls changed right before sealing\n", n.c_str());
        }
    }
#endif
    std::vector<std::wstring> srcs = froms; srcs.push_back(dir);
    PfFiles files; int refused = 0, fromSetup = 0;
    for (auto& n : pfNames(my)) {
        bool found = false, seen = false; std::wstring firstWhy;
        for (size_t k = 0; k < srcs.size() && !found; ++k) {
            bool inst = k + 1 == srcs.size();
            for (const std::wstring& cand : { srcs[k] + L"\\" + n + skpf::SEALED_EXT, srcs[k] + L"\\" + n }) {
                if (inst && cand.size() > 7 && _wcsicmp(cand.c_str() + cand.size() - 7, skpf::SEALED_EXT) == 0) continue;
                std::vector<uint8_t> f; DWORD e = 0;
                if (!skpf::readFile(cand, f, &e)) {
                    if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) { seen = true; if (firstWhy.empty()) firstWhy = cand + L" cannot be read (" + (skpf::isAvError(e) ? std::wstring(L"the antivirus blocks it, it may be infected") : licWinErr(e)) + L")"; }
                    continue;
                }
                seen = true; std::wstring why;
                if (!pfGood(n, f, my, why)) { if (firstWhy.empty()) firstWhy = cand + L": " + why; continue; }
                files.push_back({n, f}); found = true; if (!inst) ++fromSetup;
                break;
            }
        }
        if (found) continue;
        if (!seen && !skpf::isEngineName(n)) continue;   // an optional script this install does not have
        epr(L"! %ls is NOT sealed: %ls.\n", n.c_str(), firstWhy.empty() ? L"it was not found" : firstWhy.c_str());
        ++refused;
    }
    if (files.empty()) return PF_RC_NOSEALED;
    std::string man = pfManifest(my, dir, files);
    int ok = 0;
    for (auto& t : pfSealTargets(dir)) {
        DWORD e = 0;
        if (pfWriteSealedFolder(t, files, man, e)) { ++ok; pr(L"Sealed clean copies of %zu program files: %ls\n", files.size(), t.c_str()); }
        else epr(L"! the sealed copies could not be written to %ls (%ls)\n", t.c_str(), e ? licWinErr(e).c_str() : L"permissions");
    }
    if (!ok) return 3;
    pfLog(L"sealed clean copies of " + std::to_wstring(files.size()) + L" program files in " + std::to_wstring(ok) + L" place(s)" +
          (fromSetup ? L" (" + std::to_wstring(fromSetup) + L" from setup's own copy)" : L"") + (refused ? L", " + std::to_wstring(refused) + L" refused" : L""), L"sealed", std::to_wstring(files.size()) + L" files");
    return refused ? PF_RC_NOSEALED : 0;
}
static int pfUnseal() {
    int n = 0; skpf::Privs pv;
    for (auto& f : skpf::sealedFolders(false)) { pfClearFolder(f); if (RemoveDirectoryW(f.c_str())) { ++n; pr(L"Removed the sealed copies in %ls\n", f.c_str()); } }
    if (!n) pr(L"No sealed copies found.\n");
    return 0;
}
// the installed program folder (sealed copies name it, or it is %ProgramFiles%\SnapKit)
static bool pfIsInstallDir(const std::wstring& dir) {
    for (auto& s : skpf::sealedSets()) if (skpf::sameDir(s.dir, dir)) return true;
    for (const wchar_t* v : { L"ProgramW6432", L"ProgramFiles" }) { std::wstring p = skEnv(v); if (!p.empty() && skpf::sameDir(dir, p + L"\\SnapKit")) return true; }
    return false;
}
// New 4 real PC fix: a sealed copy that is missing (it was refused at setup) or of another build is made again during
// "check --repair" - ONLY from a copy that matches this build's file table (the installed file when it is the original,
// else a good sealed copy from another place). Returns the names sealed again.
static std::wstring pfReseal(const std::wstring& dir, const skpf::Table& my) {
    PfFiles good;
    for (auto& n : pfNames(my)) {
        std::vector<uint8_t> f; std::wstring why, from;
        if (skpf::readFile(dir + L"\\" + n, f) && pfGood(n, f, my, why)) { good.push_back({n, f}); continue; }
        if (pfSealedCopy(n, dir, my, nullptr, f, from, why) == 0) good.push_back({n, f});
    }
    if (good.empty()) return L"";
    std::wstring names; int places = 0;
    for (auto& t : pfSealTargets(dir)) {
        skpf::SealedSet s; bool have = skpf::readManifest(t, s);
        bool need = !have || !s.haveBuild || memcmp(s.build, my.build, 16) != 0 || !skpf::sameDir(s.dir, dir);
        std::wstring missing;
        for (auto& g : good) {
            auto it = s.sha.find(lower(g.first)); std::vector<uint8_t> b; std::wstring w;
            bool fine = have && it != s.sha.end() && skpf::readFile(t + L"\\" + g.first + skpf::SEALED_EXT, b) && lower(pfSha(b)) == it->second && pfGood(g.first, b, my, w);
            if (!fine) { need = true; missing += (missing.empty() ? L"" : L", ") + g.first; }
        }
        if (!need) continue;
        DWORD e = 0;
        if (pfWriteSealedFolder(t, good, pfManifest(my, dir, good), e)) {
            ++places;
            bool otherBuild = have && (!s.haveBuild || memcmp(s.build, my.build, 16) != 0);
            pfLog(L"sealed clean copies again in " + t + L" (" + (otherBuild ? std::wstring(L"they were of another SnapKit build") : L"missing or not the original: " + missing) + L"), only from copies that match this build", L"sealed", missing);
            if (!missing.empty()) { for (size_t p0 = 0; p0 <= missing.size();) { size_t e2 = missing.find(L", ", p0); if (e2 == std::wstring::npos) e2 = missing.size(); std::wstring n = missing.substr(p0, e2 - p0); p0 = e2 + 2; if (!n.empty() && names.find(n) == std::wstring::npos) names += (names.empty() ? L"" : L", ") + n; } }
        }
    }
    if (places && names.empty()) names = L"(another build replaced)";
    return names;
}
static std::wstring pfLastRepair() { std::wstring last, files; bool n = false; return skpf::readNotice(last, files, n) ? last : L""; }
// check every program file of this folder (status: no repair)
static int pfCheckAll(bool repair, const std::wstring& dirArg) {
    skpf::Table my = pfMyTable();
    if (!my.ok) { epr(L"This SnapKit build has no file table - the program files cannot be checked.\n"); return 3; }
    std::wstring dir = dirArg.empty() ? skExeDir() : dirArg;
    wchar_t me[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, me, MAX_PATH);
    std::vector<std::wstring> names;
    if (pfPE()) names = { skpf::baseName(me) };
    else names = pfNames(my);
    std::vector<PfRow> rows; int worst = 0; bool repaired = false;
    for (auto& n : names) {
        bool self = _wcsicmp(n.c_str(), skpf::baseName(me).c_str()) == 0 && skpf::sameDir(dir, skExeDir());
        PfRow r = (self && licSelfCheck() != 1) ? PfRow{n, L"ok"} : pfCheckOne(dir, n, my, repair && !self, self);
        if (self && licSelfCheck() == 1 && r.state == L"ok") { r.state = L"changed"; r.detail = g_selfWhy; }
        if (r.state == L"repaired" || r.state == L"pending") repaired = true;
        int c = r.state == L"blocked" ? PF_RC_BLOCKED : r.state == L"nosealed" ? PF_RC_NOSEALED : r.state == L"sealedbad" ? PF_RC_SEALEDBAD : r.state == L"failed" ? PF_RC_FAILED : (r.state == L"changed" || r.state == L"missing") ? PF_RC_NOSEALED : 0;
        if (c > worst) worst = c;
        if (r.state != L"absent") rows.push_back(r);
    }
    if (pfPE()) {   // restore system: the boot screen + menus against this build's table (report only)
        std::wstring sys = skpf::dirName(me);
        const wchar_t* sk = sizeof(void*) == 8 ? L"skboot64.exe" : L"skboot32.exe";
        std::vector<std::pair<std::wstring, std::wstring>> pe = { {L"skboot.exe", sk}, {L"restore-menu.cmd", L"restore-menu.cmd"}, {L"rescue.cmd", L"rescue.cmd"}, {L"restore-start.cmd", L"restore-start.cmd"} };
        for (auto& p : pe) {
            std::vector<uint8_t> f; if (!skpf::readFile(sys + L"\\" + p.first, f)) continue;
            std::wstring why; PfRow r{p.first, pfGood(p.second, f, my, why) ? L"ok" : L"changed", why};
            if (r.state == L"changed") { r.detail += L" - rebuild the restore system: in Windows run SnapKitSetup.exe /refreshimage"; if (worst < PF_RC_NOSEALED) worst = PF_RC_NOSEALED; }
            rows.push_back(r);
        }
    }
    bool inst = !pfPE() && pfIsInstallDir(dir);
    std::wstring resealed;
    if (repair && inst) resealed = pfReseal(dir, my);
    // New 4 real PC fix: the lock state says what is wrong ("lock no" said nothing); check --repair locks it again and checks
    std::wstring lockWhy, lockNote;
    int locked = pfPE() ? -1 : skpf::programDirLocked(dir, &lockWhy);
    if (repair && inst) {
        skpf::cleanupAside(dir);
        if (locked != 1) {
            std::wstring was = lockWhy;
            if (skpf::lockProgramDirChecked(dir, lockWhy)) { locked = 1; lockNote = L"locked again"; pfLog(L"the program folder " + dir + L" was not locked (" + was + L") - locked again", L"relocked", was); }
            else { locked = skpf::programDirLocked(dir, nullptr) == 1 ? 1 : 0; pfLog(L"the program folder " + dir + L" could not be locked: " + lockWhy, L"fail", L"lock " + lockWhy); }
        }
    } else if (repair && !pfPE()) skpf::cleanupAside(dir);
    int sealedN = 0; for (auto& s : skpf::sealedSets()) if (pfPE() || skpf::sameDir(s.dir, dir)) ++sealedN;
    bool blockedOnly = worst == PF_RC_BLOCKED;
    for (auto& r : rows) if (r.state != L"ok" && r.state != L"blocked" && r.state != L"repaired" && r.state != L"pending" && r.state != L"unreadable") blockedOnly = false;
    std::wstring sum = worst == PF_RC_BLOCKED ? L"blocked" : worst == PF_RC_SEALEDBAD ? L"sealedbad" : worst == PF_RC_FAILED ? L"failed" : worst ? L"changed" : repaired ? L"repaired" : L"ok";
    std::wstring last = pfLastRepair();
    if (g_opt.tsv) {
        for (auto& r : rows) pr(L"file\t%ls\t%ls\t%ls\t%ls\t%ls\n", r.name.c_str(), r.state.c_str(), r.detail.c_str(), r.oldSha.c_str(), r.newSha.c_str());
        if (!resealed.empty()) pr(L"resealed\t%ls\n", resealed.c_str());
        pr(L"lock\t%ls\t%ls\n", locked == 1 ? L"yes" : locked == 0 ? L"no" : L"-", locked == 1 ? lockNote.c_str() : lockWhy.c_str());
        pr(L"summary\t%ls\t%ls\t%d\n", sum.c_str(), last.c_str(), sealedN);
    } else {
        pr(L"SnapKit program files in %ls - %ls\n", dir.c_str(), SK_CREDIT);
        for (auto& r : rows) pr(L"  %-20ls %ls%ls%ls\n", r.name.c_str(), r.state == L"ok" ? L"OK" : r.state.c_str(), r.detail.empty() ? L"" : L" - ", r.detail.c_str());
        if (!resealed.empty()) pr(L"Sealed clean copies made again: %ls\n", resealed.c_str());
        pr(L"Sealed clean copies: %d place(s).  Program folder locked: %ls%ls%ls.%ls\n", sealedN, locked == 1 ? L"yes" : locked == 0 ? L"NO" : L"-",
           (locked == 1 && !lockNote.empty()) || (locked != 1 && !lockWhy.empty()) ? L" - " : L"", locked == 1 ? lockNote.c_str() : lockWhy.c_str(), last.empty() ? L"" : (L"  Last repair: " + last).c_str());
        // ONE final message (New 4 real PC fix: never "repaired" and "could not repair" together)
        if (blockedOnly) pr(L"%ls\n%ls\n", skpf::AV_EN, skpf::AV_AR);
        else if (worst) pr(L"%ls\n%ls\n", skpf::FAIL_EN, skpf::FAIL_AR);
        else if (repaired) pr(L"%ls\n%ls\n", skpf::NOTICE_EN, skpf::NOTICE_AR);
        else pr(L"All SnapKit program files are the original files from setup.\nكل ملفات برنامج SnapKit هي الملفات الأصلية من برنامج التثبيت.\n");
    }
    if (repaired && !worst) for (auto& r : rows) if (r.state == L"repaired" || r.state == L"pending") epr(L"Repaired: %ls (changed SHA-256 %ls -> original %ls)\n", (dir + L"\\" + r.name).c_str(), r.oldSha.empty() ? L"(missing / blocked)" : (r.oldSha.substr(0, 16) + L"...").c_str(), (r.newSha.substr(0, 16) + L"...").c_str());
    return worst ? worst : repaired ? PF_RC_REPAIRED : 0;
}
static int cmdProgfiles(const std::vector<std::wstring>& a) {
    std::wstring sub = a.empty() ? L"status" : lower(a[0]), dir;
    std::vector<std::wstring> froms;
    bool repair = false;
    auto strip = [](std::wstring d) { while (!d.empty() && (d.back() == L'\\' || d.back() == L'/' || (d.size() > 3 && d.back() == L'.' && (d[d.size() - 2] == L'\\' || d[d.size() - 2] == L'/')))) d.pop_back(); return d; };
    for (size_t i = 1; i < a.size(); ++i) {
        std::wstring x = lower(a[i]);
        if (x == L"--repair") repair = true;
        else if (x == L"--dir" && i + 1 < a.size()) dir = strip(a[++i]);
        else if (x == L"--from" && i + 1 < a.size()) { std::wstring f = strip(a[++i]); if (!f.empty()) froms.push_back(f); }
    }
    if (sub == L"check") return pfCheckAll(repair, dir);
    if (sub == L"status") return pfCheckAll(false, dir);
    if (sub == L"seal") return pfSeal(dir.empty() ? skExeDir() : dir, froms);
    if (sub == L"unseal") return pfUnseal();
    if (sub == L"lock" || sub == L"unlock") {
        std::wstring d = dir.empty() ? skExeDir() : dir;
        if (!skpf::exists(d + L"\\snapkit32.exe") && !skpf::exists(d + L"\\snapkit64.exe")) { epr(L"%ls is not a SnapKit program folder.\n", d.c_str()); return 3; }
        if (sub == L"lock") {
            std::wstring why; bool ok = skpf::lockProgramDirChecked(d, why);
            skpf::cleanupAside(d);
            if (ok) pr(L"Program folder %ls locked (owner SYSTEM; Administrators + Users read and run only).\n", d.c_str());
            else epr(L"! The program folder %ls could not be locked: %ls\n", d.c_str(), why.c_str());
            return ok ? 0 : 3;
        }
        int bad = skpf::unlockProgramDir(d);
        pr(L"Program folder %ls opened for setup (owner Administrators)%ls.\n", d.c_str(), bad ? (L" - " + std::to_wstring(bad) + L" item(s) could not be changed").c_str() : L"");
        return bad ? 3 : 0;
    }
    epr(L"usage: snapkit progfiles status|check [--repair] [--tsv] [--dir D] | seal [--dir D] [--from D]... | unseal | lock|unlock [--dir D]\n");
    return 1;
}

int wmain(int argc, wchar_t** argv) {
    try { return skMain(argc, argv); }
    catch (const std::bad_alloc&) { epr(L"ERROR: out of memory - a snapshot file is damaged or crafted (its sizes are too large). SnapKit stopped safely.\n"); }
    catch (const std::length_error&) { epr(L"ERROR: a snapshot file is damaged or crafted (impossible size). SnapKit stopped safely.\n"); }
    catch (const std::exception&) { epr(L"ERROR: unexpected internal error - SnapKit stopped safely.\n"); }
    return SK_RC_MALFORMED;
}
static int skMain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   // no "insert a disk" popups for empty card readers
    {   // sec fix 2 (H1): DLLs only from System32 (Windows 7 needs KB2533623; without it nothing changes), and programs started
        // by name (schtasks, cmd scripts) are never looked up in the current folder, which may be a folder a normal user can write
        typedef BOOL (WINAPI *SddFn)(DWORD);
        if (auto f = (SddFn)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetDefaultDllDirectories")) f(0x00000800 /*LOAD_LIBRARY_SEARCH_SYSTEM32*/);
        SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"1");
        SetDllDirectoryW(L"");                  // sec fix 18 (M7): never the current folder (Windows 7 without KB2533623 too)
    }
    if (!loadNtdll()) { epr(L"ERROR: ntdll functions missing\n"); return 1; }
    if (argc < 2) { usage(); return 1; }
    std::wstring cmd = argv[1], pos, store, target, desc, passArg;
    skc::dpapiSetEntropy(secEntropy);           // sec fix 1: new secrets = DPAPI + per-PC key from the admin-only folder
    secStartup(false);                          // sec fix 1: ProgramData folders protected / repaired, old secrets re-wrapped
    { int prc = 0; if (pfStartCheck(argc, argv, prc)) return prc; }   // self-repair: own file changed -> sealed copy, run again
    std::vector<std::wstring> poss;
    int keep = -1;                 // -1 = not given: the retention setting decides (GFS by default)
    bool yes = false, isDefault = false, usb = false, fixedOk = false, havePass = false; uint64_t need = 0;
    for (int i = 2; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--store" && i + 1 < argc) store = argv[++i];
        else if (a == L"--target" && i + 1 < argc) target = argv[++i];
        else if (a == L"--desc" && i + 1 < argc) desc = argv[++i];
        else if (a == L"--keep" && cmd == L"exclude") g_opt.keepMode = true;
        else if (a == L"--keep" && i + 1 < argc) keep = _wtoi(argv[++i]);
        else if (a == L"--need" && i + 1 < argc) need = (uint64_t)_wtoi64(argv[++i]);
        else if (a == L"--password" && i + 1 < argc) { g_opt.password = decodePwText(argv[++i]); g_opt.havePassword = true; }
        else if (a == L"--new" && i + 1 < argc) { g_opt.newPassword = decodePwText(argv[++i]); g_opt.haveNew = true; }
        else if (a == L"--level" && i + 1 < argc) g_opt.level = argv[++i];
        else if (a == L"--threads" && i + 1 < argc) g_opt.threads = _wtoi(argv[++i]);
        else if (a == L"--for" && i + 1 < argc) g_opt.forDrive = argv[++i];
        else if (a == L"--user" && i + 1 < argc) { g_opt.user = argv[++i]; g_opt.users.push_back(g_opt.user); }
        else if (a == L"--to" && i + 1 < argc) g_opt.dsTo = argv[++i];
        else if (a == L"--report" && i + 1 < argc) g_opt.outFile = argv[++i];
        else if (a == L"--list-apps") g_opt.listApps = true;
        else if (a == L"--winget") g_opt.winget = true;
        else if (a == L"--replace-appdata") g_opt.replaceAppdata = true;
        else if (a == L"--no-appdata") g_opt.noAppdata = true;
        else if (a == L"--pass" && i + 1 < argc) { passArg = decodePwText(argv[++i]); havePass = true; }
        else if (a == L"--no-recovery") g_opt.noRecovery = true;
        else if (a == L"--tsv") g_opt.tsv = true;
        else if (a == L"--encrypt") g_opt.encrypt = true;
        else if (a == L"--no-encrypt") g_opt.noEncrypt = true;
        else if (a == L"--novss") g_opt.novss = true;
        else if (a == L"--full") g_opt.full = true;
        else if (a == L"--no-exclude") g_opt.noExclude = true;
        else if (a == L"--no-keep") g_opt.noKeep = true;
        else if (a == L"--background") g_opt.background = true;
        else if (a == L"--notify") g_opt.notify = true;
        else if (a == L"--log") g_opt.logToFile = true;
        else if (a == L"--dry-run" || a == L"--dryrun") g_opt.dryRun = true;
        else if (a == L"--keep-old") g_opt.keepOld = true;
        else if (a == L"--legacy-lznt1") g_opt.legacyLznt1 = true;
        else if (a == L"--apply") g_opt.apply = true;
        else if (a == L"--init") g_opt.initStores = true;
        else if (a == L"--scheduled") g_opt.scheduled = true;
        else if (a == L"--tag" && i + 1 < argc) g_opt.tag = argv[++i];
        else if (a == L"--skip-if-unchanged") g_opt.skipUnchanged = true;
        else if (a == L"--quiet") g_opt.quiet = true;
        else if (a == L"--csv") g_opt.csv = true;
        else if (a == L"--deep") g_opt.deep = true;
        else if (a == L"--preview") g_opt.preview = true;
        else if (a == L"--signal" && i + 1 < argc) g_opt.signal = argv[++i];
        else if (a == L"--entry" && i + 1 < argc) g_opt.entry = argv[++i];
        else if (a == L"--chat" && i + 1 < argc) g_opt.chat = argv[++i];
        else if (a == L"--lang" && i + 1 < argc) g_opt.lang = argv[++i];
        else if (a == L"--pin" && i + 1 < argc) g_opt.pin = argv[++i];
        else if (a == L"--os" && i + 1 < argc) g_opt.osEntry = argv[++i];
        else if (a == L"--key" && i + 1 < argc) g_opt.key = argv[++i];
        else if (a == L"--menu" && i + 1 < argc) g_opt.menuSeconds = _wtoi(argv[++i]);
        else if (a == L"--changed-to" && i + 1 < argc) g_opt.changedTo = argv[++i];
        else if (a == L"--out" && i + 1 < argc) g_opt.outFile = argv[++i];
        else if (a == L"--drivers" && i + 1 < argc) g_opt.drivers = argv[++i];
        else if (a == L"--clear-mounts") g_opt.clearMounts = true;
        else if (a == L"--undo") g_opt.undo = true;
        else if (a == L"--max-wait" && i + 1 < argc) g_opt.maxWait = _wtoi(argv[++i]);
        else if (a == L"--trust-unverified") g_trustUnverified = true;   // sec fix 5: use an unsealed snapshot once (user confirmed)
        else if (a == L"--yes") yes = true;
        else if (a == L"--default") isDefault = true;
        else if (a == L"--usb") usb = true;
        else if (a == L"--fixed-ok") fixedOk = true;
        else if (cmd == L"create" || cmd == L"store-plan") { for (auto& d : splitDrives(a)) poss.push_back(d); }
        else poss.push_back(a);
    }
    if (!SKF_BG) g_opt.background = false;
    if (!SKF_STOREMAP) g_opt.forDrive.clear();
    if (!poss.empty()) pos = poss[0];
    auditBegin(argc, argv, cmd, poss);
    int rc = dispatch(cmd, poss, pos, store, target, desc, passArg, keep, yes, isDefault, usb, fixedOk, havePass, need);
    auditFinish(rc);
    return rc;
}
static int dispatch(const std::wstring& cmd, std::vector<std::wstring>& poss, const std::wstring& pos, const std::wstring& store, const std::wstring& target,
                    const std::wstring& desc, const std::wstring& passArg, int keep, bool yes, bool isDefault, bool usb, bool fixedOk, bool havePass, uint64_t need) {
    auto arg = [&](size_t i) { return i < poss.size() ? poss[i] : std::wstring(); };
    // 0.7: licence / trial gate (after the trial: only licence, information, settings and turning things off still run)
    if (cmd != L"create") { int lrc = licGate(cmd, poss); if (lrc) return lrc; }
    if (cmd == L"progfiles") return cmdProgfiles(poss);         // self-repair of the program files (2026-12-24)
    if (cmd == L"snapshot-why") return cmdSnapshotWhy(poss);    // vss writers fix: why the last snapshot failed (EN + AR)
    if (cmd == L"store-part") return cmdStorePart(poss, yes);       // reinstall fix: reuse / remove the hidden store partition
    if (cmd == L"secure") return cmdSecure();
    if (cmd == L"cert-clean") return cmdCertClean();             // sec fix 7 (H5): old SnapKit certificate out of Windows trust
    if (cmd == L"menu-ask") return cmdMenuAsk(poss);              // sec fix 3: text menu input (WinPE)
    if (cmd == L"boot-unlock") return cmdBootUnlock(poss);        // sec fix 3: command prompt gate (WinPE)
    if (cmd == L"pc-key") return cmdPcKey(poss);                  // sec fix 3: key of the restore system
    if (cmd == L"store-register") { if (pos.empty()) { usage(); return 1; } return cmdStoreRegister(pos); }
    if (cmd == L"create")  {
        if (poss.empty()) { usage(); return 1; }
        if (poss.size() == 1 && _wcsicmp(poss[0].c_str(), L"auto") == 0) poss = autoDrives();   // drives chosen in setup (daily task)
        g_snapWhy = SnapWhy(); g_anyNoWriters = false;   // vss writers fix: last-snapshot.txt keeps the real reason of a failure
        { int lrc = licGate(cmd, poss, (int)poss.size(), &poss); if (lrc) { snapWhySet(L"licence", (unsigned long)lrc, L"licence state code " + std::to_wstring(lrc)); snapWhySave(false); return lrc; } }
        int worst = 0, fails = 0;
        g_inCreate = true;
        for (auto& v : poss) { int rc = cmdCreate(v, store, keep, desc); if (rc) { ++fails; worst = rc; } }
        g_inCreate = false;
        if (worst && g_snapWhy.kind.empty()) snapWhySet(L"error", (unsigned long)worst, L"exit code " + std::to_wstring(worst));
        snapWhySave(worst == 0);
        licAddSnaps(g_licSnapsMade);
        if (poss.size() > 1) pr(L"\n%zu drive(s): %zu ok, %d failed.\n", poss.size(), poss.size() - fails, fails);
        if (SKF_CLOUD && worst == 0 && (g_opt.scheduled || lower(g_opt.tag) == L"scheduled")) cloudAfterSnapshot(poss);
        return worst;
    }
    if (cmd == L"list")    return cmdList(store);
    if (cmd == L"verify")  { if (pos.empty()) { usage(); return 1; } return cmdVerify(store, pos); }
    if (cmd == L"restore") { if (pos.empty()) { usage(); return 1; } return cmdRestore(store, pos, target, yes); }
    if (cmd == L"delete")  { if (pos.empty()) { usage(); return 1; } return cmdDelete(store, pos); }
    if (cmd == L"info")    { if (pos.empty()) { usage(); return 1; } return cmdInfo(store, pos); }
    if (cmd == L"trust")   { if (pos.empty()) { usage(); return 1; } return cmdTrust(store, pos, yes); }          // sec fix 5
    if (cmd == L"trust-check") { if (pos.empty()) { usage(); return 1; } return cmdTrustCheck(store, pos); }   // sec fix 5
    if (cmd == L"label")   { if (poss.size() < 2) { usage(); return 1; } return cmdLabel(store, pos, arg(1)); }
    if (cmd == L"lock" || cmd == L"unlock") { if (pos.empty()) { usage(); return 1; } return cmdLock(store, pos, cmd == L"lock"); }
    if (cmd == L"files")   { if (pos.empty()) { usage(); return 1; } return cmdFiles(store, pos, arg(1)); }
    if (cmd == L"extract") { if (poss.size() < 3) { usage(); return 1; } return cmdExtract(store, pos, arg(1), arg(2)); }
    if (cmd == L"password") return cmdPassword(pos);
#if SK_BUILD_IS_TEST && SKF_DATASHIFT
    if (cmd == L"winget-path") { pr(L"%ls\n", dsWingetExe().c_str()); return 0; }   // sec fix 18 test (TEST builds only)
#endif
#if SK_BUILD_IS_TEST
    if (cmd == L"tls-check" && !pos.empty()) { std::string resp; int code = tgHttp(pos, "", resp); pr(L"HTTP %d\n", code); return code ? 0 : 1; }   // sec fix 26 test
#endif
    if (cmd == L"reset-request") return cmdResetRequest();
    if (cmd == L"reset-apply") { if (pos.empty()) { usage(); return 1; } return cmdResetApply(pos); }
    if (cmd == L"store-encrypt") { if (pos != L"on" && pos != L"off") { usage(); return 1; } return cmdStoreEncrypt(store, pos); }
    if (cmd == L"restore-at-boot") return cmdRestoreAtBoot();
    if (cmd == L"selftest") return cmdSelftest();
    if (cmd == L"store-init") { if (pos.empty()) { usage(); return 1; } return cmdStoreInit(pos, isDefault); }
    if (cmd == L"stores")  return cmdStores();
    if (cmd == L"volumes") return cmdVolumes();
    if (cmd == L"disks")   return cmdDisks();
    if (cmd == L"diskof")  { if (pos.empty()) { usage(); return 1; } int n = diskNumberOf(pos); pr(L"%d\n", n); return n < 0 ? 13 : 0; }
    if (cmd == L"checkdisk") { if (pos.empty()) { usage(); return 1; } return cmdCheckDisk(_wtoi(pos.c_str()), need, usb, fixedOk); }
    if (cmd == L"copy-boot") { if (pos.empty()) { usage(); return 1; } return cmdCopyBoot(pos); }
    if (cmd == L"licenses") return cmdLicenses();
    if (SKF_LICENSE && cmd == L"license") return cmdLicense(poss);
    if (SKF_LICENSE && cmd == L"update") return cmdUpdate(poss, yes);
    if (SKF_LICENSE && cmd == L"online") return cmdOnline(poss);
    if (cmd == L"config")  return cmdConfig(poss);
    if (SKF_EXCLUDE && cmd == L"exclude") return cmdExclude(poss);
    if (SKF_GFS && cmd == L"retention") return cmdRetention(poss);
    if (SKF_GFS && cmd == L"prune")     return cmdPrune(store);
    if (SKF_VERIFY && cmd == L"verify-all") return cmdVerifyAll(store);
    if (cmd == L"timing-log") return cmdTimingLog(store, poss);   // feature timing
    if (SKF_VERIFY && cmd == L"verify-log") return cmdVerifyLog(pos.empty() ? 20 : _wtoi(pos.c_str()));
    if (SKF_VERIFY && cmd == L"schedule")   return cmdSchedule(poss);
    if (SKF_STOREMAP && cmd == L"store-map")  return cmdStoreMap(poss);
    if (SKF_STOREMAP && cmd == L"store-plan") return cmdStorePlan(poss);
    if (SKF_MOVE && cmd == L"store-move") { if (poss.size() < 2) { usage(); return 1; } return cmdStoreMove(pos, arg(1)); }
    if (SKF_MOVE && cmd == L"space")      return cmdSpace(store);
    if (SKF_NAS && cmd == L"nas-add")    { if (pos.empty()) { usage(); return 1; } return cmdNasAdd(pos, isDefault, passArg, havePass); }
    if (SKF_NAS && cmd == L"nas-list")   return cmdNasList();
    if (SKF_NAS && cmd == L"nas-remove") { if (pos.empty()) { usage(); return 1; } return cmdNasRemove(pos); }
    if (SKF_AUDIT && cmd == L"audit") return cmdAudit(poss);
    if (SKF_DIFF && cmd == L"diff") return cmdDiff(store, poss);
    if (SKF_WATCH && cmd == L"watch") return cmdWatch(poss);
    if (SKF_BOOTKEY && cmd == L"boot-key") return cmdBootKey(poss);
    if (SKF_RESCUE && cmd == L"rescue") return cmdRescue(poss);
    if (SKF_SHIELD && cmd == L"shield") return cmdShield(poss);
    if (SKF_TELEGRAM && cmd == L"telegram") return cmdTelegram(poss);
    if (SKF_REPORT && cmd == L"report") return cmdReport(poss);
    if (SKF_CLOUD && cmd == L"cloud") return cmdCloud(poss, store, keep, yes);
    if (SKF_LAN && cmd == L"console") return cmdConsole(poss, store, target, yes);
    if (SKF_LAN && cmd == L"agent") return cmdAgent(poss);
    if (SKF_CLONE && cmd == L"clone") { if (poss.size() < 2) { usage(); return 1; } return cmdClone(_wtoi(pos.c_str()), _wtoi(arg(1).c_str()), yes); }
    if (SKF_DATASHIFT && cmd == L"datashift") { if (pos.empty()) { usage(); return 1; } return cmdDatashift(pos, store, yes); }
    if (SKF_HWFIX && cmd == L"hwfix") { if (pos.empty()) { usage(); return 1; } return cmdHwfix(pos, yes); }
    if (SKF_RESTDEL && cmd == L"restore-deleted") return cmdRestoreDeleted(store, poss, yes);
    if (SKF_HEALTH && (cmd == L"health" || cmd == L"check")) return cmdHealth();
    if (cmd == L"about" || cmd == L"--version") { pr(L"SnapKit %ls\n%ls\n%ls\n", SK_VER_SHOW, SK_CREDIT, ZSTD_NOTE);
#if SK_BUILD_IS_TEST
        pr(L"TEST BUILD: uses the TEST keys from tests/keys and honours test-only switches - never ship this build.\n");   // sec fix 4
#endif
        return 0; }
    usage();
    return 1;
}
