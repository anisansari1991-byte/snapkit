// SnapKit - driver-free snapshot / restore tool for Windows 7..11 (x86 + x64) and WinPE.
// Copyright (c) 2026 Anis Ansari (anis.ansari1991@gmail.com). Developed by Anis Ansari. Written from scratch.
//
// create  : VSS snapshot of an NTFS volume -> compressed image (.ski) on the hidden SNAPSTORE partition
// restore : writes an image back onto its volume (run from the WinPE restore menu)
// list / verify / delete / volumes / info
//
// No kernel driver. Uses only documented user-mode APIs: VSS, DeviceIoControl, ntdll RtlCompressBuffer (LZNT1).

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <objbase.h>
#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <cstdio>
#include <cstdint>
#include <cwchar>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdarg>
#include <functional>
#include "sk_crypto.h"
#include "sk_ntfs.h"
#include "sk_pubkey.h"

static const char*    SK_MAGIC   = "SNAPKIT1";
static const uint32_t SK_VERSION = 1;          // plain image; 2 = encrypted image (0.5a)
static const uint32_t SK_VERSION_ENC = 2;
static const uint32_t CHUNK      = 1u << 20;        // 1 MiB per chunk
static const wchar_t* STORE_LABEL = L"SNAPSTORE";
static const wchar_t* STORE_DIR   = L"snapkit";
static const wchar_t* STORE_MARK  = L"snapkit.store";   // marker file: any volume with <root>\snapkit\snapkit.store is a store
static const wchar_t* SK_VER      = L"0.5a";
static const wchar_t* SK_CREDIT   = L"Developed by Anis Ansari  -  anis.ansari1991@gmail.com";

enum : uint32_t { F_COMPRESSED = 1, F_ZERO = 2, F_ENC = 4 };      // record flags
enum : uint32_t { HF_LOCKED = 1, HF_ENCRYPTED = 2 };              // header attrFlags (0.5a)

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
    uint8_t  pad[4096 - 484 - 228];
};
struct SkRecord {
    uint64_t index;
    uint32_t flags;
    uint32_t storedSize;
    uint32_t rawSize;
    uint32_t crc;                 // CRC32 of raw data
};
#pragma pack(pop)
static_assert(sizeof(SkHeader) == 4096, "header size");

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

// ---------------------------------------------------------------- global options (0.5a)
struct Options {
    std::wstring password, newPassword;
    bool havePassword = false, haveNew = false, noRecovery = false, tsv = false, encrypt = false, noEncrypt = false, novss = false;
};
static Options g_opt;
static int g_lastErr = 0;          // set to 20 when a snapshot could not be unlocked

// ---------------------------------------------------------------- small utils
static void die(const wchar_t* what, DWORD err = GetLastError()) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    epr(L"ERROR: %ls (code %lu) %ls\n", what, err, msg ? msg : L"");
    if (msg) LocalFree(msg);
    ExitProcess(2);
}
static void dieHr(const wchar_t* what, HRESULT hr) {
    epr(L"ERROR: %ls (HRESULT 0x%08lX)\n", what, (unsigned long)hr);
    ExitProcess(3);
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
static std::wstring findStoreRoot() {           // returns "\\?\Volume{...}\" of SNAPSTORE (the hidden boot/store partition)
    for (auto& v : enumVolumes())
        if (_wcsicmp(v.label.c_str(), STORE_LABEL) == 0) return v.guidPath;
    return L"";
}
static bool fileExists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
// every snapshot store on this PC: the SNAPSTORE partition + every volume (internal HDD, USB HDD, pendrive) marked with store-init
static std::vector<std::wstring> allStores() {
    std::vector<std::wstring> out;
    for (auto& v : enumVolumes()) {
        if (v.fs.empty()) continue;
        std::wstring d = v.guidPath + STORE_DIR;
        if (_wcsicmp(v.label.c_str(), STORE_LABEL) == 0 || fileExists(d + L"\\" + STORE_MARK)) out.push_back(d);
    }
    return out;
}
static std::wstring configPath() {
    wchar_t pd[MAX_PATH] = {0};
    if (!GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH)) return L"";
    return std::wstring(pd) + L"\\SnapKit\\store.txt";
}
static std::wstring readDefaultStore() {
    std::wstring cp = configPath(); if (cp.empty()) return L"";
    HANDLE h = CreateFileW(cp.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    char buf[1024] = {0}; DWORD n = 0; ReadFile(h, buf, sizeof(buf) - 1, &n, nullptr); CloseHandle(h);
    std::string a(buf, n); while (!a.empty() && (a.back() == '\r' || a.back() == '\n' || a.back() == ' ')) a.pop_back();
    std::wstring w(a.begin(), a.end());
    return w;
}
// store used for writing a new snapshot
static std::wstring resolveStoreDir(const std::wstring& opt) {
    std::wstring root;
    if (opt.empty() || _wcsicmp(opt.c_str(), L"auto") == 0) {
        std::wstring cfg = readDefaultStore();
        if (!cfg.empty() && fileExists(cfg)) root = cfg;
        else {
            std::wstring sr = findStoreRoot();
            if (!sr.empty()) root = sr + STORE_DIR;
            else { auto st = allStores(); if (!st.empty()) root = st[0]; }
        }
        if (root.empty()) { epr(L"ERROR: no snapshot store found. Run SnapKitSetup, 'snapkit store-init <X:>', or pass --store <folder>.\n"); ExitProcess(4); }
    } else {
        root = opt;
        if (root.size() <= 3 && root.size() >= 2 && root[1] == L':') root = normLetter(root) + L"\\" + STORE_DIR;   // "E:" -> E:\snapkit
    }
    CreateDirectoryW(root.c_str(), nullptr);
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

// ---------------------------------------------------------------- VSS
struct Shadow {
    IVssBackupComponents* bc = nullptr;
    std::wstring device;
};
static void vssWait(IVssAsync* a, const wchar_t* step) {
    if (!a) return;
    HRESULT hr = a->Wait();
    HRESULT st = S_OK;
    if (SUCCEEDED(hr)) a->QueryStatus(&st, nullptr);
    a->Release();
    if (FAILED(hr)) dieHr(step, hr);
    if (FAILED(st)) dieHr(step, st);
}
// vssapi.dll is loaded at runtime so the same exe also starts inside WinPE (restore needs no VSS).
typedef HRESULT (STDAPICALLTYPE *PFN_CreateVBC)(IVssBackupComponents**);
typedef void (APIENTRY *PFN_FreeProps)(VSS_SNAPSHOT_PROP*);
static PFN_FreeProps pFreeProps;
static Shadow vssCreate(const std::wstring& letter) {
    Shadow s;
    HMODULE hv = LoadLibraryW(L"vssapi.dll");
    PFN_CreateVBC pCreate = hv ? (PFN_CreateVBC)GetProcAddress(hv, "CreateVssBackupComponentsInternal") : nullptr;
    pFreeProps = hv ? (PFN_FreeProps)GetProcAddress(hv, "VssFreeSnapshotPropertiesInternal") : nullptr;
    if (!pCreate) { epr(L"ERROR: VSS is not available on this system.\n"); ExitProcess(3); }
    static bool comReady = false;
    HRESULT hr = S_OK;
    if (!comReady) {
    hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) dieHr(L"CoInitializeEx", hr);
    comReady = true;
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                         RPC_C_IMP_LEVEL_IDENTIFY, nullptr, EOAC_DYNAMIC_CLOAKING, nullptr);
    }
    hr = pCreate(&s.bc);
    if (FAILED(hr)) dieHr(L"CreateVssBackupComponents (run as Administrator, use the build matching Windows bitness)", hr);
    if (FAILED(hr = s.bc->InitializeForBackup())) dieHr(L"InitializeForBackup", hr);
    if (FAILED(hr = s.bc->SetBackupState(false, false, VSS_BT_COPY, false))) dieHr(L"SetBackupState", hr);
    IVssAsync* a = nullptr;
    if (FAILED(hr = s.bc->GatherWriterMetadata(&a))) dieHr(L"GatherWriterMetadata", hr);
    vssWait(a, L"GatherWriterMetadata");
    VSS_ID setId, snapId;
    if (FAILED(hr = s.bc->StartSnapshotSet(&setId))) dieHr(L"StartSnapshotSet", hr);
    std::wstring root = letter + L"\\";
    if (FAILED(hr = s.bc->AddToSnapshotSet((VSS_PWSZ)root.c_str(), GUID_NULL, &snapId))) dieHr(L"AddToSnapshotSet", hr);
    if (FAILED(hr = s.bc->PrepareForBackup(&a))) dieHr(L"PrepareForBackup", hr);
    vssWait(a, L"PrepareForBackup");
    pr(L"Creating VSS snapshot of %ls ...\n", letter.c_str());
    if (FAILED(hr = s.bc->DoSnapshotSet(&a))) dieHr(L"DoSnapshotSet", hr);
    vssWait(a, L"DoSnapshotSet");
    VSS_SNAPSHOT_PROP p;
    if (FAILED(hr = s.bc->GetSnapshotProperties(snapId, &p))) dieHr(L"GetSnapshotProperties", hr);
    s.device = p.m_pwszSnapshotDeviceObject;
    if (pFreeProps) pFreeProps(&p);
    else { CoTaskMemFree(p.m_pwszSnapshotDeviceObject); }
    return s;
}
static void vssFinish(Shadow& s) {
    if (!s.bc) return;
    IVssAsync* a = nullptr;
    if (SUCCEEDED(s.bc->BackupComplete(&a))) vssWait(a, L"BackupComplete");
    s.bc->Release();                     // non-persistent snapshot is deleted here
    s.bc = nullptr;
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
static const uint32_t PBKDF2_ITERS = 150000;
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

static bool isZero(const uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) if (p[i]) return false; return true; }
static std::wstring pdDir() {
    wchar_t pd[MAX_PATH] = {0};
    if (!GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH)) return L"";
    return std::wstring(pd) + L"\\SnapKit";
}
static bool readBytes(const std::wstring& path, std::vector<uint8_t>& out, size_t maxLen = 1 << 20) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    if ((uint64_t)sz.QuadPart > maxLen) { CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    bool ok = out.empty() || readAll(h, out.data(), (DWORD)out.size());
    CloseHandle(h);
    return ok;
}
static bool writeBytes(const std::wstring& path, const void* p, size_t n) {
    std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = writeAll(h, p, (DWORD)n); FlushFileBuffers(h); CloseHandle(h);
    if (ok) ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileW(tmp.c_str());
    return ok;
}
static bool loadAuthFrom(const std::wstring& path, SkAuth& a) {
    std::vector<uint8_t> b;
    if (!readBytes(path, b) || b.size() != sizeof(SkAuth)) return false;
    memcpy(&a, b.data(), sizeof(a));
    return memcmp(a.magic, AUTH_MAGIC, 8) == 0 && a.version == 1;
}
// ProgramData first (running Windows), then the copies in the stores (WinPE / Rescue USB)
static bool loadAuth(SkAuth& a) {
    std::wstring pd = pdDir();
    if (!pd.empty() && loadAuthFrom(pd + L"\\auth.dat", a)) return true;
    for (auto& d : allStores()) if (loadAuthFrom(d + L"\\auth.dat", a)) return true;
    return false;
}
static void saveAuth(const SkAuth& a) {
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
    if (!(a.flags & AF_PASSWORD) || !a.iters) return false;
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
static void chunkNonce(const SkHeader& H, uint64_t idx, uint8_t n[12]) {
    memcpy(n, H.noncePrefix, 4);
    for (int i = 0; i < 8; ++i) n[4 + i] = (uint8_t)(idx >> (8 * i));
}
static void chunkAad(const SkRecord& r, uint8_t aad[16]) {
    for (int i = 0; i < 8; ++i) aad[i] = (uint8_t)(r.index >> (8 * i));
    for (int i = 0; i < 4; ++i) { aad[8 + i] = (uint8_t)(r.flags >> (8 * i)); aad[12 + i] = (uint8_t)(r.rawSize >> (8 * i)); }
}
static const uint32_t MAX_STORED_EXTRA = 4096 + 16;
// payload = the stored bytes of one record (decrypted in place); raw gets rawSize bytes. nullptr = ok, else the error
static const wchar_t* decodeChunk(const SkHeader& H, skc::Gcm* gcm, const SkRecord& r, uint8_t* payload, uint8_t* raw) {
    if (r.flags & F_ZERO) { memset(raw, 0, r.rawSize); return nullptr; }
    uint32_t len = r.storedSize;
    if (r.flags & F_ENC) {
        if (!gcm || len < 16) return L"encrypted chunk but no key";
        len -= 16;
        uint8_t n[12], aad[16]; chunkNonce(H, r.index, n); chunkAad(r, aad);
        if (!gcm->decrypt(n, aad, 16, payload, len, payload + len)) return L"authentication failed (wrong key or damaged data)";
    }
    if (r.flags & F_COMPRESSED) {
        ULONG got = 0;
        if (pDecompress(FMT_LZNT1, raw, r.rawSize, payload, len, &got) < 0 || got != r.rawSize) return L"decompress failed";
    } else {
        if (len != r.rawSize) return L"bad stored size";
        memcpy(raw, payload, len);
    }
    if (!(r.flags & F_ENC) && pCrc(0, raw, r.rawSize) != r.crc) return L"CRC mismatch";
    return nullptr;
}

// random access to the volume inside a snapshot image (for single file / folder restore)
class ImageReader : public skntfs::Reader {
public:
    SkHeader H;
    ~ImageReader() { if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_); }
    bool open(const std::wstring& path, std::wstring& err) {
        h_ = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
        if (h_ == INVALID_HANDLE_VALUE) { err = L"cannot open the snapshot file"; return false; }
        if (!readAll(h_, &H, sizeof(H)) || memcmp(H.magic, SK_MAGIC, 8) || (H.version != SK_VERSION && H.version != SK_VERSION_ENC)) { err = L"not a SnapKit image"; return false; }
        if (!H.complete) { err = L"image is incomplete"; return false; }
        if (H.attrFlags & HF_ENCRYPTED) {
            uint8_t dk[32];
            if (!unlockImage(H, dk, err)) { g_lastErr = 20; return false; }
            gcm_.setKey(dk); SecureZeroMemory(dk, 32); enc_ = true;
        }
        pos_.assign((size_t)H.totalChunks, -1);
        uint64_t off = sizeof(H);
        for (uint64_t i = 0; i < H.storedChunks; ++i) {
            SkRecord r;
            if (!seekTo(h_, off) || !readAll(h_, &r, sizeof(r))) { err = L"truncated image"; return false; }
            if (r.index >= H.totalChunks || r.rawSize > H.chunkSize || r.storedSize > H.chunkSize + MAX_STORED_EXTRA) { err = L"corrupt record"; return false; }
            pos_[(size_t)r.index] = (int64_t)off;
            off += sizeof(r) + r.storedSize;
        }
        payload_.resize(H.chunkSize + MAX_STORED_EXTRA);
        zero_.assign(H.chunkSize, 0);
        return true;
    }
    bool read(uint64_t off, void* buf, size_t len) override {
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
        if (idx >= pos_.size()) return nullptr;
        if (pos_[(size_t)idx] < 0) return zero_.data();
        for (auto& s : cache_) if (s.idx == idx) { s.used = ++tick_; return s.data.data(); }
        Slot* victim = nullptr;
        if (cache_.size() < 16) { cache_.emplace_back(); victim = &cache_.back(); }
        else { victim = &cache_[0]; for (auto& s : cache_) if (s.used < victim->used) victim = &s; }
        victim->data.assign(H.chunkSize, 0);
        SkRecord r;
        if (!seekTo(h_, (uint64_t)pos_[(size_t)idx]) || !readAll(h_, &r, sizeof(r))) return nullptr;
        if (!(r.flags & F_ZERO) && !readAll(h_, payload_.data(), r.storedSize)) return nullptr;
        if (const wchar_t* e = decodeChunk(H, enc_ ? &gcm_ : nullptr, r, payload_.data(), victim->data.data())) {
            epr(L"ERROR: chunk %llu: %ls\n", (unsigned long long)idx, e); victim->idx = ~0ull; return nullptr;
        }
        victim->idx = idx; victim->used = ++tick_;
        return victim->data.data();
    }
    HANDLE h_ = INVALID_HANDLE_VALUE;
    skc::Gcm gcm_; bool enc_ = false;
    std::vector<int64_t> pos_;
    std::vector<Slot> cache_; uint64_t tick_ = 0;
    std::vector<uint8_t> payload_, zero_;
};

// ---------------------------------------------------------------- create
static int cmdCreate(const std::wstring& vol, const std::wstring& storeOpt, int keep, const std::wstring& desc) {
    const bool novss = g_opt.novss;
    if (isWow64() && !novss) { epr(L"ERROR: 64-bit Windows detected. Use snapkit64.exe (VSS needs matching bitness).\n"); return 5; }
    std::wstring letter = normLetter(vol);
    if (!fileExists(letter + L"\\")) { epr(L"ERROR: drive %ls not found.\n", letter.c_str()); return 4; }
    std::wstring dir = resolveStoreDir(storeOpt);
    {
        std::wstring fs = fsOf(dir);
        if (_wcsnicmp(fs.c_str(), L"FAT", 3) == 0) {
            epr(L"ERROR: the store %ls is %ls, which cannot hold files over 4 GB. Format that drive as NTFS (or exFAT).\n", dir.c_str(), fs.c_str());
            return 4;
        }
        std::wstring sv = volumeOf(dir), tv = volumeOf(letter + L"\\");
        if (!sv.empty() && _wcsicmp(sv.c_str(), tv.c_str()) == 0) {
            epr(L"ERROR: the store is on %ls itself. Keep snapshots on another drive.\n", letter.c_str());
            return 4;
        }
    }
    // encryption: --encrypt, or the store is marked encrypted (snapkit\encrypt.on)
    const bool enc = g_opt.encrypt || (!g_opt.noEncrypt && fileExists(dir + L"\\encrypt.on"));
    SkAuth auth; uint8_t mk[32] = {0};
    if (enc) {
        if (!loadAuth(auth) || !(auth.flags & AF_PASSWORD)) {
            epr(L"ERROR: encrypted snapshots need a restore password. Run 'snapkit password set' first.\n"); return 20;
        }
        if (!mkByRecovery(auth, mk)) {        // no recovery key on this PC: the password unlocks the master key
            std::wstring pw; uint8_t kek[32];
            if (!getPassword(pw, L"SnapKit restore password: ") || !checkPw(auth, pw, kek) || !skc::unwrapKey(kek, auth.mkByPw, "SKMK-PW", mk)) {
                epr(L"ERROR: cannot unlock the encryption key (recovery key missing and no correct --password).\n"); return 20;
            }
        }
    }
    pr(L"\n=== Snapshot of %ls  ->  %ls%ls%ls\n", letter.c_str(), dir.c_str(), enc ? L"  [encrypted AES-256-GCM]" : L"", novss ? L"  [no VSS, volume locked]" : L"");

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
            CloseHandle(hv); return 4;
        }
        pr(L"Volume %ls locked (no VSS).\n", letter.c_str());
    } else {
        s = vssCreate(letter);
        hv = CreateFileW(s.device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (hv == INVALID_HANDLE_VALUE) die(L"open snapshot device");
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
    uint64_t usedCount = 0;
    for (uint64_t c = 0; c < totalChunks; ++c) {
        bool u = (c == 0) || (c * CHUNK + CHUNK > dataEnd);   // boot area + tail (backup boot sector)
        uint64_t first = c * clustersPerChunk, last = std::min(first + clustersPerChunk, totalClusters);
        for (uint64_t k = first; !u && k < last; k += 8) {
            if ((k & 7) == 0 && k + 8 <= last) { if (bits[(size_t)(k >> 3)]) u = true; }
            else for (uint64_t j = k; j < std::min(k + 8, last); ++j) if (bits[(size_t)(j >> 3)] & (1 << (j & 7))) { u = true; break; }
        }
        used[(size_t)c] = u; usedCount += u;
    }
    pr(L"Volume %ls: %ls, used ~%ls in %llu chunks\n", letter.c_str(), gb(volBytes).c_str(),
            gb(usedCount * CHUNK).c_str(), (unsigned long long)usedCount);

    // retention + space: delete oldest images of this volume until it fits
    uint64_t need = usedCount * CHUNK * 7 / 10;
    auto imgs = listImages(dir);
    std::vector<ImgEntry> mine;
    size_t lockedCount = 0;
    for (auto& e : imgs) if (e.h.volumeSerial == (uint64_t)nd.VolumeSerialNumber.QuadPart) {
        if (e.h.attrFlags & HF_LOCKED) { ++lockedCount; continue; }     // locked snapshots are never rotated away
        mine.push_back(e);
    }
    if (lockedCount) pr(L"%zu locked snapshot(s) of this drive are kept.\n", lockedCount);
    auto freeOnStore = [&]() { ULARGE_INTEGER fr; return GetDiskFreeSpaceExW(dir.c_str(), &fr, nullptr, nullptr) ? fr.QuadPart : 0ull; };
    size_t delIdx = 0;
    while (delIdx < mine.size() && ((keep > 0 && (int)(mine.size() - delIdx) >= keep) || freeOnStore() < need)) {
        pr(L"Removing old snapshot %ls\n", mine[delIdx].path.c_str());
        if (!DeleteFileW(mine[delIdx].path.c_str())) epr(L"WARNING: could not remove %ls\n", mine[delIdx].path.c_str());
        ++delIdx;
    }
    if (freeOnStore() < need) epr(L"WARNING: store may be too small (%ls free, ~%ls needed).\n", gb(freeOnStore()).c_str(), gb(need).c_str());

    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t fname[96];
    swprintf(fname, 96, L"%lc_%04u%02u%02u_%02u%02u%02u.ski", letter[0], st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::wstring outPath = dir + L"\\" + fname, tmpPath = outPath + L".part";
    HANDLE ho = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (ho == INVALID_HANDLE_VALUE) die(L"create image file");

    SkHeader H; memset(&H, 0, sizeof(H));
    memcpy(H.magic, SK_MAGIC, 8); H.version = enc ? SK_VERSION_ENC : SK_VERSION; H.headerSize = sizeof(H);
    H.volumeBytes = volBytes; H.bytesPerSector = (uint32_t)bps; H.bytesPerCluster = (uint32_t)bpc;
    H.chunkSize = CHUNK; H.totalChunks = totalChunks; H.volumeSerial = (uint64_t)nd.VolumeSerialNumber.QuadPart;
    FILETIME ft; GetSystemTimeAsFileTime(&ft); H.createdFileTime = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    wcsncpy(H.sourceLetter, letter.c_str(), 7);
    { wchar_t lab[64] = {0}; GetVolumeInformationW((letter + L"\\").c_str(), lab, 64, nullptr, nullptr, nullptr, nullptr, 0); wcsncpy(H.sourceLabel, lab, 63); }
    wcsncpy(H.description, desc.c_str(), 127);
    skc::Gcm gcm;
    if (enc) {
        uint8_t dk[32];
        if (!skc::randomBytes(dk, 32) || !skc::randomBytes(H.noncePrefix, 4) || !skc::wrapKey(mk, dk, "SKDK", H.dkByMk) || !gcm.setKey(dk))
            die(L"set up encryption (CNG AES-GCM)");
        SecureZeroMemory(dk, 32); SecureZeroMemory(mk, 32);
        H.attrFlags |= HF_ENCRYPTED; H.encAlg = 1;
        memcpy(H.mkId, auth.mkId, 8);
        memcpy(H.pwSalt, auth.salt, 16); H.pwIters = auth.iters; memcpy(H.mkByPw, auth.mkByPw, 60);
        memcpy(H.rkId, auth.rkId, 8); memcpy(H.mkByRk, auth.mkByRk, 60);
    }
    if (!writeAll(ho, &H, sizeof(H))) die(L"write header");

    ULONG wsBuf = 0, wsFrag = 0;
    pWs(FMT_LZNT1, &wsBuf, &wsFrag);
    void* ws = bigAlloc(wsBuf ? wsBuf : 4096);
    uint8_t* raw = (uint8_t*)bigAlloc(CHUNK);
    uint8_t* cmp = (uint8_t*)bigAlloc(CHUNK + 4096);
    uint8_t* encBuf = (uint8_t*)bigAlloc(CHUNK + MAX_STORED_EXTRA);
    uint64_t stored = 0, bytesOut = sizeof(H), done = 0;
    DWORD t0 = GetTickCount();
    for (uint64_t c = 0; c < totalChunks; ++c) {
        if (!used[(size_t)c]) continue;
        uint64_t off = c * CHUNK;
        DWORD n = (DWORD)std::min<uint64_t>(CHUNK, volBytes - off);
        if (!seekTo(hv, off)) die(L"seek snapshot");
        {   // read in a loop; the last bytes of a shadow device can come back short at the volume end
            DWORD got = 0, total = 0;
            while (total < n && ReadFile(hv, raw + total, n - total, &got, nullptr) && got) total += got;
            if (total < n) {
                if (off + n < volBytes - 64ull * 1024 * 1024) die(L"read snapshot");   // short read in the middle = real error
                memset(raw + total, 0, n - total);                                      // tail beyond readable end: zero-fill
                epr(L"\n  note: last %lu bytes of the volume were not readable, stored as zeros\n", (unsigned long)(n - total));
            }
        }
        SkRecord r; r.index = c; r.rawSize = n; r.crc = pCrc(0, raw, n); r.flags = 0;
        ULONG outLen = 0;
        LONG stc = pCompress(FMT_LZNT1, raw, n, cmp, CHUNK + 4096, 4096, &outLen, ws);
        const void* payload = raw;
        if (stc == STATUS_BUFFER_ALL_ZEROS_ || (stc >= 0 && outLen == 0)) {
            bool allZero = true; for (DWORD i = 0; i < n; ++i) if (raw[i]) { allZero = false; break; }
            if (allZero) { r.flags = F_ZERO; r.storedSize = 0; payload = nullptr; }
            else r.storedSize = n;
        } else if (stc >= 0 && outLen < n) { r.flags = F_COMPRESSED; r.storedSize = outLen; payload = cmp; }
        else r.storedSize = n;
        if (enc && !(r.flags & F_ZERO)) {      // AES-256-GCM over the stored bytes; record header is authenticated data
            memcpy(encBuf, payload, r.storedSize);
            r.flags |= F_ENC; r.crc = 0;
            uint8_t nonce[12], aad[16]; chunkNonce(H, c, nonce); chunkAad(r, aad);
            if (!gcm.encrypt(nonce, aad, 16, encBuf, r.storedSize, encBuf + r.storedSize)) die(L"encrypt chunk");
            r.storedSize += 16; payload = encBuf;
        }
        if (!writeAll(ho, &r, sizeof(r))) die(L"write record");
        if (r.storedSize && !writeAll(ho, payload, r.storedSize)) die(L"write data (store full?)");
        bytesOut += sizeof(r) + r.storedSize; ++stored; ++done;
        if ((done & 255) == 0) {
            double sec = (GetTickCount() - t0) / 1000.0;
            pr(L"\r  %3llu%%  %ls written  (%.0f MB/s)   ", (unsigned long long)(done * 100 / usedCount),
                    gb(bytesOut).c_str(), sec > 0 ? done / sec : 0.0);
        }
    }
    H.storedChunks = stored; H.storedBytes = bytesOut; H.complete = 1;
    if (!seekTo(ho, 0) || !writeAll(ho, &H, sizeof(H))) die(L"finalize header");
    FlushFileBuffers(ho);
    CloseHandle(ho);
    if (novss) { DWORD bl = 0; DeviceIoControl(hv, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bl, nullptr); }
    CloseHandle(hv);
    if (!novss) vssFinish(s);
    VirtualFree(ws, 0, MEM_RELEASE); VirtualFree(raw, 0, MEM_RELEASE); VirtualFree(cmp, 0, MEM_RELEASE); VirtualFree(encBuf, 0, MEM_RELEASE);
    if (!MoveFileExW(tmpPath.c_str(), outPath.c_str(), MOVEFILE_REPLACE_EXISTING)) die(L"rename image");
    pr(L"\nDone: %ls  (%ls, %.1f%% of used data)\n", outPath.c_str(), gb(bytesOut).c_str(),
            usedCount ? bytesOut * 100.0 / (usedCount * (double)CHUNK) : 0.0);
    return 0;
}

// ---------------------------------------------------------------- read/verify/restore core
static std::wstring pickImage(const std::vector<std::wstring>& dirs, const std::wstring& sel) {
    if (sel.find(L'\\') != std::wstring::npos || sel.find(L'.') != std::wstring::npos) return sel;
    auto imgs = listImages(dirs);
    int n = _wtoi(sel.c_str());
    if (n < 1 || n > (int)imgs.size()) { epr(L"ERROR: no snapshot number %ls (see 'snapkit list').\n", sel.c_str()); ExitProcess(6); }
    return imgs[n - 1].path;
}
// iterate records; if hTarget != INVALID, write them
static bool processImage(const std::wstring& path, HANDLE hTarget, SkHeader* outH) {
    HANDLE hi = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hi == INVALID_HANDLE_VALUE) die(L"open image");
    SkHeader H;
    if (!readAll(hi, &H, sizeof(H)) || memcmp(H.magic, SK_MAGIC, 8) || (H.version != SK_VERSION && H.version != SK_VERSION_ENC)) { epr(L"ERROR: not a SnapKit image\n"); CloseHandle(hi); return false; }
    if (!H.complete) { epr(L"ERROR: image is incomplete\n"); CloseHandle(hi); return false; }
    if (outH) *outH = H;
    skc::Gcm gcm; bool enc = (H.attrFlags & HF_ENCRYPTED) != 0;
    if (enc) {
        uint8_t dk[32]; std::wstring why;
        if (!unlockImage(H, dk, why)) { epr(L"ERROR: %ls\n", why.c_str()); g_lastErr = 20; CloseHandle(hi); return false; }
        if (!gcm.setKey(dk)) die(L"AES-GCM key");
        SecureZeroMemory(dk, 32);
    }
    uint8_t* raw = (uint8_t*)bigAlloc(H.chunkSize);
    uint8_t* cmp = (uint8_t*)bigAlloc(H.chunkSize + MAX_STORED_EXTRA);
    bool ok = true;
    for (uint64_t i = 0; i < H.storedChunks && ok; ++i) {
        SkRecord r;
        if (!readAll(hi, &r, sizeof(r))) { epr(L"ERROR: truncated image at record %llu\n", (unsigned long long)i); ok = false; break; }
        if (r.rawSize > H.chunkSize || r.storedSize > H.chunkSize + MAX_STORED_EXTRA || r.index >= H.totalChunks) { epr(L"ERROR: corrupt record\n"); ok = false; break; }
        if (!(r.flags & F_ZERO) && !readAll(hi, cmp, r.storedSize)) { epr(L"ERROR: truncated data\n"); ok = false; break; }
        if (const wchar_t* e = decodeChunk(H, enc ? &gcm : nullptr, r, cmp, raw)) {
            epr(L"ERROR: %ls at chunk %llu\n", e, (unsigned long long)r.index); ok = false; break;
        }
        if (hTarget != INVALID_HANDLE_VALUE) {
            if (!seekTo(hTarget, r.index * H.chunkSize) || !writeAll(hTarget, raw, r.rawSize)) die(L"write to target volume");
        }
        if ((i & 255) == 0) pr(L"\r  %3llu%%   ", (unsigned long long)(i * 100 / (H.storedChunks ? H.storedChunks : 1)));
    }
    if (ok) pr(L"\r  100%%   \n");
    VirtualFree(raw, 0, MEM_RELEASE); VirtualFree(cmp, 0, MEM_RELEASE);
    CloseHandle(hi);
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
    if (int rc = requirePassword(L"restore")) return rc;
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    {   HANDLE hi = CreateFileW(img.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hi == INVALID_HANDLE_VALUE || !readAll(hi, &H, sizeof(H))) die(L"open image");
        CloseHandle(hi); }

    std::wstring target;
    if (targetOpt.empty() || _wcsicmp(targetOpt.c_str(), L"auto") == 0) {
        for (auto& v : enumVolumes()) if (_wcsicmp(v.fs.c_str(), L"NTFS") == 0 && volSerialOf(v.guidPath) == H.volumeSerial) { target = v.guidPath; break; }
        if (target.empty()) { epr(L"ERROR: original volume not found automatically. Pass --target <letter> (see 'snapkit volumes').\n"); return 7; }
    } else target = targetOpt;

    std::wstring raw = rawVolumePath(target);
    pr(L"Snapshot : %ls  (%ls, taken %ls)\nTarget   : %ls\n", img.c_str(), H.sourceLetter, fmtTime(H.createdFileTime).c_str(), raw.c_str());
    if (!yes) {
        pr(L"ALL DATA ON THE TARGET WILL BE REPLACED. Type YES to continue: ");
        wchar_t ans[16] = {0}; fgetws(ans, 16, stdin);
        if (wcsncmp(ans, L"YES", 3) != 0) { pr(L"Cancelled.\n"); return 1; }
    }
    if (!processImage(img, INVALID_HANDLE_VALUE, nullptr)) { epr(L"Image check failed, nothing was written.\n"); return g_lastErr ? g_lastErr : 8; }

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
    pr(L"Restoring ...\n");
    bool ok = processImage(img, ht, nullptr);
    FlushFileBuffers(ht);
    DeviceIoControl(ht, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
    CloseHandle(ht);
    pr(ok ? L"Restore finished. Reboot now.\n" : L"RESTORE FAILED - volume may be inconsistent; try again or pick another snapshot.\n");
    return ok ? 0 : 10;
}

// ---------------------------------------------------------------- other commands
static int cmdList(const std::wstring& storeOpt) {
    auto dirs = readStores(storeOpt);
    auto imgs = listImages(dirs);
    if (g_opt.tsv) {      // machine readable (GUI): # date drive storedBytes label locked encrypted complete path
        for (size_t i = 0; i < imgs.size(); ++i) {
            auto& h = imgs[i].h;
            pr(L"%zu\t%ls\t%ls\t%llu\t%ls\t%d\t%d\t%d\t%ls\n", i + 1, fmtTime(h.createdFileTime).c_str(), h.sourceLetter,
               (unsigned long long)h.storedBytes, h.description, (h.attrFlags & HF_LOCKED) ? 1 : 0, (h.attrFlags & HF_ENCRYPTED) ? 1 : 0,
               h.complete ? 1 : 0, imgs[i].path.c_str());
        }
        return 0;
    }
    if (imgs.empty()) { pr(L"No snapshots found (%zu store(s) checked).\n", dirs.size()); return 0; }
    pr(L" #  Date              Drive  Size        Label\n");
    for (size_t i = 0; i < imgs.size(); ++i) {
        auto& h = imgs[i].h;
        pr(L"%2zu  %ls  %-5ls  %-10ls  %ls%ls%ls%ls\n", i + 1, fmtTime(h.createdFileTime).c_str(), h.sourceLetter,
                gb(h.storedBytes).c_str(), h.description, (h.attrFlags & HF_LOCKED) ? L"  [LOCKED]" : L"",
                (h.attrFlags & HF_ENCRYPTED) ? L"  [ENCRYPTED]" : L"", h.complete ? L"" : L"  [INCOMPLETE]");
    }
    return 0;
}
static int cmdVerify(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    pr(L"Verifying %ls\n", img.c_str());
    bool ok = processImage(img, INVALID_HANDLE_VALUE, nullptr);
    pr(ok ? L"OK\n" : L"FAILED\n");
    return ok ? 0 : (g_lastErr ? g_lastErr : 8);
}
static bool imageHeader(const std::wstring& img, SkHeader& H) {
    HANDLE hi = CreateFileW(img.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hi == INVALID_HANDLE_VALUE) return false;
    bool ok = readAll(hi, &H, sizeof(H)) && memcmp(H.magic, SK_MAGIC, 8) == 0;
    CloseHandle(hi);
    return ok;
}
static int cmdDelete(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    if (imageHeader(img, H) && (H.attrFlags & HF_LOCKED)) {
        epr(L"ERROR: snapshot %ls is locked. Run 'snapkit unlock %ls' first.\n", sel.c_str(), sel.c_str()); return 21;
    }
    if (int rc = requirePassword(L"delete")) return rc;
    if (!DeleteFileW(img.c_str())) die(L"delete");
    pr(L"Deleted %ls\n", img.c_str());
    return 0;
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
    CreateDirectoryW(dir.c_str(), nullptr);
    HANDLE h = CreateFileW((dir + L"\\" + STORE_MARK).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) die(L"write store marker");
    const char txt[] = "SnapKit snapshot store. Do not delete this folder.\r\n";
    DWORD w; WriteFile(h, txt, sizeof(txt) - 1, &w, nullptr); CloseHandle(h);
    if (g_opt.encrypt) {
        const char t[] = "New snapshots in this store are encrypted (AES-256-GCM).\r\n";
        writeBytes(dir + L"\\encrypt.on", t, sizeof(t) - 1);
        pr(L"Encryption ON for new snapshots in this store.\n");
    } else if (g_opt.noEncrypt) DeleteFileW((dir + L"\\encrypt.on").c_str());
    { SkAuth au; if (loadAuth(au)) writeBytes(dir + L"\\auth.dat", &au, sizeof(au)); }   // WinPE needs the password check there too
    if (makeDefault) {
        std::wstring cp = configPath();
        std::wstring vg = volumeOf(root);                       // store by volume GUID: survives a letter change
        std::wstring target = (vg.empty() ? root : vg) + STORE_DIR;
        CreateDirectoryW(cp.substr(0, cp.find_last_of(L'\\')).c_str(), nullptr);
        HANDLE c = CreateFileW(cp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (c == INVALID_HANDLE_VALUE) die(L"write config");
        std::string a(target.begin(), target.end()); a += "\r\n";
        WriteFile(c, a.data(), (DWORD)a.size(), &w, nullptr); CloseHandle(c);
        pr(L"Default store for new snapshots: %ls\n", target.c_str());
    }
    ULARGE_INTEGER fr{}; GetDiskFreeSpaceExW(root.c_str(), &fr, nullptr, nullptr);
    pr(L"Store ready on %ls (%ls, %ls free).\n", letter.c_str(), fs.c_str(), gb(fr.QuadPart).c_str());
    return 0;
}
static int cmdStores() {
    std::wstring def = readDefaultStore();
    for (auto& d : allStores()) {
        ULARGE_INTEGER fr{}; GetDiskFreeSpaceExW(d.c_str(), &fr, nullptr, nullptr);
        pr(L"%ls  free %ls  %zu snapshot(s)%ls\n", d.c_str(), gb(fr.QuadPart).c_str(), listImages(d).size(),
                _wcsicmp(def.c_str(), d.c_str()) == 0 ? L"  [default]" : L"");
    }
    return 0;
}
static int cmdInfo(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    HANDLE hi = CreateFileW(img.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hi == INVALID_HANDLE_VALUE || !readAll(hi, &H, sizeof(H)) || memcmp(H.magic, SK_MAGIC, 8)) die(L"open image");
    CloseHandle(hi);
    // machine readable, for rescue.cmd:  for /f "tokens=1,* delims==" %a in ('snapkit info 3') do set SK_%a=%b
    pr(L"FILE=%ls\nLETTER=%ls\nSIZE_MB=%llu\nLABEL=%ls\nDATE=%ls\n", img.c_str(), H.sourceLetter,
            (unsigned long long)((H.volumeBytes + 1048575) / 1048576), H.sourceLabel, fmtTime(H.createdFileTime).c_str());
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
    pr(L"Disk  Size        Bus    Parts  Drives        Notes\n");
    for (int i = 0; i < 64; ++i) {
        DiskInfo d; if (!queryDisk(i, d)) continue;
        std::wstring notes;
        if (d.parts == 0) notes += L"EMPTY ";
        if (d.store) notes += L"HAS-SNAPSHOTS ";
        if (d.windows) notes += L"WINDOWS ";
        if (d.removable || d.bus == 7) notes += L"removable ";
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
            if (!readHidden(L"SnapKit restore password: ", pw)) return 20;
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
        if (nw.size() < 4) { epr(L"ERROR: the password needs at least 4 characters.\n"); return 1; }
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
        a.flags |= AF_PASSWORD;
        saveAuth(a);
        updateSnapshotSlots(a);
        pr(L"Restore password set. It is now needed for restore and delete (also in the boot restore menu).\n");
        return 0;
    }
    if (sub == L"clear") {
        if (!set) { pr(L"No restore password is set.\n"); return 0; }
        if (int rc = requirePassword(L"clearing the password")) return rc;
        a.flags &= ~AF_PASSWORD; memset(a.verifier, 0, 32); memset(a.mkByPw, 0, 60); memset(a.salt, 0, 16); a.iters = 0;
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
    if (!skc::randomBytes(req + 9, 8)) die(L"random");
    uint8_t h[32]; skc::sha256(req, 17, h); req[17] = h[0]; req[18] = h[1];
    std::wstring pd = pdDir(); CreateDirectoryW(pd.c_str(), nullptr);
    if (!writeBytes(pd + L"\\reset.req", req, 19)) die(L"write reset.req");
    std::string code = skc::group(skc::base32Enc(req, 19));
    pr(L"Request code: %ls\n", fromUtf8(code).c_str());
    pr(L"Send this code to Anis Ansari (anis.ansari1991@gmail.com). You will get a reset code back;\n"
       L"then run:  snapkit reset-apply <reset code> [--new <new password>]\n"
       L"Only the newest request code is valid.\n");
#if SK_RESET_PUBKEY_IS_TEST
    pr(L"NOTE: this build uses the TEST reset key (CI build).\n");
#endif
    return 0;
}
static int cmdResetApply(const std::wstring& code) {
    std::wstring pd = pdDir();
    std::vector<uint8_t> req, sig, pub;
    if (!readBytes(pd + L"\\reset.req", req) || req.size() != 19) { epr(L"ERROR: no pending reset request. Run 'snapkit reset-request' first.\n"); return 22; }
    if (!skc::base32Dec(toUtf8(code), sig) || sig.size() != 64) { epr(L"ERROR: the reset code is not valid (wrong length or characters).\n"); return 22; }
    if (!skc::hexDec(SK_RESET_PUBKEY_HEX, pub) || pub.size() != 64) { epr(L"ERROR: bad built-in reset key.\n"); return 22; }
    uint8_t h[32]; resetHash(req.data(), h);
    if (!skc::ecdsaVerify(pub.data(), h, sig.data())) { epr(L"ERROR: the reset code is not valid for this PC's request code.\n"); return 22; }
    DeleteFileW((pd + L"\\reset.req").c_str());         // single use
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
    if (setNew && nw.size() < 4) { epr(L"ERROR: the password needs at least 4 characters.\n"); return 1; }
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
    SecureZeroMemory(mk, 32);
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
static bool openSnapFs(const std::wstring& storeOpt, const std::wstring& sel, ImageReader& ir, skntfs::Volume& v) {
    std::wstring img = pickImage(readStores(storeOpt), sel), err;
    if (!ir.open(img, err)) { epr(L"ERROR: %ls\n", err.c_str()); return false; }
    std::string e8;
    if (!v.open(&ir, e8)) { epr(L"ERROR: %ls (only NTFS snapshots can be browsed)\n", fromUtf8(e8).c_str()); return false; }
    return true;
}
static int cmdFiles(const std::wstring& storeOpt, const std::wstring& sel, const std::wstring& path) {
    ImageReader ir; skntfs::Volume v;
    if (!openSnapFs(storeOpt, sel, ir, v)) return g_lastErr ? g_lastErr : 23;
    uint64_t rec; std::string err;
    if (!v.lookup(u16of(path), rec, err)) { epr(L"ERROR: %ls: %ls\n", path.c_str(), fromUtf8(err).c_str()); return 24; }
    skntfs::Entry e; v.info(rec, e);
    std::vector<skntfs::Entry> items;
    if (e.dir) items = v.children(rec);
    else { size_t p = path.find_last_of(L"\\/"); e.name = u16of(p == std::wstring::npos ? path : path.substr(p + 1)); items.push_back(e); }
    if (!g_opt.tsv) pr(L"Snapshot %ls  %ls\\%ls\n", sel.c_str(), ir.H.sourceLetter, path.c_str());
    for (auto& it : items) {
        if (g_opt.tsv) pr(L"%lc\t%llu\t%ls\n", it.dir ? L'D' : L'F', (unsigned long long)it.size, wof(it.name).c_str());
        else pr(L"  %ls  %14ls  %ls%ls\n", it.dir ? L"<DIR>" : L"     ", it.dir ? L"" : std::to_wstring(it.size).c_str(), wof(it.name).c_str(), it.reparse ? L"  [link/reparse - not extractable]" : L"");
    }
    if (!g_opt.tsv) pr(L"%zu item(s)\n", items.size());
    return 0;
}
struct ExtractStats { uint64_t files = 0, dirs = 0, bytes = 0, skipped = 0; };
static void extractNode(skntfs::Volume& v, uint64_t rec, const std::wstring& shownPath, const std::wstring& dest, ExtractStats& st) {
    skntfs::Entry e;
    if (!v.info(rec, e)) return;
    if (e.dir) {
        if (e.reparse) { epr(L"SKIPPED %ls: junction / folder link\n", shownPath.c_str()); ++st.skipped; return; }
        mkdirs(dest); ++st.dirs;
        for (auto& c : v.children(rec)) extractNode(v, c.rec, shownPath + L"\\" + wof(c.name), dest + L"\\" + wof(c.name), st);
        return;
    }
    HANDLE h = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { epr(L"SKIPPED %ls: cannot create %ls (error %lu)\n", shownPath.c_str(), dest.c_str(), GetLastError()); ++st.skipped; return; }
    std::string err; uint64_t n = 0;
    bool ok = v.readFile(rec, [&](const uint8_t* p, size_t len) { n += len; return len == 0 || writeAll(h, p, (DWORD)len); }, err);
    CloseHandle(h);
    if (!ok) { DeleteFileW(dest.c_str()); epr(L"SKIPPED %ls: %ls\n", shownPath.c_str(), fromUtf8(err).c_str()); ++st.skipped; return; }
    ++st.files; st.bytes += n;
}
static int cmdExtract(const std::wstring& storeOpt, const std::wstring& sel, const std::wstring& path, const std::wstring& dest) {
    ImageReader ir; skntfs::Volume v;
    if (!openSnapFs(storeOpt, sel, ir, v)) return g_lastErr ? g_lastErr : 23;
    uint64_t rec; std::string err;
    if (!v.lookup(u16of(path), rec, err)) { epr(L"ERROR: %ls: %ls\n", path.c_str(), fromUtf8(err).c_str()); return 24; }
    std::wstring d = dest; while (d.size() > 3 && (d.back() == L'\\' || d.back() == L'/')) d.pop_back();
    mkdirs(d);
    std::wstring name = path; while (!name.empty() && (name.back() == L'\\' || name.back() == L'/')) name.pop_back();
    size_t p = name.find_last_of(L"\\/"); if (p != std::wstring::npos) name = name.substr(p + 1);
    ExtractStats st;
    if (rec == skntfs::Volume::ROOT || name.empty()) { for (auto& c : v.children(rec)) extractNode(v, c.rec, wof(c.name), d + L"\\" + wof(c.name), st); }
    else extractNode(v, rec, path, d + L"\\" + name, st);
    pr(L"Extracted %llu file(s), %llu folder(s), %ls into %ls%ls\n", (unsigned long long)st.files, (unsigned long long)st.dirs,
       gb(st.bytes).c_str(), d.c_str(), st.skipped ? L"" : L"");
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
    pr(L"%d failure(s)\n", fails);
    return fails ? 1 : 0;
}

static void usage() {
    pr(
L"SnapKit %ls - driver-free snapshot & restore\n"
L"%ls\n\n"
L"  snapkit create  <C:> [D: ...] [--keep N] [--desc \"label\"] [--store auto|<folder>|<X:>] [--encrypt] [--novss]\n"
L"  snapkit list    [--store ...] [--tsv]\n"
L"  snapkit verify  <#|file> [--store ...]\n"
L"  snapkit restore <#|file> [--target auto|<letter>] [--yes] [--store ...]\n"
L"  snapkit delete  <#|file> [--store ...]\n"
L"  snapkit label   <#> \"text\"        snapkit lock <#>        snapkit unlock <#>\n"
L"  snapkit files   <#> [path]         list a folder inside a snapshot\n"
L"  snapkit extract <#> <path> <dest>  restore one file or folder without a full restore\n"
L"  snapkit password set|clear|check|status [--password <current>] [--new <new>]\n"
L"  snapkit reset-request              forgotten password: get a request code for Anis Ansari\n"
L"  snapkit reset-apply <code> [--new <password>]\n"
L"  snapkit store-init <X:> [--default] [--encrypt]   use a second HDD / USB HDD / pendrive (NTFS) as a store\n"
L"  snapkit store-encrypt on|off [--store ...]\n"
L"  snapkit stores | volumes | disks | info <#> | restore-at-boot | selftest | about\n\n"
L"Without --store, snapshots are listed from every store on the PC (hidden SNAPSTORE + marked drives).\n"
L"A restore password (if set) is needed for restore and delete: --password, SK_PASSWORD, or typed.\n"
L"Run as Administrator. Restore of the Windows drive is done from the boot menu or the Rescue USB.\n", SK_VER, SK_CREDIT);
}

int wmain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   // no "insert a disk" popups for empty card readers
    if (!loadNtdll()) { epr(L"ERROR: ntdll functions missing\n"); return 1; }
    if (argc < 2) { usage(); return 1; }
    std::wstring cmd = argv[1], pos, store, target, desc;
    std::vector<std::wstring> poss;
    int keep = 0; bool yes = false, isDefault = false, usb = false, fixedOk = false; uint64_t need = 0;
    for (int i = 2; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--store" && i + 1 < argc) store = argv[++i];
        else if (a == L"--target" && i + 1 < argc) target = argv[++i];
        else if (a == L"--desc" && i + 1 < argc) desc = argv[++i];
        else if (a == L"--keep" && i + 1 < argc) keep = _wtoi(argv[++i]);
        else if (a == L"--need" && i + 1 < argc) need = (uint64_t)_wtoi64(argv[++i]);
        else if (a == L"--password" && i + 1 < argc) { g_opt.password = decodePwText(argv[++i]); g_opt.havePassword = true; }
        else if (a == L"--new" && i + 1 < argc) { g_opt.newPassword = decodePwText(argv[++i]); g_opt.haveNew = true; }
        else if (a == L"--no-recovery") g_opt.noRecovery = true;
        else if (a == L"--tsv") g_opt.tsv = true;
        else if (a == L"--encrypt") g_opt.encrypt = true;
        else if (a == L"--no-encrypt") g_opt.noEncrypt = true;
        else if (a == L"--novss") g_opt.novss = true;
        else if (a == L"--yes") yes = true;
        else if (a == L"--default") isDefault = true;
        else if (a == L"--usb") usb = true;
        else if (a == L"--fixed-ok") fixedOk = true;
        else if (cmd == L"create") {   // "C: D:" or "C:,D:"
            size_t st = 0;
            while (st <= a.size()) { size_t e = a.find(L',', st); if (e == std::wstring::npos) e = a.size(); if (e > st) poss.push_back(a.substr(st, e - st)); st = e + 1; }
        } else poss.push_back(a);
    }
    if (!poss.empty()) pos = poss[0];
    auto arg = [&](size_t i) { return i < poss.size() ? poss[i] : std::wstring(); };
    if (cmd == L"create")  {
        if (poss.empty()) { usage(); return 1; }
        int worst = 0, fails = 0;
        for (auto& v : poss) { int rc = cmdCreate(v, store, keep, desc); if (rc) { ++fails; worst = rc; } }
        if (poss.size() > 1) pr(L"\n%zu drive(s): %zu ok, %d failed.\n", poss.size(), poss.size() - fails, fails);
        return worst;
    }
    if (cmd == L"list")    return cmdList(store);
    if (cmd == L"verify")  { if (pos.empty()) { usage(); return 1; } return cmdVerify(store, pos); }
    if (cmd == L"restore") { if (pos.empty()) { usage(); return 1; } return cmdRestore(store, pos, target, yes); }
    if (cmd == L"delete")  { if (pos.empty()) { usage(); return 1; } return cmdDelete(store, pos); }
    if (cmd == L"info")    { if (pos.empty()) { usage(); return 1; } return cmdInfo(store, pos); }
    if (cmd == L"label")   { if (poss.size() < 2) { usage(); return 1; } return cmdLabel(store, pos, arg(1)); }
    if (cmd == L"lock" || cmd == L"unlock") { if (pos.empty()) { usage(); return 1; } return cmdLock(store, pos, cmd == L"lock"); }
    if (cmd == L"files")   { if (pos.empty()) { usage(); return 1; } return cmdFiles(store, pos, arg(1)); }
    if (cmd == L"extract") { if (poss.size() < 3) { usage(); return 1; } return cmdExtract(store, pos, arg(1), arg(2)); }
    if (cmd == L"password") return cmdPassword(pos);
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
    if (cmd == L"about" || cmd == L"--version") { pr(L"SnapKit %ls\n%ls\n", SK_VER, SK_CREDIT); return 0; }
    usage();
    return 1;
}
