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

static const char*    SK_MAGIC   = "SNAPKIT1";
static const uint32_t SK_VERSION = 1;
static const uint32_t CHUNK      = 1u << 20;        // 1 MiB per chunk
static const wchar_t* STORE_LABEL = L"SNAPSTORE";
static const wchar_t* STORE_DIR   = L"snapkit";
static const wchar_t* STORE_MARK  = L"snapkit.store";   // marker file: any volume with <root>\snapkit\snapkit.store is a store
static const wchar_t* SK_VER      = L"0.4";
static const wchar_t* SK_CREDIT   = L"Developed by Anis Ansari  -  anis.ansari1991@gmail.com";

enum : uint32_t { F_COMPRESSED = 1, F_ZERO = 2 };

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
    wchar_t  description[128];
    uint8_t  pad[4096 - 8 - 4*2 - 4*4 - 8*6 - 4 - 2*(8+64+128)];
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

// ---------------------------------------------------------------- small utils
static void die(const wchar_t* what, DWORD err = GetLastError()) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    fwprintf(stderr, L"ERROR: %ls (code %lu) %ls\n", what, err, msg ? msg : L"");
    if (msg) LocalFree(msg);
    ExitProcess(2);
}
static void dieHr(const wchar_t* what, HRESULT hr) {
    fwprintf(stderr, L"ERROR: %ls (HRESULT 0x%08lX)\n", what, (unsigned long)hr);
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
        if (root.empty()) { fwprintf(stderr, L"ERROR: no snapshot store found. Run SnapKitSetup, 'snapkit store-init <X:>', or pass --store <folder>.\n"); ExitProcess(4); }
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
        if (st.empty()) { fwprintf(stderr, L"ERROR: no snapshot store found (no SNAPSTORE partition and no drive with a SnapKit store). Connect the USB/second disk that holds the snapshots.\n"); ExitProcess(4); }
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
    if (!pCreate) { fwprintf(stderr, L"ERROR: VSS is not available on this system.\n"); ExitProcess(3); }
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
    wprintf(L"Creating VSS snapshot of %ls ...\n", letter.c_str());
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

// ---------------------------------------------------------------- create
static int cmdCreate(const std::wstring& vol, const std::wstring& storeOpt, int keep, const std::wstring& desc) {
    if (isWow64()) { fwprintf(stderr, L"ERROR: 64-bit Windows detected. Use snapkit64.exe (VSS needs matching bitness).\n"); return 5; }
    std::wstring letter = normLetter(vol);
    if (!fileExists(letter + L"\\")) { fwprintf(stderr, L"ERROR: drive %ls not found.\n", letter.c_str()); return 4; }
    std::wstring dir = resolveStoreDir(storeOpt);
    {
        std::wstring fs = fsOf(dir);
        if (_wcsnicmp(fs.c_str(), L"FAT", 3) == 0) {
            fwprintf(stderr, L"ERROR: the store %ls is %ls, which cannot hold files over 4 GB. Format that drive as NTFS (or exFAT).\n", dir.c_str(), fs.c_str());
            return 4;
        }
        std::wstring sv = volumeOf(dir), tv = volumeOf(letter + L"\\");
        if (!sv.empty() && _wcsicmp(sv.c_str(), tv.c_str()) == 0) {
            fwprintf(stderr, L"ERROR: the store is on %ls itself. Keep snapshots on another drive.\n", letter.c_str());
            return 4;
        }
    }
    wprintf(L"\n=== Snapshot of %ls  ->  %ls\n", letter.c_str(), dir.c_str());

    Shadow s = vssCreate(letter);
    HANDLE hv = CreateFileW(s.device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hv == INVALID_HANDLE_VALUE) die(L"open snapshot device");
    { DWORD b0 = 0; DeviceIoControl(hv, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &b0, nullptr); }

    NTFS_VOLUME_DATA_BUFFER nd = ntfsData(hv);
    uint64_t bps = nd.BytesPerSector, bpc = nd.BytesPerCluster;
    uint64_t totalClusters = (uint64_t)nd.TotalClusters.QuadPart;
    uint64_t volBytes = (uint64_t)nd.NumberSectors.QuadPart * bps + bps;  // + backup boot sector
    GET_LENGTH_INFORMATION gli; DWORD br = 0;
    if (DeviceIoControl(hv, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gli, sizeof(gli), &br, nullptr))
        volBytes = (uint64_t)gli.Length.QuadPart;
    std::vector<uint8_t> bits = volumeBitmap(hv, totalClusters);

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
    wprintf(L"Volume %ls: %ls, used ~%ls in %llu chunks\n", letter.c_str(), gb(volBytes).c_str(),
            gb(usedCount * CHUNK).c_str(), (unsigned long long)usedCount);

    // retention + space: delete oldest images of this volume until it fits
    uint64_t need = usedCount * CHUNK * 7 / 10;
    auto imgs = listImages(dir);
    std::vector<ImgEntry> mine;
    for (auto& e : imgs) if (e.h.volumeSerial == (uint64_t)nd.VolumeSerialNumber.QuadPart) mine.push_back(e);
    auto freeOnStore = [&]() { ULARGE_INTEGER fr; return GetDiskFreeSpaceExW(dir.c_str(), &fr, nullptr, nullptr) ? fr.QuadPart : 0ull; };
    size_t delIdx = 0;
    while (delIdx < mine.size() && ((keep > 0 && (int)(mine.size() - delIdx) >= keep) || freeOnStore() < need)) {
        wprintf(L"Removing old snapshot %ls\n", mine[delIdx].path.c_str());
        DeleteFileW(mine[delIdx].path.c_str());
        ++delIdx;
    }
    if (freeOnStore() < need) fwprintf(stderr, L"WARNING: store may be too small (%ls free, ~%ls needed).\n", gb(freeOnStore()).c_str(), gb(need).c_str());

    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t fname[96];
    swprintf(fname, 96, L"%lc_%04u%02u%02u_%02u%02u%02u.ski", letter[0], st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::wstring outPath = dir + L"\\" + fname, tmpPath = outPath + L".part";
    HANDLE ho = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (ho == INVALID_HANDLE_VALUE) die(L"create image file");

    SkHeader H; memset(&H, 0, sizeof(H));
    memcpy(H.magic, SK_MAGIC, 8); H.version = SK_VERSION; H.headerSize = sizeof(H);
    H.volumeBytes = volBytes; H.bytesPerSector = (uint32_t)bps; H.bytesPerCluster = (uint32_t)bpc;
    H.chunkSize = CHUNK; H.totalChunks = totalChunks; H.volumeSerial = (uint64_t)nd.VolumeSerialNumber.QuadPart;
    FILETIME ft; GetSystemTimeAsFileTime(&ft); H.createdFileTime = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    wcsncpy(H.sourceLetter, letter.c_str(), 7);
    { wchar_t lab[64] = {0}; GetVolumeInformationW((letter + L"\\").c_str(), lab, 64, nullptr, nullptr, nullptr, nullptr, 0); wcsncpy(H.sourceLabel, lab, 63); }
    wcsncpy(H.description, desc.c_str(), 127);
    if (!writeAll(ho, &H, sizeof(H))) die(L"write header");

    ULONG wsBuf = 0, wsFrag = 0;
    pWs(FMT_LZNT1, &wsBuf, &wsFrag);
    void* ws = bigAlloc(wsBuf ? wsBuf : 4096);
    uint8_t* raw = (uint8_t*)bigAlloc(CHUNK);
    uint8_t* cmp = (uint8_t*)bigAlloc(CHUNK + 4096);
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
                fwprintf(stderr, L"\n  note: last %lu bytes of the volume were not readable, stored as zeros\n", (unsigned long)(n - total));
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
        if (!writeAll(ho, &r, sizeof(r))) die(L"write record");
        if (r.storedSize && !writeAll(ho, payload, r.storedSize)) die(L"write data (store full?)");
        bytesOut += sizeof(r) + r.storedSize; ++stored; ++done;
        if ((done & 255) == 0) {
            double sec = (GetTickCount() - t0) / 1000.0;
            wprintf(L"\r  %3llu%%  %ls written  (%.0f MB/s)   ", (unsigned long long)(done * 100 / usedCount),
                    gb(bytesOut).c_str(), sec > 0 ? done / sec : 0.0);
        }
    }
    H.storedChunks = stored; H.storedBytes = bytesOut; H.complete = 1;
    if (!seekTo(ho, 0) || !writeAll(ho, &H, sizeof(H))) die(L"finalize header");
    FlushFileBuffers(ho);
    CloseHandle(ho); CloseHandle(hv);
    vssFinish(s);
    if (!MoveFileExW(tmpPath.c_str(), outPath.c_str(), MOVEFILE_REPLACE_EXISTING)) die(L"rename image");
    wprintf(L"\nDone: %ls  (%ls, %.1f%% of used data)\n", outPath.c_str(), gb(bytesOut).c_str(),
            usedCount ? bytesOut * 100.0 / (usedCount * (double)CHUNK) : 0.0);
    return 0;
}

// ---------------------------------------------------------------- read/verify/restore core
static std::wstring pickImage(const std::vector<std::wstring>& dirs, const std::wstring& sel) {
    if (sel.find(L'\\') != std::wstring::npos || sel.find(L'.') != std::wstring::npos) return sel;
    auto imgs = listImages(dirs);
    int n = _wtoi(sel.c_str());
    if (n < 1 || n > (int)imgs.size()) { fwprintf(stderr, L"ERROR: no snapshot number %ls (see 'snapkit list').\n", sel.c_str()); ExitProcess(6); }
    return imgs[n - 1].path;
}
// iterate records; if hTarget != INVALID, write them
static bool processImage(const std::wstring& path, HANDLE hTarget, SkHeader* outH) {
    HANDLE hi = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hi == INVALID_HANDLE_VALUE) die(L"open image");
    SkHeader H;
    if (!readAll(hi, &H, sizeof(H)) || memcmp(H.magic, SK_MAGIC, 8) || H.version != SK_VERSION) { fwprintf(stderr, L"ERROR: not a SnapKit image\n"); return false; }
    if (!H.complete) { fwprintf(stderr, L"ERROR: image is incomplete\n"); return false; }
    if (outH) *outH = H;
    uint8_t* raw = (uint8_t*)bigAlloc(H.chunkSize);
    uint8_t* cmp = (uint8_t*)bigAlloc(H.chunkSize + 4096);
    for (uint64_t i = 0; i < H.storedChunks; ++i) {
        SkRecord r;
        if (!readAll(hi, &r, sizeof(r))) { fwprintf(stderr, L"ERROR: truncated image at record %llu\n", (unsigned long long)i); return false; }
        if (r.rawSize > H.chunkSize || r.storedSize > H.chunkSize + 4096 || r.index >= H.totalChunks) { fwprintf(stderr, L"ERROR: corrupt record\n"); return false; }
        if (r.flags & F_ZERO) memset(raw, 0, r.rawSize);
        else if (r.flags & F_COMPRESSED) {
            if (!readAll(hi, cmp, r.storedSize)) { fwprintf(stderr, L"ERROR: truncated data\n"); return false; }
            ULONG got = 0;
            if (pDecompress(FMT_LZNT1, raw, r.rawSize, cmp, r.storedSize, &got) < 0 || got != r.rawSize) { fwprintf(stderr, L"ERROR: decompress failed at chunk %llu\n", (unsigned long long)r.index); return false; }
        } else if (!readAll(hi, raw, r.storedSize)) { fwprintf(stderr, L"ERROR: truncated data\n"); return false; }
        if (pCrc(0, raw, r.rawSize) != r.crc) { fwprintf(stderr, L"ERROR: CRC mismatch at chunk %llu\n", (unsigned long long)r.index); return false; }
        if (hTarget != INVALID_HANDLE_VALUE) {
            if (!seekTo(hTarget, r.index * H.chunkSize) || !writeAll(hTarget, raw, r.rawSize)) die(L"write to target volume");
        }
        if ((i & 255) == 0) wprintf(L"\r  %3llu%%   ", (unsigned long long)(i * 100 / (H.storedChunks ? H.storedChunks : 1)));
    }
    wprintf(L"\r  100%%   \n");
    CloseHandle(hi);
    return true;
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
    std::wstring img = pickImage(readStores(storeOpt), sel);
    SkHeader H;
    {   HANDLE hi = CreateFileW(img.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hi == INVALID_HANDLE_VALUE || !readAll(hi, &H, sizeof(H))) die(L"open image");
        CloseHandle(hi); }

    std::wstring target;
    if (targetOpt.empty() || _wcsicmp(targetOpt.c_str(), L"auto") == 0) {
        for (auto& v : enumVolumes()) if (_wcsicmp(v.fs.c_str(), L"NTFS") == 0 && volSerialOf(v.guidPath) == H.volumeSerial) { target = v.guidPath; break; }
        if (target.empty()) { fwprintf(stderr, L"ERROR: original volume not found automatically. Pass --target <letter> (see 'snapkit volumes').\n"); return 7; }
    } else target = targetOpt;

    std::wstring raw = rawVolumePath(target);
    wprintf(L"Snapshot : %ls  (%ls, taken %ls)\nTarget   : %ls\n", img.c_str(), H.sourceLetter, fmtTime(H.createdFileTime).c_str(), raw.c_str());
    if (!yes) {
        wprintf(L"ALL DATA ON THE TARGET WILL BE REPLACED. Type YES to continue: ");
        wchar_t ans[16] = {0}; fgetws(ans, 16, stdin);
        if (wcsncmp(ans, L"YES", 3) != 0) { wprintf(L"Cancelled.\n"); return 1; }
    }
    if (!processImage(img, INVALID_HANDLE_VALUE, nullptr)) { fwprintf(stderr, L"Image check failed, nothing was written.\n"); return 8; }

    HANDLE ht = CreateFileW(raw.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (ht == INVALID_HANDLE_VALUE) die(L"open target volume");
    GET_LENGTH_INFORMATION gli; DWORD br = 0;
    if (DeviceIoControl(ht, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gli, sizeof(gli), &br, nullptr) && (uint64_t)gli.Length.QuadPart < H.volumeBytes) {
        fwprintf(stderr, L"ERROR: target is smaller than the snapshot (%ls < %ls).\n", gb(gli.Length.QuadPart).c_str(), gb(H.volumeBytes).c_str()); return 9;
    }
    if (!DeviceIoControl(ht, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr))
        die(L"cannot lock target volume (it is in use - restore C: from the boot menu, not from running Windows)");
    DeviceIoControl(ht, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
    DeviceIoControl(ht, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &br, nullptr);
    wprintf(L"Restoring ...\n");
    bool ok = processImage(img, ht, nullptr);
    FlushFileBuffers(ht);
    DeviceIoControl(ht, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
    CloseHandle(ht);
    wprintf(ok ? L"Restore finished. Reboot now.\n" : L"RESTORE FAILED - volume may be inconsistent; try again or pick another snapshot.\n");
    return ok ? 0 : 10;
}

// ---------------------------------------------------------------- other commands
static int cmdList(const std::wstring& storeOpt) {
    auto dirs = readStores(storeOpt);
    auto imgs = listImages(dirs);
    if (imgs.empty()) { wprintf(L"No snapshots found (%zu store(s) checked).\n", dirs.size()); return 0; }
    wprintf(L" #  Date              Drive  Size        Description\n");
    for (size_t i = 0; i < imgs.size(); ++i) {
        auto& h = imgs[i].h;
        wprintf(L"%2zu  %ls  %-5ls  %-10ls  %ls%ls\n", i + 1, fmtTime(h.createdFileTime).c_str(), h.sourceLetter,
                gb(h.storedBytes).c_str(), h.description, h.complete ? L"" : L"  [INCOMPLETE]");
    }
    return 0;
}
static int cmdVerify(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    wprintf(L"Verifying %ls\n", img.c_str());
    bool ok = processImage(img, INVALID_HANDLE_VALUE, nullptr);
    wprintf(ok ? L"OK\n" : L"FAILED\n");
    return ok ? 0 : 8;
}
static int cmdDelete(const std::wstring& storeOpt, const std::wstring& sel) {
    std::wstring img = pickImage(readStores(storeOpt), sel);
    if (!DeleteFileW(img.c_str())) die(L"delete");
    wprintf(L"Deleted %ls\n", img.c_str());
    return 0;
}
static int cmdVolumes() {
    wprintf(L"Letter  Label            FS     Size        Free        Volume\n");
    for (auto& v : enumVolumes())
        wprintf(L"%-6ls  %-15ls  %-5ls  %-10ls  %-10ls  %ls\n", v.letter.empty() ? L"-" : v.letter.c_str(), v.label.c_str(),
                v.fs.c_str(), gb(v.size).c_str(), gb(v.freeBytes).c_str(), v.guidPath.c_str());
    return 0;
}

// ---------------------------------------------------------------- stores, disks, rescue helpers
static int cmdStoreInit(const std::wstring& vol, bool makeDefault) {
    std::wstring letter = normLetter(vol), root = letter + L"\\";
    if (!fileExists(root)) { fwprintf(stderr, L"ERROR: drive %ls not found.\n", letter.c_str()); return 4; }
    std::wstring fs = fsOf(root);
    if (_wcsnicmp(fs.c_str(), L"FAT", 3) == 0 || fs.empty()) {
        fwprintf(stderr, L"ERROR: %ls is %ls. Snapshot files are bigger than 4 GB, so format it as NTFS (or exFAT) first.\n", letter.c_str(), fs.empty() ? L"unformatted" : fs.c_str());
        return 4;
    }
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    if (towupper(win[0]) == letter[0]) { fwprintf(stderr, L"ERROR: %ls is the Windows drive. Use another drive for snapshots.\n", letter.c_str()); return 4; }
    std::wstring dir = root + STORE_DIR;
    CreateDirectoryW(dir.c_str(), nullptr);
    HANDLE h = CreateFileW((dir + L"\\" + STORE_MARK).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) die(L"write store marker");
    const char txt[] = "SnapKit snapshot store. Do not delete this folder.\r\n";
    DWORD w; WriteFile(h, txt, sizeof(txt) - 1, &w, nullptr); CloseHandle(h);
    if (makeDefault) {
        std::wstring cp = configPath();
        std::wstring vg = volumeOf(root);                       // store by volume GUID: survives a letter change
        std::wstring target = (vg.empty() ? root : vg) + STORE_DIR;
        CreateDirectoryW(cp.substr(0, cp.find_last_of(L'\\')).c_str(), nullptr);
        HANDLE c = CreateFileW(cp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (c == INVALID_HANDLE_VALUE) die(L"write config");
        std::string a(target.begin(), target.end()); a += "\r\n";
        WriteFile(c, a.data(), (DWORD)a.size(), &w, nullptr); CloseHandle(c);
        wprintf(L"Default store for new snapshots: %ls\n", target.c_str());
    }
    ULARGE_INTEGER fr{}; GetDiskFreeSpaceExW(root.c_str(), &fr, nullptr, nullptr);
    wprintf(L"Store ready on %ls (%ls, %ls free).\n", letter.c_str(), fs.c_str(), gb(fr.QuadPart).c_str());
    return 0;
}
static int cmdStores() {
    std::wstring def = readDefaultStore();
    for (auto& d : allStores()) {
        ULARGE_INTEGER fr{}; GetDiskFreeSpaceExW(d.c_str(), &fr, nullptr, nullptr);
        wprintf(L"%ls  free %ls  %zu snapshot(s)%ls\n", d.c_str(), gb(fr.QuadPart).c_str(), listImages(d).size(),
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
    wprintf(L"FILE=%ls\nLETTER=%ls\nSIZE_MB=%llu\nLABEL=%ls\nDATE=%ls\n", img.c_str(), H.sourceLetter,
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
    wprintf(L"Disk  Size        Bus    Parts  Drives        Notes\n");
    for (int i = 0; i < 64; ++i) {
        DiskInfo d; if (!queryDisk(i, d)) continue;
        std::wstring notes;
        if (d.parts == 0) notes += L"EMPTY ";
        if (d.store) notes += L"HAS-SNAPSHOTS ";
        if (d.windows) notes += L"WINDOWS ";
        if (d.removable || d.bus == 7) notes += L"removable ";
        wprintf(L"%-4d  %-10ls  %-5ls  %-5d  %-12ls  %ls %ls\n", d.num, gb(d.size).c_str(), busName(d.bus), d.parts,
                d.letters.empty() ? L"-" : d.letters.c_str(), notes.c_str(), d.model.c_str());
    }
    return 0;
}
// safety gate used by rescue.cmd / make-rescue-usb.cmd before a disk is wiped
//   exit 0 ok, 11 disk holds snapshots, 12 too small, 13 not found, 14 holds Windows, 15 not removable (--usb without --fixed-ok)
static int cmdCheckDisk(int num, uint64_t needMB, bool usb, bool fixedOk) {
    DiskInfo d;
    if (num < 0 || !queryDisk(num, d)) { fwprintf(stderr, L"ERROR: disk %d not found.\n", num); return 13; }
    if (d.windows) { fwprintf(stderr, L"ERROR: disk %d holds the running Windows. Choose another disk.\n", num); return 14; }
    if (d.store)   { fwprintf(stderr, L"ERROR: disk %d holds your snapshots. Choose another disk.\n", num); return 11; }
    if (needMB && d.size / 1048576 < needMB) { fwprintf(stderr, L"ERROR: disk %d is too small (%ls, needs %llu MB).\n", num, gb(d.size).c_str(), (unsigned long long)needMB); return 12; }
    if (usb && !fixedOk && !(d.removable || d.bus == 7)) { fwprintf(stderr, L"ERROR: disk %d is not a USB/removable disk.\n", num); return 15; }
    wprintf(L"Disk %d OK: %ls %ls %ls\n", num, gb(d.size).c_str(), busName(d.bus), d.model.c_str());
    wprintf(L"SIZE_MB=%llu\n", (unsigned long long)(d.size / 1048576));
    return 0;
}
// copy the restore system (boot.wim + boot.sdi) from the SNAPSTORE partition to a folder (used to make a Rescue USB)
static int cmdCopyBoot(const std::wstring& dest) {
    std::wstring sr = findStoreRoot();
    if (sr.empty()) { fwprintf(stderr, L"ERROR: SNAPSTORE partition not found - install SnapKit first.\n"); return 4; }
    CreateDirectoryW((dest + L"\\sources").c_str(), nullptr);
    CreateDirectoryW((dest + L"\\boot").c_str(), nullptr);
    wprintf(L"Copying restore system (boot.wim) ...\n");
    if (!CopyFileW((sr + L"sources\\boot.wim").c_str(), (dest + L"\\sources\\boot.wim").c_str(), FALSE)) die(L"copy boot.wim");
    if (!CopyFileW((sr + L"boot\\boot.sdi").c_str(), (dest + L"\\boot\\boot.sdi").c_str(), FALSE)) die(L"copy boot.sdi");
    wprintf(L"Done.\n");
    return 0;
}

static void usage() {
    wprintf(
L"SnapKit %ls - driver-free snapshot & restore\n"
L"%ls\n\n"
L"  snapkit create  <C:> [D: ...] [--keep N] [--desc \"text\"] [--store auto|<folder>|<X:>]\n"
L"  snapkit list    [--store ...]\n"
L"  snapkit verify  <#|file> [--store ...]\n"
L"  snapkit restore <#|file> [--target auto|<letter>] [--yes] [--store ...]\n"
L"  snapkit delete  <#|file> [--store ...]\n"
L"  snapkit store-init <X:> [--default]   use a second HDD / USB HDD / pendrive (NTFS) as a store\n"
L"  snapkit stores | volumes | disks | info <#> | about\n\n"
L"Without --store, snapshots are listed from every store on the PC (hidden SNAPSTORE + marked drives).\n"
L"Run as Administrator. Restore of the Windows drive is done from the boot menu or the Rescue USB.\n", SK_VER, SK_CREDIT);
}

int wmain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   // no "insert a disk" popups for empty card readers
    if (!loadNtdll()) { fwprintf(stderr, L"ERROR: ntdll functions missing\n"); return 1; }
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
        else if (a == L"--yes") yes = true;
        else if (a == L"--default") isDefault = true;
        else if (a == L"--usb") usb = true;
        else if (a == L"--fixed-ok") fixedOk = true;
        else {   // "C: D:" or "C:,D:"
            size_t st = 0;
            while (st <= a.size()) { size_t e = a.find(L',', st); if (e == std::wstring::npos) e = a.size(); if (e > st) poss.push_back(a.substr(st, e - st)); st = e + 1; }
        }
    }
    if (!poss.empty()) pos = poss[0];
    if (cmd == L"create")  {
        if (poss.empty()) { usage(); return 1; }
        int worst = 0, fails = 0;
        for (auto& v : poss) { int rc = cmdCreate(v, store, keep, desc); if (rc) { ++fails; worst = rc; } }
        if (poss.size() > 1) wprintf(L"\n%zu drive(s): %zu ok, %d failed.\n", poss.size(), poss.size() - fails, fails);
        return worst;
    }
    if (cmd == L"list")    return cmdList(store);
    if (cmd == L"verify")  { if (pos.empty()) { usage(); return 1; } return cmdVerify(store, pos); }
    if (cmd == L"restore") { if (pos.empty()) { usage(); return 1; } return cmdRestore(store, pos, target, yes); }
    if (cmd == L"delete")  { if (pos.empty()) { usage(); return 1; } return cmdDelete(store, pos); }
    if (cmd == L"info")    { if (pos.empty()) { usage(); return 1; } return cmdInfo(store, pos); }
    if (cmd == L"store-init") { if (pos.empty()) { usage(); return 1; } return cmdStoreInit(pos, isDefault); }
    if (cmd == L"stores")  return cmdStores();
    if (cmd == L"volumes") return cmdVolumes();
    if (cmd == L"disks")   return cmdDisks();
    if (cmd == L"diskof")  { if (pos.empty()) { usage(); return 1; } int n = diskNumberOf(pos); wprintf(L"%d\n", n); return n < 0 ? 13 : 0; }
    if (cmd == L"checkdisk") { if (pos.empty()) { usage(); return 1; } return cmdCheckDisk(_wtoi(pos.c_str()), need, usb, fixedOk); }
    if (cmd == L"copy-boot") { if (pos.empty()) { usage(); return 1; } return cmdCopyBoot(pos); }
    if (cmd == L"about" || cmd == L"--version") { wprintf(L"SnapKit %ls\n%ls\n", SK_VER, SK_CREDIT); return 0; }
    usage();
    return 1;
}
