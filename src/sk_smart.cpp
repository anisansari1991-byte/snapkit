// SnapKit Disk Health Guard - SMART. Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch.
#include "sk_smart.h"
#include <cstring>
#include <cstdio>
#include <cstdarg>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace sksmart {

static std::string fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
static std::string fmt(const char* f, ...) {
    char b[512]; va_list ap; va_start(ap, f); vsnprintf(b, sizeof(b), f, ap); va_end(ap); return b;
}

const char* attrName(uint8_t id) {
    switch (id) {
    case 1: return "Read error rate";           case 3: return "Spin-up time";
    case 4: return "Start/stop count";          case 5: return "Reallocated sectors";
    case 7: return "Seek error rate";           case 9: return "Power-on hours";
    case 10: return "Spin retry count";         case 12: return "Power cycle count";
    case 177: return "Wear levelling count";    case 184: return "End-to-end error";
    case 187: return "Reported uncorrectable";  case 188: return "Command timeout";
    case 190: return "Airflow temperature";     case 194: return "Temperature";
    case 196: return "Reallocation events";     case 197: return "Pending sectors";
    case 198: return "Offline uncorrectable";   case 199: return "UDMA CRC errors (cable)";
    case 231: return "SSD life left";           case 233: return "Media wearout indicator";
    case 241: return "Total LBAs written";      case 242: return "Total LBAs read";
    default: return "Vendor attribute";
    }
}
const char* statusName(int s) {
    switch (s) { case OK: return "OK"; case WARNING: return "WARNING"; case FAILING: return "FAILING"; default: return "UNKNOWN"; }
}

std::vector<Attr> parseAta(const uint8_t* data, const uint8_t* thr) {
    std::vector<Attr> out;
    if (!data) return out;
    for (int i = 0; i < 30; ++i) {
        const uint8_t* e = data + 2 + i * 12;
        if (!e[0]) continue;
        Attr a; a.id = e[0]; a.value = e[3]; a.worst = e[4];
        for (int k = 0; k < 6; ++k) a.raw |= (uint64_t)e[5 + k] << (8 * k);
        a.flags = (uint16_t)(e[1] | e[2] << 8);
        if (thr) for (int j = 0; j < 30; ++j) { const uint8_t* t = thr + 2 + j * 12; if (t[0] == a.id) { a.thresh = t[1]; break; } }
        out.push_back(a);
    }
    return out;
}

int judgeAta(const std::vector<Attr>& as, bool predictFail, std::vector<Finding>& out, int* tempC, uint64_t* poh) {
    int st = OK;
    auto add = [&](int lvl, const std::string& t) { out.push_back({lvl, t}); if (lvl > st) st = lvl; };
    if (predictFail) add(FAILING, "the drive itself predicts a failure (SMART status: threshold exceeded)");
    for (auto& a : as) {
        uint32_t r32 = (uint32_t)(a.raw & 0xFFFFFFFFu);
        if (a.thresh && a.thresh < 0xFE && a.value && a.value <= a.thresh)
            add((a.flags & 1) ? FAILING : WARNING, fmt("attribute %u (%s) is at or below its threshold (value %u, threshold %u)", a.id, attrName(a.id), a.value, a.thresh));
        switch (a.id) {
        case 5: case 196: if (r32) add(r32 >= 100 ? FAILING : WARNING, fmt("%u %s (attribute %u) - the disk is wearing out", r32, a.id == 5 ? "reallocated sectors" : "reallocation events", a.id)); break;
        case 197: if (r32) add(WARNING, fmt("%u pending (unstable) sectors (attribute 197) - copy important data now", r32)); break;
        case 198: if (r32) add(WARNING, fmt("%u offline uncorrectable sectors (attribute 198)", r32)); break;
        case 187: if (r32) add(WARNING, fmt("%u reported uncorrectable errors (attribute 187)", r32)); break;
        case 10:  if (r32) add(WARNING, fmt("%u spin retries (attribute 10) - motor or power problem", r32)); break;
        case 184: if (r32) add(WARNING, fmt("%u end-to-end errors (attribute 184)", r32)); break;
        case 199: if (r32) add(WARNING, fmt("%u UDMA CRC errors (attribute 199) - check the SATA cable", r32)); break;
        case 231: case 233: if (a.value && a.value <= 10) add(WARNING, fmt("SSD life almost used up (attribute %u value %u)", a.id, a.value)); break;
        case 9: if (poh) *poh = r32; break;
        case 194: case 190: {
            int t = (int)(a.raw & 0xFF);
            if (tempC && (a.id == 194 || *tempC < 0) && t > 0 && t < 120) *tempC = t;
            break; }
        default: break;
        }
    }
    if (tempC && *tempC >= 60) add(WARNING, fmt("disk temperature %d C is too high", *tempC));
    return st;
}

static uint64_t le64(const uint8_t* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }

bool parseNvme(const uint8_t* l, NvmeHealth& h) {
    if (!l) return false;
    h.critical = l[0];
    int k = l[1] | l[2] << 8; h.tempC = k ? k - 273 : -1;
    h.spare = l[3]; h.spareThr = l[4]; h.used = l[5];
    h.powerOnHours = le64(l + 128); h.unsafeShutdowns = le64(l + 144);
    h.mediaErrors = le64(l + 160); h.errLogEntries = le64(l + 176);
    return true;
}

int judgeNvme(const NvmeHealth& h, std::vector<Finding>& out) {
    int st = OK;
    auto add = [&](int lvl, const std::string& t) { out.push_back({lvl, t}); if (lvl > st) st = lvl; };
    if (h.critical) {
        std::string w;
        if (h.critical & 1) w += " spare-below-threshold";
        if (h.critical & 2) w += " temperature";
        if (h.critical & 4) w += " reliability-degraded";
        if (h.critical & 8) w += " read-only";
        if (h.critical & 16) w += " backup-failed";
        add(FAILING, fmt("NVMe critical warning 0x%02X:%s", h.critical, w.c_str()));
    }
    if (h.spareThr && h.spare < h.spareThr) add(FAILING, fmt("available spare %u%% is below the threshold %u%%", h.spare, h.spareThr));
    if (h.used >= 90) add(WARNING, fmt("SSD life used: %u%%", h.used));
    if (h.mediaErrors) add(WARNING, fmt("%llu media / data integrity errors", (unsigned long long)h.mediaErrors));
    if (h.tempC >= 70) add(WARNING, fmt("disk temperature %d C is too high", h.tempC));
    return st;
}

#ifdef _WIN32
// ---- own copies of the IOCTL structures (mingw headers differ between versions)
#pragma pack(push, 1)
struct IdeRegs { BYTE features, sectorCount, sectorNumber, cylLow, cylHigh, driveHead, command, reserved; };
struct SendCmdIn { DWORD bufferSize; IdeRegs regs; BYTE driveNumber; BYTE reserved[3]; DWORD reserved2[4]; BYTE buffer[1]; };
struct DriverStatus { BYTE driverError, ideError; BYTE reserved[2]; DWORD reserved2[2]; };
struct SendCmdOut { DWORD bufferSize; DriverStatus status; BYTE buffer[1]; };
struct GetVersionOut { BYTE version, revision, reserved, ideDeviceMap; DWORD capabilities; DWORD reserved2[4]; };
#pragma pack(pop)
struct ProtoSpecific { DWORD protocolType, dataType, requestValue, requestSubValue, dataOffset, dataLength, fixedReturn, reserved[3]; };
static const DWORD IOCTL_SMART_GET_VERSION = 0x00074080, IOCTL_SMART_RCV = 0x0007C088, IOCTL_PREDICT_FAILURE = 0x002D1100;

static bool ataCmd(HANDLE h, int num, BYTE feature, uint8_t out512[512]) {
    std::vector<uint8_t> inb(sizeof(SendCmdIn) + 512, 0), outb(sizeof(SendCmdOut) + 512, 0);
    SendCmdIn* in = (SendCmdIn*)inb.data();
    in->bufferSize = 512; in->driveNumber = (BYTE)num;
    in->regs.features = feature; in->regs.sectorCount = 1; in->regs.sectorNumber = 1;
    in->regs.cylLow = 0x4F; in->regs.cylHigh = 0xC2; in->regs.driveHead = (BYTE)(0xA0 | ((num & 1) << 4)); in->regs.command = 0xB0;
    DWORD br = 0;
    if (!DeviceIoControl(h, IOCTL_SMART_RCV, in, sizeof(SendCmdIn) - 1, outb.data(), (DWORD)outb.size(), &br, nullptr)) return false;
    SendCmdOut* o = (SendCmdOut*)outb.data();
    if (br < sizeof(SendCmdOut) - 1 + 362) return false;
    memcpy(out512, o->buffer, 512);
    bool any = false; for (int i = 0; i < 512; ++i) if (out512[i]) { any = true; break; }
    return any;
}

bool readDisk(int num, DiskHealth& d) {
    wchar_t path[64]; swprintf(path, 64, L"\\\\.\\PhysicalDrive%d", num);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    d = DiskHealth(); d.disk = num;
    DWORD br = 0;
    {   STORAGE_PROPERTY_QUERY q{}; q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
        std::vector<uint8_t> buf(4096);
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf.data(), (DWORD)buf.size(), &br, nullptr)) {
            auto* dd = (STORAGE_DEVICE_DESCRIPTOR*)buf.data();
            d.bus = dd->BusType;
            auto str = [&](DWORD off) { std::wstring w; if (off && off < br) for (const char* c = (const char*)buf.data() + off; c < (const char*)buf.data() + br && *c; ++c) w += (wchar_t)(unsigned char)*c; return w; };
            d.model = str(dd->VendorIdOffset) + str(dd->ProductIdOffset);
            while (!d.model.empty() && d.model.back() == L' ') d.model.pop_back();
            while (!d.model.empty() && d.model[0] == L' ') d.model.erase(0, 1);
        }
        GET_LENGTH_INFORMATION gli;
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gli, sizeof(gli), &br, nullptr)) d.sizeBytes = gli.Length.QuadPart;
    }
    bool done = false;
    // 1. NVMe health log (Windows 10+ inbox NVMe driver)
    if (d.bus == 17) {
        std::vector<uint8_t> buf(8 + sizeof(ProtoSpecific) + 512, 0);
        DWORD* q = (DWORD*)buf.data();
        q[0] = 50;  /* StorageDeviceProtocolSpecificProperty */ q[1] = 0; /* PropertyStandardQuery */
        ProtoSpecific* ps = (ProtoSpecific*)(buf.data() + 8);
        ps->protocolType = 3; /* NVMe */ ps->dataType = 2; /* log page */ ps->requestValue = 2; /* SMART / health */
        ps->dataOffset = sizeof(ProtoSpecific); ps->dataLength = 512;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, buf.data(), (DWORD)buf.size(), buf.data(), (DWORD)buf.size(), &br, nullptr) && br >= 8 + sizeof(ProtoSpecific)) {
            ProtoSpecific* r = (ProtoSpecific*)(buf.data() + 8);
            size_t off = 8 + r->dataOffset;
            if (r->dataLength >= 512 && off + 512 <= buf.size()) {
                parseNvme(buf.data() + off, d.nvme);
                d.status = judgeNvme(d.nvme, d.findings);
                d.tempC = d.nvme.tempC; d.powerOnHours = d.nvme.powerOnHours; d.source = "NVMe health log"; done = true;
            }
        }
    }
    // 2. ATA SMART
    if (!done) {
        GetVersionOut gv{};
        if (DeviceIoControl(h, IOCTL_SMART_GET_VERSION, nullptr, 0, &gv, sizeof(gv), &br, nullptr)) {
            uint8_t data[512], thr[512];
            if (ataCmd(h, num, 0xD0, data)) {
                bool haveThr = ataCmd(h, num, 0xD1, thr);
                d.attrs = parseAta(data, haveThr ? thr : nullptr);
                d.status = judgeAta(d.attrs, false, d.findings, &d.tempC, &d.powerOnHours);
                d.source = "ATA SMART"; done = !d.attrs.empty();
            }
        }
    }
    // 3. storage driver's failure prediction (often works where SMART pass-through is blocked)
    if (!done) {
        struct { DWORD predict; BYTE vendor[512]; } pf{};
        if (DeviceIoControl(h, IOCTL_PREDICT_FAILURE, nullptr, 0, &pf, sizeof(pf), &br, nullptr)) {
            d.attrs = parseAta(pf.vendor, nullptr);
            d.status = judgeAta(d.attrs, pf.predict != 0, d.findings, &d.tempC, &d.powerOnHours);
            d.source = "failure prediction"; done = true;
        }
    }
    if (!done) { d.status = UNKNOWN; d.note = "SMART not available on this disk (virtual disk, USB bridge or RAID controller)"; }
    CloseHandle(h);
    return true;
}
#endif

} // namespace sksmart
