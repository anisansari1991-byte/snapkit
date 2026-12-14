// SnapKit Disk Health Guard - SMART reading and judging. Developed by Anis Ansari (anis.ansari1991@gmail.com).
// Written from scratch. No driver: only documented, free Windows IOCTLs:
//   ATA/SATA : SMART_GET_VERSION + SMART_RCV_DRIVE_DATA (READ ATTRIBUTES 0xD0, READ THRESHOLDS 0xD1)
//   NVMe     : IOCTL_STORAGE_QUERY_PROPERTY, StorageDeviceProtocolSpecificProperty, health log page 02h (Windows 10+)
//   fallback : IOCTL_STORAGE_PREDICT_FAILURE (drive's own failure prediction + vendor attribute block)
// The parsing / judging part is portable C++ so it is unit-tested by `snapkit selftest` with fixed test vectors.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace sksmart {

struct Attr { uint8_t id = 0, value = 0, worst = 0, thresh = 0; uint16_t flags = 0; uint64_t raw = 0; };   // flags bit 0 = pre-fail
struct Finding { int level = 1; std::string text; };     // 1 = warning, 2 = failing
struct NvmeHealth {
    uint8_t critical = 0, spare = 0, spareThr = 0, used = 0;
    int tempC = -1;
    uint64_t mediaErrors = 0, powerOnHours = 0, unsafeShutdowns = 0, errLogEntries = 0;
};
enum Status { UNKNOWN = -1, OK = 0, WARNING = 1, FAILING = 2 };

const char* attrName(uint8_t id);
// data = 512-byte SMART READ DATA block, thr = 512-byte READ THRESHOLDS block (may be nullptr)
std::vector<Attr> parseAta(const uint8_t* data, const uint8_t* thr);
int judgeAta(const std::vector<Attr>& a, bool predictFail, std::vector<Finding>& out, int* tempC, uint64_t* powerOnHours);
bool parseNvme(const uint8_t* log512, NvmeHealth& h);
int judgeNvme(const NvmeHealth& h, std::vector<Finding>& out);
const char* statusName(int s);

#ifdef _WIN32
struct DiskHealth {
    int disk = -1, bus = 0, status = UNKNOWN, tempC = -1;
    uint64_t sizeBytes = 0, powerOnHours = 0;
    std::wstring model;
    std::string source = "none", note;
    std::vector<Attr> attrs;
    NvmeHealth nvme;
    std::vector<Finding> findings;
};
// false = no such disk. A disk without readable SMART returns true with status UNKNOWN and a note.
bool readDisk(int num, DiskHealth& d);
#endif

} // namespace sksmart
