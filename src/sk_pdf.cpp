// SnapKit - minimal one-page PDF writer (see sk_pdf.h). Developed by Anis Ansari (anis.ansari1991@gmail.com).
#include "sk_pdf.h"
#include <cstdio>
#include <cstring>
#include <algorithm>
namespace skpdf {
static uint16_t be16(const uint8_t* p) { return (uint16_t)(p[0] << 8 | p[1]); }
static int16_t sbe16(const uint8_t* p) { return (int16_t)be16(p); }
static uint32_t be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

bool Font::load(const std::vector<uint8_t>& t) {
    ok_ = false; ttf_ = t; cmap_.clear(); adv_.clear();
    if (t.size() < 12) return false;
    uint32_t tag0 = be32(t.data()); if (tag0 != 0x00010000 && tag0 != 0x74727565) return false;     // TrueType outlines only
    uint16_t n = be16(&t[4]);
    std::map<std::string, std::pair<uint32_t, uint32_t>> tab;
    for (uint32_t i = 0; i < n && 12u + i * 16u + 16u <= t.size(); ++i) {
        const uint8_t* e = &t[12 + i * 16];
        uint32_t off = be32(e + 8), len = be32(e + 12);
        if ((uint64_t)off + len <= t.size()) tab[std::string((const char*)e, 4)] = {off, len};
    }
    for (const char* need : {"head", "hhea", "hmtx", "cmap", "maxp"}) if (!tab.count(need)) return false;
    const uint8_t* head = &t[tab["head"].first]; upem_ = be16(head + 18); if (!upem_) return false;
    auto sc = [&](int v) { return (int)((long)v * 1000 / upem_); };
    bbox[0] = sc(sbe16(head + 36)); bbox[1] = sc(sbe16(head + 38)); bbox[2] = sc(sbe16(head + 40)); bbox[3] = sc(sbe16(head + 42));
    const uint8_t* hhea = &t[tab["hhea"].first]; ascent = sc(sbe16(hhea + 4)); descent = sc(sbe16(hhea + 6)); capHeight = ascent * 7 / 10;
    uint16_t nhm = be16(hhea + 34), ng = be16(&t[tab["maxp"].first] + 4);
    const uint8_t* hm = &t[tab["hmtx"].first]; uint32_t hmLen = tab["hmtx"].second;
    adv_.resize(ng ? ng : 1);
    uint16_t last = 0;
    for (uint32_t g = 0; g < adv_.size(); ++g) { if (g < nhm && g * 4 + 2 <= hmLen) last = be16(hm + g * 4); adv_[g] = last; }
    const uint8_t* cm = &t[tab["cmap"].first]; uint32_t cmLen = tab["cmap"].second;
    uint16_t nsub = be16(cm + 2); uint32_t best = 0; int bestRank = 0;
    for (uint32_t i = 0; i < nsub && 4u + i * 8u + 8u <= cmLen; ++i) {
        uint16_t pid = be16(cm + 4 + i * 8), eid = be16(cm + 6 + i * 8); uint32_t off = be32(cm + 8 + i * 8);
        if (off + 4 > cmLen) continue;
        uint16_t fmt = be16(cm + off);
        int rank = (pid == 3 && eid == 10 && fmt == 12) ? 3 : (pid == 3 && eid == 1 && fmt == 4) ? 2 : (pid == 0 && fmt == 4) ? 1 : 0;
        if (rank > bestRank) { bestRank = rank; best = off; }
    }
    if (!bestRank) return false;
    const uint8_t* s = cm + best; uint16_t fmt = be16(s);
    if (fmt == 4) {
        uint16_t segX2 = be16(s + 6); const uint8_t* ends = s + 14; const uint8_t* starts = ends + segX2 + 2; const uint8_t* deltas = starts + segX2; const uint8_t* ro = deltas + segX2;
        for (uint16_t k = 0; k < segX2 / 2; ++k) {
            uint16_t st = be16(starts + k * 2), en = be16(ends + k * 2), d = be16(deltas + k * 2), r = be16(ro + k * 2);
            if (st == 0xFFFF) break;
            for (uint32_t c = st; c <= en; ++c) {
                uint16_t g;
                if (!r) g = (uint16_t)(c + d);
                else { const uint8_t* gp = ro + k * 2 + r + (c - st) * 2; if (gp + 2 > cm + cmLen) break; g = be16(gp); if (g) g = (uint16_t)(g + d); }
                if (g) cmap_[c] = g;
                if (c == 0xFFFF) break;
            }
        }
    } else {
        uint32_t ng2 = be32(s + 12);
        for (uint32_t k = 0; k < ng2 && best + 16 + k * 12 + 12 <= cmLen; ++k) {
            uint32_t st = be32(s + 16 + k * 12), en = be32(s + 20 + k * 12), g = be32(s + 24 + k * 12);
            for (uint32_t c = st; c <= en && c < 0x30000; ++c) cmap_[c] = (uint16_t)(g + (c - st));
        }
    }
    ok_ = cmap_.count('A') && cmap_.count('0');
    return ok_;
}
uint16_t Font::glyph(uint32_t cp) const { auto it = cmap_.find(cp); return it == cmap_.end() ? 0 : it->second; }
double Font::advance(uint16_t g) const { return g < adv_.size() ? adv_[g] * 1000.0 / upem_ : 500; }

std::u32string utf8to32(const std::string& s) {
    std::u32string r;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = s[i]; uint32_t cp; int n;
        if (c < 0x80) { cp = c; n = 1; } else if ((c >> 5) == 6) { cp = c & 31; n = 2; } else if ((c >> 4) == 14) { cp = c & 15; n = 3; } else { cp = c & 7; n = 4; }
        for (int k = 1; k < n && i + k < s.size(); ++k) cp = cp << 6 | (s[i + k] & 63);
        r += (char32_t)cp; i += n;
    }
    return r;
}
// Arabic letters: isolated presentation form + number of forms (1 none, 2 iso/fin, 4 iso/fin/ini/med)
struct AForm { char32_t base, iso; int forms; };
static const AForm AF[] = {
    {0x621,0xFE80,1},{0x622,0xFE81,2},{0x623,0xFE83,2},{0x624,0xFE85,2},{0x625,0xFE87,2},{0x626,0xFE89,4},{0x627,0xFE8D,2},{0x628,0xFE8F,4},
    {0x629,0xFE93,2},{0x62A,0xFE95,4},{0x62B,0xFE99,4},{0x62C,0xFE9D,4},{0x62D,0xFEA1,4},{0x62E,0xFEA5,4},{0x62F,0xFEA9,2},{0x630,0xFEAB,2},
    {0x631,0xFEAD,2},{0x632,0xFEAF,2},{0x633,0xFEB1,4},{0x634,0xFEB5,4},{0x635,0xFEB9,4},{0x636,0xFEBD,4},{0x637,0xFEC1,4},{0x638,0xFEC5,4},
    {0x639,0xFEC9,4},{0x63A,0xFECD,4},{0x641,0xFED1,4},{0x642,0xFED5,4},{0x643,0xFED9,4},{0x644,0xFEDD,4},{0x645,0xFEE1,4},{0x646,0xFEE5,4},
    {0x647,0xFEE9,4},{0x648,0xFEED,2},{0x649,0xFEEF,2},{0x64A,0xFEF1,4}};
static const AForm* aform(char32_t c) { for (auto& a : AF) if (a.base == c) return &a; return nullptr; }
static bool transparent(char32_t c) { return (c >= 0x64B && c <= 0x65F) || c == 0x670; }
static bool isArabicCp(char32_t c) { return (c >= 0x600 && c <= 0x6FF) || (c >= 0xFB50 && c <= 0xFDFF) || (c >= 0xFE70 && c <= 0xFEFF); }
bool hasArabic(const std::u32string& s) { for (char32_t c : s) if (isArabicCp(c)) return true; return false; }
static bool joinsNext(char32_t c) { if (c == 0x640) return true; const AForm* a = aform(c); return a && a->forms == 4; }
static bool joinsPrev(char32_t c) { if (c == 0x640) return true; const AForm* a = aform(c); return a && a->forms >= 2; }
std::u32string shapeArabic(const std::u32string& in) {
    std::u32string s; for (char32_t c : in) if (!transparent(c)) s += c;      // vowel marks are left out
    std::u32string out;
    for (size_t i = 0; i < s.size(); ++i) {
        char32_t c = s[i]; const AForm* a = aform(c);
        if (!a) { out += c; continue; }
        bool prev = i > 0 && joinsNext(s[i - 1]);
        if (c == 0x644 && i + 1 < s.size()) {                                 // lam + alef ligatures
            char32_t n = s[i + 1]; char32_t lig = n == 0x627 ? 0xFEFB : n == 0x622 ? 0xFEF5 : n == 0x623 ? 0xFEF7 : n == 0x625 ? 0xFEF9 : 0;
            if (lig) { out += (char32_t)(lig + (prev ? 1 : 0)); ++i; continue; }
        }
        bool next = a->forms == 4 && i + 1 < s.size() && joinsPrev(s[i + 1]);
        int f = 0;
        if (a->forms >= 2 && prev && next) f = 3; else if (a->forms >= 2 && prev) f = 1; else if (next) f = 2;
        out += (char32_t)(a->iso + f);
    }
    return out;
}
// minimal bidi for one line: an RTL paragraph keeps Latin / number runs left-to-right inside
std::u32string visualOrder(const std::u32string& s, bool rtl) {
    if (!rtl) return s;
    struct Run { bool ar; std::u32string t; };
    std::vector<Run> runs; bool cur = true;
    for (char32_t c : s) {
        bool strongAr = isArabicCp(c), strongL = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= 0xC0 && c < 0x600);
        bool d = strongAr ? true : strongL ? false : cur;
        if (!strongAr && !strongL && !runs.empty() && !runs.back().ar && (c == '.' || c == ':' || c == '-' || c == '/' || c == '@' || c == '_' || c == '%')) d = false;
        if (runs.empty() || runs.back().ar != d) runs.push_back({d, U""});
        runs.back().t += c; cur = d;
    }
    // trailing neutrals of an LTR run go back to the RTL side
    for (size_t i = 0; i < runs.size(); ++i) if (!runs[i].ar) {
        std::u32string& t = runs[i].t; size_t k = t.size();
        while (k > 0 && (t[k - 1] == ' ' || t[k - 1] == '(' || t[k - 1] == ')')) --k;
        if (k < t.size() && i + 1 < runs.size()) { runs[i + 1].t = t.substr(k) + runs[i + 1].t; t.resize(k); }
    }
    std::u32string out;
    for (size_t i = runs.size(); i-- > 0;) {
        if (runs[i].ar) { std::u32string t = runs[i].t; std::reverse(t.begin(), t.end());
                          for (auto& c : t) { if (c == '(') c = ')'; else if (c == ')') c = '('; } out += t; }
        else out += runs[i].t;
    }
    return out;
}
std::vector<uint16_t> Doc::glyphs(const std::string& utf8, std::u32string* visOut) {
    std::u32string u = utf8to32(utf8);
    bool rtl = hasArabic(u);
    std::u32string vis = visualOrder(rtl ? shapeArabic(u) : u, rtl);
    if (visOut) *visOut = vis;
    std::vector<uint16_t> g;
    if (!f_) return g;
    for (char32_t c : vis) { uint16_t gi = f_->glyph(c); if (!gi) gi = f_->glyph('?'); g.push_back(gi); used_[gi] = c; }
    return g;
}
static std::string num(double v) { char b[32]; snprintf(b, sizeof(b), "%.2f", v); return b; }
double Doc::width(const std::string& utf8, double size) {
    if (!f_) { double w = 0; for (char32_t c : utf8to32(utf8)) w += (c == ' ' ? 278 : (c >= 'A' && c <= 'Z') ? 667 : 556); return w * size / 1000; }
    std::u32string vis; auto g = glyphs(utf8, &vis);
    double w = 0; for (auto x : g) w += f_->advance(x);
    return w * size / 1000;
}
void Doc::text(double x, double y, double size, const std::string& utf8, int align, bool bold) {
    double w = width(utf8, size);
    if (align == 1) x -= w; else if (align == 2) x -= w / 2;
    std::string op = bold ? "2 Tr 0.35 w " : "0 Tr ";
    if (!f_) {
        std::string esc;
        for (char32_t c : utf8to32(utf8)) { if (c > 255) c = '?'; if (c == '(' || c == ')' || c == '\\') esc += '\\'; esc += (char)c; }
        content_ += "BT " + op + "/F2 " + num(size) + " Tf " + num(x) + " " + num(y) + " Td (" + esc + ") Tj ET\n";
        return;
    }
    auto g = glyphs(utf8);
    std::string hex; char b[8];
    for (auto x2 : g) { snprintf(b, sizeof(b), "%04X", x2); hex += b; }
    content_ += "BT " + op + "/F1 " + num(size) + " Tf " + num(x) + " " + num(y) + " Td <" + hex + "> Tj ET\n";
}
void Doc::line(double x1, double y1, double x2, double y2, double w, double gray) {
    content_ += num(gray) + " G " + num(w) + " w " + num(x1) + " " + num(y1) + " m " + num(x2) + " " + num(y2) + " l S 0 G\n";
}
void Doc::box(double x, double y, double w, double h, double gray) {
    content_ += num(gray) + " g " + num(x) + " " + num(y) + " " + num(w) + " " + num(h) + " re f 0 g\n";
}
static std::string pdfStr(const std::string& s) {      // UTF-16BE text string for the Info dictionary
    std::string r = "<FEFF"; char b[8];
    for (char32_t c : utf8to32(s)) { if (c > 0xFFFF) c = '?'; snprintf(b, sizeof(b), "%04X", (unsigned)c); r += b; }
    return r + ">";
}
std::string Doc::save(const std::string& title, const std::string& author) {
    std::vector<std::string> obj(12);
    obj[1] = "<< /Type /Catalog /Pages 2 0 R >>";
    obj[2] = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
    obj[3] = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << " + std::string(f_ ? "/F1 5 0 R " : "") +
             "/F2 9 0 R >> >> /Contents 4 0 R >>";
    obj[4] = "<< /Length " + std::to_string(content_.size()) + " >>\nstream\n" + content_ + "endstream";
    obj[9] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
    obj[11] = "<< /Title " + pdfStr(title) + " /Author " + pdfStr(author) + " /Producer " + pdfStr("SnapKit (own PDF writer) - Developed by Anis Ansari") + " >>";
    if (f_) {
        std::string w = "[";
        for (auto& kv : used_) w += std::to_string(kv.first) + " [" + num(f_->advance(kv.first)) + "] ";
        w += "]";
        obj[5] = "<< /Type /Font /Subtype /Type0 /BaseFont /SKFont /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 10 0 R >>";
        obj[6] = "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /SKFont /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
                 "/FontDescriptor 7 0 R /CIDToGIDMap /Identity /DW 500 /W " + w + " >>";
        obj[7] = "<< /Type /FontDescriptor /FontName /SKFont /Flags 32 /FontBBox [" + std::to_string(f_->bbox[0]) + " " + std::to_string(f_->bbox[1]) + " " +
                 std::to_string(f_->bbox[2]) + " " + std::to_string(f_->bbox[3]) + "] /ItalicAngle 0 /Ascent " + std::to_string(f_->ascent) + " /Descent " +
                 std::to_string(f_->descent) + " /CapHeight " + std::to_string(f_->capHeight) + " /StemV 80 /FontFile2 8 0 R >>";
        const auto& d = f_->data();
        obj[8] = "<< /Length " + std::to_string(d.size()) + " /Length1 " + std::to_string(d.size()) + " >>\nstream\n" + std::string(d.begin(), d.end()) + "\nendstream";
        std::string cm = "/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def "
                         "/CMapName /Adobe-Identity-UCS def /CMapType 2 def 1 begincodespacerange <0000> <FFFF> endcodespacerange\n";
        std::vector<std::pair<uint16_t, uint32_t>> v(used_.begin(), used_.end());
        for (size_t i = 0; i < v.size(); i += 100) {
            size_t n = std::min<size_t>(100, v.size() - i); cm += std::to_string(n) + " beginbfchar\n"; char b[40];
            for (size_t k = i; k < i + n; ++k) { snprintf(b, sizeof(b), "<%04X> <%04X>\n", v[k].first, (unsigned)(v[k].second > 0xFFFF ? 0xFFFD : v[k].second)); cm += b; }
            cm += "endbfchar\n";
        }
        cm += "endcmap CMapName currentdict /CMap defineresource pop end end";
        obj[10] = "<< /Length " + std::to_string(cm.size()) + " >>\nstream\n" + cm + "\nendstream";
    }
    std::string out = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    std::vector<size_t> off(obj.size(), 0);
    for (size_t i = 1; i < obj.size(); ++i) {
        if (obj[i].empty()) continue;
        off[i] = out.size();
        out += std::to_string(i) + " 0 obj\n" + obj[i] + "\nendobj\n";
    }
    size_t xref = out.size();
    out += "xref\n0 " + std::to_string(obj.size()) + "\n0000000000 65535 f \n";
    char b[32];
    for (size_t i = 1; i < obj.size(); ++i) {
        if (off[i]) snprintf(b, sizeof(b), "%010zu 00000 n \n", off[i]); else snprintf(b, sizeof(b), "0000000000 65535 f \n");
        out += b;
    }
    out += "trailer\n<< /Size " + std::to_string(obj.size()) + " /Root 1 0 R /Info 11 0 R >>\nstartxref\n" + std::to_string(xref) + "\n%%EOF\n";
    return out;
}
}
