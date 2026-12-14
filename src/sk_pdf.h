// SnapKit - minimal one-page PDF writer with an embedded TrueType font (English + Arabic). Written from scratch,
// no PDF or font library. Developed by Anis Ansari (anis.ansari1991@gmail.com).
// Portable C++ (also builds on Linux for unit tests with pdftotext).
//
// - The font (e.g. Windows' own arial.ttf / tahoma.ttf) is embedded whole as a CIDFontType2 (Identity-H), with a
//   ToUnicode map so the text can be searched and copied.
// - Arabic is shaped here (isolated / initial / medial / final presentation forms, lam-alef ligatures) and laid out
//   right-to-left; Latin words and numbers inside Arabic text keep their left-to-right order.
// - Without a usable font, the standard Helvetica font is used and only Latin-1 text is drawn.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <map>
namespace skpdf {
class Font {
public:
    bool load(const std::vector<uint8_t>& ttf);
    bool ok() const { return ok_; }
    uint16_t glyph(uint32_t cp) const;
    double advance(uint16_t g) const;           // in 1/1000 em
    const std::vector<uint8_t>& data() const { return ttf_; }
    int ascent = 800, descent = -200, capHeight = 700; int bbox[4] = {-200, -250, 1200, 1000};
private:
    bool ok_ = false; std::vector<uint8_t> ttf_; uint16_t upem_ = 1000;
    std::vector<uint16_t> adv_; std::map<uint32_t, uint16_t> cmap_;
};
std::u32string utf8to32(const std::string& s);
std::u32string shapeArabic(const std::u32string& logical);      // presentation forms, still logical order
std::u32string visualOrder(const std::u32string& shaped, bool rtlParagraph);
bool hasArabic(const std::u32string& s);
class Doc {
public:
    explicit Doc(const Font* f) : f_(f && f->ok() ? f : nullptr) {}
    // x, y in points from the bottom-left of an A4 page (595 x 842). align: 0 left at x, 1 right ending at x, 2 centred on x
    void text(double x, double y, double size, const std::string& utf8, int align = 0, bool bold = false);
    double width(const std::string& utf8, double size);
    void line(double x1, double y1, double x2, double y2, double w = 0.5, double gray = 0);
    void box(double x, double y, double w, double h, double gray);            // filled rectangle
    std::string save(const std::string& title, const std::string& author);
private:
    const Font* f_; std::string content_; std::map<uint16_t, uint32_t> used_;
    std::vector<uint16_t> glyphs(const std::string& utf8, std::u32string* vis = nullptr);
};
}
