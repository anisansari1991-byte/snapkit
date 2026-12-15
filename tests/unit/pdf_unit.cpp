// Linux unit test for SnapKit's own PDF writer (src/sk_pdf.cpp) - Developed by Anis Ansari - anis.ansari1991@gmail.com
#include "../../src/sk_pdf.h"
#include <fstream>
#include <iterator>
#include <cstdio>
int main(int argc, char** argv) {
    if (argc < 4) return 2;
    std::ifstream f(argv[1], std::ios::binary); std::vector<uint8_t> b((std::istreambuf_iterator<char>(f)), {});
    skpdf::Font font; if (!font.load(b)) { printf("font load failed\n"); return 1; }
    for (int pass = 0; pass < 2; ++pass) {
        bool ar = pass == 1;
        skpdf::Doc d(&font);
        d.box(34, 792, 527, 30, 0.8);
        if (!ar) { d.text(40, 800, 17, "SnapKit Health Report", 0, true); d.text(40, 770, 9, "Disk health: OK, 41 C, 1234 hours"); }
        else { d.text(555, 800, 17, "\xd8\xaa\xd9\x82\xd8\xb1\xd9\x8a\xd8\xb1 \xd8\xb5\xd8\xad\xd8\xa9 SnapKit", 1, true);
               d.text(555, 770, 9, "\xd8\xa7\xd9\x84\xd9\x84\xd9\x82\xd8\xb7\xd8\xa7\xd8\xaa: 12", 1);
               d.text(555, 755, 9, "\xd9\x84\xd8\xa7 \xd9\x8a\xd9\x88\xd8\xac\xd8\xaf", 1); }
        d.text(40, 28, 8, "Developed by Anis Ansari - anis.ansari1991@gmail.com");
        std::ofstream o(ar ? argv[3] : argv[2], std::ios::binary); o << d.save("SnapKit", "Anis Ansari");
    }
    // shaping checks: lam-alef ligature, initial / medial / final forms, RTL order with a Latin word kept LTR
    std::u32string s = skpdf::shapeArabic(skpdf::utf8to32("\xd9\x84\xd8\xa7"));       // "la" -> U+FEFB
    if (s.size() != 1 || s[0] != 0xFEFB) { printf("lam-alef ligature failed\n"); return 1; }
    s = skpdf::shapeArabic(skpdf::utf8to32("\xd8\xa8\xd8\xa8\xd8\xa8"));             // beh beh beh -> ini, med, fin
    if (s.size() != 3 || s[0] != 0xFE91 || s[1] != 0xFE92 || s[2] != 0xFE90) { printf("joining forms failed\n"); return 1; }
    std::u32string v = skpdf::visualOrder(skpdf::utf8to32("\xd8\xa8 SnapKit"), true);
    if (v.substr(0, 7) != U"SnapKit" || v.back() != 0x628) { printf("bidi order failed\n"); return 1; }
    printf("pdf unit: OK\n");
    return 0;
}
