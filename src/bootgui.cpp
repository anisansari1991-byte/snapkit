// SnapKit boot restore screen (skboot.exe) - the simple picture screen of "SnapKit Restore".
// Copyright (c) 2026 Anis Ansari (anis.ansari1991@gmail.com). Developed by Anis Ansari. Written from scratch.
//
// Runs inside WinPE / WinRE (the "SnapKit Restore" boot entry, the Rescue USB, the boot hotkey and the boot-fail
// rescue all start the same image) and also on a normal Windows for tests. Plain Win32 + GDI only: kernel32, user32,
// gdi32 - no .NET, no common controls, no COM - so it starts on the WinRE images of Windows 7 to 11, 32 and 64 bit.
// Mouse and keyboard (Tab / Enter / Space / Esc = back). Fits 640x480 and 800x600 screens and grows on bigger ones.
// English + Arabic switched live (Arabic = mirrored right-to-left layout). If no font with Arabic letters can be
// found (also after loading the fonts SnapKit puts into the image), the Arabic button is switched off, so Arabic
// never shows as empty boxes.
//
// All real work is done by the tested engine (snapkit.exe) and rescue.cmd - this screen only asks plain questions.
// winpe\restore-start.cmd starts it and falls back to the old text menu (restore-menu.cmd) when it cannot start.
//
//   skboot.exe --boot                     full screen (WinPE). Exit: 10 restart, 11 turn off, 12 command prompt (only after
//                                         the restore password, or - none set - a technician unlock code: sec fix 3)
//   skboot.exe [--size 800x600]           normal window (Windows, for checks)
//   skboot.exe --lang ar|en
//   skboot.exe --selftest <log> [--size WxH]   headless: builds every screen in both languages and at 640x480,
//                                               800x600 and 1024x768, checks controls, fit, RTL, credit; exit 0 = pass
//   skboot.exe --auto restore:<#>[:<password>] --log <file>    test hook: clicks through the real screens
//              --auto deleted:<#>[:<password>]                 (bring back deleted files)
//              --auto copy:<#>:<password|->:<X:><snapshot folder>    (copy files to another drive, e.g. copy:3:-:F:\files)
//              --auto cmd[:-:<password or unlock code>]       (For technicians: 12 = command prompt allowed, 20 wrong
//                                                              password, 30 stopped at the lock screen, 31 code refused)
//   environment: SK_ENGINE=<engine exe> (default: snapkit.exe next to skboot.exe, else snapkit64/32.exe),
//                SK_BOOTGUI_NOARABIC=1 (act as if no Arabic font exists: fallback check),
//                SK_BOOTGUI_FAIL=<code> (exit at once with that code: tests the text-menu fallback)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdarg>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>
#include <algorithm>
#include "sk_build.h"   // sec fix 4 (H4): "0.7 TEST BUILD" in a TEST build, plain "0.7" in a release build

static const wchar_t* SK_BOOT_VER = L"0.7" SK_BUILD_TAG_W;
static const wchar_t* CREDIT_EN = L"Developed by Anis Ansari  \u00b7  anis.ansari1991@gmail.com";
static const wchar_t* CREDIT_AR = L"تطوير أنيس أنصاري  \u00b7  Developed by Anis Ansari  \u00b7  anis.ansari1991@gmail.com";

// ---------------------------------------------------------------- strings
enum S {
    T_TITLE, T_HOME_Q, T_B_RESTORE, T_B_RESTORE_D, T_B_FILES, T_B_FILES_D, T_B_HWFIX, T_B_HWFIX_D, T_B_RESCUE, T_B_RESCUE_D,
    T_LANG, T_RESTART, T_SHUTDOWN, T_CMD, T_BACK, T_NEXT, T_OK, T_REFRESH, T_PW_TITLE, T_PW_TEXT, T_PW_WRONG,
    T_PICK_TITLE, T_PICK_TEXT, T_NO_SNAPS, T_DRIVE, T_CONF_TITLE, T_CONF_TEXT, T_RESTORE_NOW,
    T_PROG_RESTORE, T_PROG_NOTE, T_STARTING, T_LEFT_MIN, T_LEFT_ONE, T_LEFT_LESS, T_WORKING,
    T_DONE_TITLE, T_DONE_RESTORE, T_RESTART_NOW, T_HOME, T_FAIL_TITLE, T_FAIL_TEXT, T_FAIL_PW,
    T_FILES_TITLE, T_FILES_TEXT, T_B_DELETED, T_B_DELETED_D, T_B_COPYUSB, T_B_COPYUSB_D,
    T_DEL_TITLE, T_DEL_LIST, T_DEL_NONE, T_COPY_BACK, T_PROG_DELETED, T_DONE_DELETED,
    T_COPY_TITLE, T_COPY_WHAT, T_COPY_WHERE, T_COPY_NOW, T_NO_TARGET, T_NO_FOLDERS, T_F_DESKTOP, T_F_DOCUMENTS, T_F_PICTURES,
    T_F_DOWNLOADS, T_F_VIDEOS, T_F_MUSIC, T_F_ALL, T_FREE, T_PROG_COPY, T_DONE_COPY, T_CHOOSE_BOTH,
    T_HW_TITLE, T_HW_TEXT, T_HW_NONE, T_HW_DRV, T_HW_CHECK, T_HW_FIX, T_PROG_HW, T_DONE_HW,
    T_RS_TITLE, T_RS_TEXT, T_RS_SNAP, T_RS_DISK, T_RS_TYPE, T_RS_START, T_RS_TYPE_ERR, T_PROG_RS, T_DONE_RS, T_NO_DISKS,
    T_DISK_EMPTY, T_DISK_DATA, T_SELECT_ONE, T_LOCKED, T_NO_ARABIC, T_MONTHS, T_FAIL_LIC,
    T_UL_TITLE, T_UL_TEXT, T_UL_CODE, T_UL_WRONG, T_UL_NOREQ, T_UL_OPEN,
    T_TR_TITLE, T_TR_TEXT, T_TR_OLD, T_TR_OTHER, T_TR_GO, T_NOT_SEALED, T_FAIL_SEAL, T_FAIL_UNSEALED, T_COUNT_
};
struct Row { S id; const wchar_t* en; const wchar_t* ar; };
static const Row STR[] = {
    {T_TITLE, L"SnapKit Restore", L"استعادة SnapKit"},
    {T_HOME_Q, L"What do you want to do?", L"ماذا تريد أن تفعل؟"},
    {T_B_RESTORE, L"Restore my PC", L"استعادة جهازي"},
    {T_B_RESTORE_D, L"Put a drive back the way it was on an earlier day", L"إرجاع القرص كما كان في يوم سابق"},
    {T_B_FILES, L"Restore deleted files / copy files to USB", L"استعادة الملفات المحذوفة / نسخ الملفات إلى USB"},
    {T_B_FILES_D, L"Get lost files back without changing anything else", L"استرجاع الملفات المفقودة دون تغيير أي شيء آخر"},
    {T_B_HWFIX, L"Fix for new PC", L"إصلاح لجهاز جديد"},
    {T_B_HWFIX_D, L"Make a restored Windows start on a different PC", L"تشغيل ويندوز المستعاد على جهاز مختلف"},
    {T_B_RESCUE, L"Rescue onto new disk", L"إنقاذ على قرص جديد"},
    {T_B_RESCUE_D, L"Put Windows onto a new or replaced hard disk", L"وضع ويندوز على قرص صلب جديد أو بديل"},
    {T_LANG, L"العربية", L"English"},
    {T_RESTART, L"Restart", L"إعادة التشغيل"},
    {T_SHUTDOWN, L"Turn off", L"إيقاف التشغيل"},
    {T_CMD, L"For technicians", L"للفنيين"},
    {T_BACK, L"Back", L"رجوع"},
    {T_NEXT, L"Next", L"التالي"},
    {T_OK, L"OK", L"موافق"},
    {T_REFRESH, L"Refresh", L"تحديث"},
    {T_PW_TITLE, L"Restore password", L"كلمة مرور الاستعادة"},
    {T_PW_TEXT, L"This PC is protected. Type the restore password.", L"هذا الجهاز محمي. اكتب كلمة مرور الاستعادة."},
    {T_PW_WRONG, L"Wrong password. Please try again.", L"كلمة المرور غير صحيحة. حاول مرة أخرى."},
    {T_PICK_TITLE, L"Choose a snapshot", L"اختر لقطة"},
    {T_PICK_TEXT, L"Pick the day you want to go back to. The newest is at the top.", L"اختر اليوم الذي تريد الرجوع إليه. الأحدث في الأعلى."},
    {T_NO_SNAPS, L"No snapshots were found. Connect the disk or USB drive that holds your snapshots, then press Refresh.",
                 L"لم يتم العثور على لقطات. وصّل القرص أو وحدة USB التي تحتوي على اللقطات، ثم اضغط تحديث."},
    {T_DRIVE, L"Drive %ls", L"القرص %ls"},
    {T_CONF_TITLE, L"Are you sure?", L"هل أنت متأكد؟"},
    {T_CONF_TEXT, L"Drive %ls will go back to how it was on %ls.\n\nFiles saved on drive %ls after that day will be lost. Other drives are not changed.",
                  L"سيعود القرص %ls كما كان في %ls.\n\nالملفات المحفوظة على القرص %ls بعد ذلك اليوم ستُفقد. الأقراص الأخرى لن تتغير."},
    {T_RESTORE_NOW, L"Restore now", L"استعادة الآن"},
    {T_PROG_RESTORE, L"Restoring drive %ls", L"جارٍ استعادة القرص %ls"},
    {T_PROG_NOTE, L"Please do not turn off the PC.", L"من فضلك لا تطفئ الجهاز."},
    {T_STARTING, L"Starting...", L"جارٍ البدء..."},
    {T_LEFT_MIN, L"%d%%   -   about %d minutes left", L"%d%%   -   باقٍ حوالي %d دقائق"},
    {T_LEFT_ONE, L"%d%%   -   about 1 minute left", L"%d%%   -   باقٍ حوالي دقيقة واحدة"},
    {T_LEFT_LESS, L"%d%%   -   less than a minute left", L"%d%%   -   باقٍ أقل من دقيقة"},
    {T_WORKING, L"Working, please wait...", L"جارٍ العمل، انتظر من فضلك..."},
    {T_DONE_TITLE, L"Done", L"تم"},
    {T_DONE_RESTORE, L"Your PC is restored. Restart to start Windows.", L"تمت استعادة جهازك. أعد التشغيل لبدء ويندوز."},
    {T_RESTART_NOW, L"Restart now", L"إعادة التشغيل الآن"},
    {T_HOME, L"Back to start", L"العودة إلى البداية"},
    {T_FAIL_TITLE, L"It did not finish", L"لم تكتمل العملية"},
    {T_FAIL_TEXT, L"Something went wrong (code %d). Details for a technician:", L"حدث خطأ (الرمز %d). تفاصيل للفني:"},
    {T_FAIL_PW, L"The restore password was not accepted.", L"لم يتم قبول كلمة مرور الاستعادة."},
    {T_FILES_TITLE, L"Your files", L"ملفاتك"},
    {T_FILES_TEXT, L"Snapshot of drive %ls from %ls. What do you want to do?", L"لقطة القرص %ls بتاريخ %ls. ماذا تريد أن تفعل؟"},
    {T_B_DELETED, L"Bring back deleted files", L"إرجاع الملفات المحذوفة"},
    {T_B_DELETED_D, L"Copies back only the files that are missing now. Nothing is overwritten.", L"ينسخ فقط الملفات المفقودة الآن. لا يتم استبدال أي ملف."},
    {T_B_COPYUSB, L"Copy files to a USB drive", L"نسخ الملفات إلى وحدة USB"},
    {T_B_COPYUSB_D, L"Copy Desktop, Documents or Pictures to another drive", L"نسخ سطح المكتب أو المستندات أو الصور إلى قرص آخر"},
    {T_DEL_TITLE, L"Bring back deleted files", L"إرجاع الملفات المحذوفة"},
    {T_DEL_LIST, L"%d files and %d folders are missing now. They will be copied back to their places:", L"%d ملفات و %d مجلدات مفقودة الآن. سيتم نسخها إلى أماكنها:"},
    {T_DEL_NONE, L"Nothing is missing. All files of this snapshot are still on the drive.", L"لا يوجد شيء مفقود. كل ملفات هذه اللقطة ما زالت على القرص."},
    {T_COPY_BACK, L"Copy them back", L"انسخها"},
    {T_PROG_DELETED, L"Copying the missing files back", L"جارٍ نسخ الملفات المفقودة"},
    {T_DONE_DELETED, L"The missing files are back in their places.", L"عادت الملفات المفقودة إلى أماكنها."},
    {T_COPY_TITLE, L"Copy files to another drive", L"نسخ الملفات إلى قرص آخر"},
    {T_COPY_WHAT, L"1. What to copy", L"1. ماذا تنسخ"},
    {T_COPY_WHERE, L"2. Copy to", L"2. النسخ إلى"},
    {T_COPY_NOW, L"Copy now", L"انسخ الآن"},
    {T_NO_TARGET, L"No other drive found. Plug in a USB drive and press Refresh.", L"لم يتم العثور على قرص آخر. وصّل وحدة USB ثم اضغط تحديث."},
    {T_NO_FOLDERS, L"No user folders found in this snapshot.", L"لا توجد مجلدات مستخدمين في هذه اللقطة."},
    {T_F_DESKTOP, L"Desktop", L"سطح المكتب"},
    {T_F_DOCUMENTS, L"Documents", L"المستندات"},
    {T_F_PICTURES, L"Pictures", L"الصور"},
    {T_F_DOWNLOADS, L"Downloads", L"التنزيلات"},
    {T_F_VIDEOS, L"Videos", L"مقاطع الفيديو"},
    {T_F_MUSIC, L"Music", L"الموسيقى"},
    {T_F_ALL, L"All files of %ls", L"كل ملفات %ls"},
    {T_FREE, L"%ls free", L"%ls متاح"},
    {T_PROG_COPY, L"Copying your files", L"جارٍ نسخ ملفاتك"},
    {T_DONE_COPY, L"Your files were copied to %ls", L"تم نسخ ملفاتك إلى %ls"},
    {T_CHOOSE_BOTH, L"Choose what to copy and where to copy it.", L"اختر ما تريد نسخه ومكان النسخ."},
    {T_HW_TITLE, L"Fix for new PC", L"إصلاح لجهاز جديد"},
    {T_HW_TEXT, L"Use this after you restored Windows onto a different PC or disk. It switches on the standard disk drivers and repairs the start-up files. The Windows version and 32/64-bit stay the same.",
                L"استخدم هذا بعد استعادة ويندوز على جهاز أو قرص مختلف. يقوم بتشغيل تعريفات الأقراص القياسية وإصلاح ملفات بدء التشغيل. يبقى إصدار ويندوز و32/64 بت كما هو."},
    {T_HW_NONE, L"No restored Windows found. Restore your PC first.", L"لم يتم العثور على ويندوز مستعاد. قم باستعادة جهازك أولاً."},
    {T_HW_DRV, L"Folder with extra drivers (optional, for example E:\\drivers):", L"مجلد تعريفات إضافية (اختياري، مثل E:\\drivers):"},
    {T_HW_CHECK, L"Check first", L"افحص أولاً"},
    {T_HW_FIX, L"Fix now", L"أصلح الآن"},
    {T_PROG_HW, L"Preparing Windows for the new PC", L"جارٍ تجهيز ويندوز للجهاز الجديد"},
    {T_DONE_HW, L"Windows is ready for the new PC. Restart to start it.", L"ويندوز جاهز للجهاز الجديد. أعد التشغيل لتشغيله."},
    {T_RS_TITLE, L"Rescue onto a new disk", L"إنقاذ على قرص جديد"},
    {T_RS_TEXT, L"Puts a snapshot (normally drive C:) onto a new or replaced disk. EVERYTHING on the chosen disk will be erased.",
                L"يضع لقطة (عادة القرص C:) على قرص جديد أو بديل. سيتم مسح كل شيء على القرص المختار."},
    {T_RS_SNAP, L"1. Snapshot", L"1. اللقطة"},
    {T_RS_DISK, L"2. New disk", L"2. القرص الجديد"},
    {T_RS_TYPE, L"Type ERASE to confirm:", L"اكتب ERASE للتأكيد:"},
    {T_RS_START, L"Start", L"ابدأ"},
    {T_RS_TYPE_ERR, L"Choose a snapshot and a disk, then type ERASE in capital letters.", L"اختر لقطة وقرصاً، ثم اكتب ERASE بأحرف كبيرة."},
    {T_PROG_RS, L"Putting Windows onto the new disk", L"جارٍ وضع ويندوز على القرص الجديد"},
    {T_DONE_RS, L"Done. Restart and start the PC from the new disk.", L"تم. أعد التشغيل وابدأ الجهاز من القرص الجديد."},
    {T_NO_DISKS, L"No other disk found. Connect the new disk and press Refresh.", L"لم يتم العثور على قرص آخر. وصّل القرص الجديد ثم اضغط تحديث."},
    {T_DISK_EMPTY, L"empty", L"فارغ"},
    {T_DISK_DATA, L"has data - will be erased", L"يحتوي على بيانات - سيتم مسحها"},
    {T_SELECT_ONE, L"Please choose one item in the list first.", L"من فضلك اختر عنصراً من القائمة أولاً."},
    {T_LOCKED, L"locked", L"مقفلة"},
    {T_NO_ARABIC, L"Arabic letters are not available on this screen (font missing).", L"Arabic letters are not available on this screen (font missing)."},
    {T_MONTHS, L"January|February|March|April|May|June|July|August|September|October|November|December",
               L"يناير|فبراير|مارس|أبريل|مايو|يونيو|يوليو|أغسطس|سبتمبر|أكتوبر|نوفمبر|ديسمبر"},
    {T_FAIL_LIC, L"Trial ended - activate to restore or take snapshots. Start Windows, open SnapKit and press Activate. Your snapshots are safe and kept.",
                 L"انتهت الفترة التجريبية - فعّل البرنامج للاستعادة أو لالتقاط اللقطات. شغّل ويندوز وافتح SnapKit واضغط تفعيل. لقطاتك آمنة ومحفوظة."},
    // sec fix 3 (H3a): the command prompt is locked for normal users
    {T_UL_TITLE, L"Technician unlock", L"فتح القفل للفني"},
    {T_UL_TEXT, L"The command prompt is only for technicians and is locked on this PC. Send this request code to Anis Ansari (anis.ansari1991@gmail.com) or your administrator and type the unlock code you get back:",
                L"موجه الأوامر للفنيين فقط وهو مقفل على هذا الجهاز. أرسل رمز الطلب هذا إلى أنيس أنصاري (anis.ansari1991@gmail.com) أو إلى المسؤول، ثم اكتب رمز فتح القفل الذي تحصل عليه:"},
    {T_UL_CODE, L"Unlock code:", L"رمز فتح القفل:"},
    {T_UL_WRONG, L"This unlock code is not valid. Check it and try again.", L"رمز فتح القفل غير صالح. تحقق منه وحاول مرة أخرى."},
    {T_UL_NOREQ, L"No request code could be made (code %d).", L"تعذر إنشاء رمز الطلب (الرمز %d)."},
    {T_UL_OPEN, L"Unlock", L"فتح القفل"},
    // sec fix 5 (H2): snapshots without this PC's seal
    {T_TR_TITLE, L"This snapshot is not sealed", L"هذه اللقطة غير مختومة"},
    {T_TR_TEXT, L"The snapshot of drive %ls from %ls has no seal from this PC (%ls). SnapKit cannot prove that nobody changed it.\n\nUse it only if this disk was always in safe hands.",
                L"لقطة القرص %ls بتاريخ %ls لا تحمل ختم هذا الجهاز (%ls). لا يستطيع SnapKit إثبات أن أحداً لم يغيّرها.\n\nاستخدمها فقط إذا كان هذا القرص دائماً في أيدٍ أمينة."},
    {T_TR_OLD, L"made by an older SnapKit", L"أُنشئت بإصدار أقدم من SnapKit"},
    {T_TR_OTHER, L"made on another PC", L"أُنشئت على جهاز آخر"},
    {T_TR_GO, L"Use it anyway", L"استخدمها رغم ذلك"},
    {T_NOT_SEALED, L"not sealed", L"غير مختومة"},
    {T_FAIL_SEAL, L"This snapshot was changed outside SnapKit. It will not be used. Choose another snapshot.", L"تم تغيير هذه اللقطة خارج SnapKit. لن يتم استخدامها. اختر لقطة أخرى."},
    {T_FAIL_UNSEALED, L"This snapshot is not sealed by this PC and was not confirmed.", L"هذه اللقطة غير مختومة من هذا الجهاز ولم يتم تأكيدها."},
};
static int g_lang = 0;
static const wchar_t* T(S id) { for (auto& r : STR) if (r.id == id) return g_lang ? r.ar : r.en; return L"?"; }
static std::wstring F(S id, ...) { wchar_t b[2048]; va_list ap; va_start(ap, id); vswprintf(b, 2048, T(id), ap); va_end(ap); return b; }

// ---------------------------------------------------------------- small helpers
static std::wstring exeDir() { wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr, p, MAX_PATH); std::wstring s = p; return s.substr(0, s.find_last_of(L'\\')); }
static bool fileExists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }
static std::wstring envOf(const wchar_t* n) { wchar_t b[MAX_PATH * 2] = {0}; return GetEnvironmentVariableW(n, b, MAX_PATH * 2) ? b : L""; }
static bool os64() {
#ifdef _WIN64
    return true;
#else
    typedef BOOL (WINAPI *F_)(HANDLE, PBOOL);
    F_ f = (F_)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    BOOL w = FALSE; if (f) f(GetCurrentProcess(), &w); return w != FALSE;
#endif
}
// The engine is snapkit64.exe / snapkit32.exe next to this exe (installed PC, tests). Only inside the restore image is it
// called snapkit.exe. Never look for snapkit.exe first: on a PC that name also matches the window app SnapKit.exe
// (Windows ignores case), which would open the app instead of running the engine.
static std::wstring enginePath() {
    std::wstring e = envOf(L"SK_ENGINE"); if (!e.empty()) return e;
    std::wstring d = exeDir(), arch = d + (os64() ? L"\\snapkit64.exe" : L"\\snapkit32.exe");
    if (fileExists(arch)) return arch;
    return d + L"\\snapkit.exe";                                            // WinPE image: System32\snapkit.exe
}
static std::wstring fromUtf8(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n); return w;
}
static std::string toUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0); WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr); return s;
}
static std::wstring quoteArg(const std::wstring& a) {
    std::wstring r = L"\"";
    for (wchar_t c : a) { if (c == L'"') r += L"\\\""; else r += c; }
    if (!r.empty() && r.back() == L'\\') r += L'\\';
    return r + L"\"";
}
static std::wstring hexPw(const std::wstring& pw) {   // given to the engine as SK_PASSWORD=hex:..., never on the command line
    std::string u = toUtf8(pw); static const wchar_t* H = L"0123456789abcdef"; std::wstring r = L"hex:";
    for (unsigned char c : u) { r += H[c >> 4]; r += H[c & 15]; }
    return r;
}
static std::vector<std::wstring> splitLines(const std::wstring& s) {
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : s) { if (c == L'\n' || c == L'\r') { if (!cur.empty()) v.push_back(cur); cur.clear(); } else cur += c; }
    if (!cur.empty()) v.push_back(cur);
    return v;
}
static std::vector<std::wstring> splitTab(const std::wstring& s) {
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : s) { if (c == L'\t') { v.push_back(cur); cur.clear(); } else cur += c; }
    v.push_back(cur); return v;
}
static std::wstring trim(const std::wstring& s) { size_t a = s.find_first_not_of(L" \t"), b = s.find_last_not_of(L" \t"); return a == std::wstring::npos ? L"" : s.substr(a, b - a + 1); }
static std::wstring sizeText(unsigned long long b) {
    wchar_t t[64];
    if (b >= (1ull << 30)) swprintf(t, 64, L"%.1f GB", b / 1073741824.0); else swprintf(t, 64, L"%.0f MB", b / 1048576.0);
    return t;
}
static std::vector<std::wstring> splitBar(const std::wstring& s) { std::vector<std::wstring> v; std::wstring c; for (wchar_t x : s) { if (x == L'|') { v.push_back(c); c.clear(); } else c += x; } v.push_back(c); return v; }
// "2026-12-15 20:05" -> "15 December 2026, 20:05" (Arabic month names in Arabic)
static std::wstring niceDate(const std::wstring& d) {
    int y = 0, mo = 0, da = 0, h = 0, mi = 0;
    if (swscanf(d.c_str(), L"%d-%d-%d %d:%d", &y, &mo, &da, &h, &mi) < 3 || mo < 1 || mo > 12) return d;
    auto m = splitBar(T(T_MONTHS));
    wchar_t b[96]; swprintf(b, 96, g_lang ? L"%d %ls %d، %02d:%02d" : L"%d %ls %d, %02d:%02d", da, m[mo - 1].c_str(), y, h, mi);
    return b;
}

// ---------------------------------------------------------------- log (selftest / auto hook)
static HANDLE g_logf = INVALID_HANDLE_VALUE;
static void logLine(const std::wstring& s) {
    if (g_logf == INVALID_HANDLE_VALUE) return;
    std::string u = toUtf8(s + L"\r\n"); DWORD w; WriteFile(g_logf, u.data(), (DWORD)u.size(), &w, nullptr); FlushFileBuffers(g_logf);
}

// ---------------------------------------------------------------- engine runner
typedef std::vector<std::pair<std::wstring, std::wstring>> EnvList;
// runs a command line, collects stdout+stderr; onChunk gets every piece as it arrives (progress)
template <class Fn>
static int runCmd(const std::wstring& cmdline, std::wstring& out, const EnvList& env, Fn onChunk, HANDLE* procOut = nullptr, DWORD* pidOut = nullptr) {
    out.clear();
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = cmdline;
    for (auto& e : env) SetEnvironmentVariableW(e.first.c_str(), e.second.c_str());
    SetEnvironmentVariableW(L"SK_GUI", L"1");
    BOOL ok = CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    for (auto& e : env) SetEnvironmentVariableW(e.first.c_str(), nullptr);   // the child has its own copy
    CloseHandle(wr); if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) { CloseHandle(rd); out = L"cannot start: " + cmdline + L" (error " + std::to_wstring(GetLastError()) + L")"; return -1; }
    if (procOut) DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), procOut, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (pidOut) *pidOut = pi.dwProcessId;
    std::string all; char b[4096]; DWORD n;
    while (ReadFile(rd, b, sizeof(b), &n, nullptr) && n) { all.append(b, n); onChunk(std::string(b, n)); }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    out = fromUtf8(all);
    return (int)code;
}
// Quick engine calls (status, lists, password check) run on a worker thread while this (UI) thread keeps handling
// window messages, so the screen never freezes and nothing the child process might wait for is blocked.
// A call that does not finish in time is ended (the child is stopped) and reported, never left hanging.
struct EngineCall { std::wstring cmd; EnvList env; std::wstring out; int rc = -1; HANDLE proc = nullptr; volatile DWORD pid = 0; };
static DWORD WINAPI engineCallThread(LPVOID p) {
    EngineCall* c = (EngineCall*)p; DWORD pid = 0;
    c->rc = runCmd(c->cmd, c->out, c->env, [](const std::string&) {}, &c->proc, &pid);
    c->pid = pid;
    return 0;
}
static bool g_inCall = false;
extern HWND g_mainWnd();
static int runEngine(const std::wstring& args, std::wstring& out, const EnvList& env = {}, DWORD timeoutSec = 180) {
    std::wstring exe = enginePath();
    if (!fileExists(exe)) { out = L"engine not found: " + exe; logLine(L"ENGINE missing " + exe); return -1; }
    logLine(L"ENGINE " + args);
    EngineCall* c = new EngineCall; c->cmd = quoteArg(exe) + L" " + args; c->env = env;
    HANDLE t = CreateThread(nullptr, 0, engineCallThread, c, 0, nullptr);
    if (!t) { delete c; out = L"cannot start a thread"; return -1; }
    bool was = g_inCall; g_inCall = true;
    DWORD t0 = GetTickCount(); int rc;
    for (;;) {
        DWORD r = MsgWaitForMultipleObjects(1, &t, FALSE, 250, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) { rc = c->rc; out = c->out; break; }
        MSG m;
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) { PostQuitMessage((int)m.wParam); break; }
            HWND mw = g_mainWnd();
            if (!mw || !IsDialogMessageW(mw, &m)) { TranslateMessage(&m); DispatchMessageW(&m); }
        }
        if (GetTickCount() - t0 > timeoutSec * 1000) {
            bool alive = c->proc && WaitForSingleObject(c->proc, 0) == WAIT_TIMEOUT;
            logLine(L"ENGINE timeout after " + std::to_wstring(timeoutSec) + L" s: " + (c->proc ? (alive ? L"engine still running - stopped" : L"engine ended but its output pipe stayed open") : L"engine process not started"));
            if (alive) TerminateProcess(c->proc, 1460);
            else CancelSynchronousIo(t);
            if (WaitForSingleObject(t, 10000) == WAIT_OBJECT_0) out = c->out;
            rc = -2; out += L"\r\n(the engine did not answer in time)";
            break;
        }
    }
    g_inCall = was;
    CloseHandle(t);
    if (c->proc) CloseHandle(c->proc);
    if (rc != -2) delete c;          // after a timeout the thread may still touch it: leave it
    logLine(L"ENGINE exit " + std::to_wstring(rc) + L" (" + std::to_wstring((GetTickCount() - t0) / 1000) + L" s)");
    return rc;
}

// ---------------------------------------------------------------- state
enum Screen { SC_HOME, SC_PASSWORD, SC_PICK, SC_CONFIRM, SC_PROGRESS, SC_DONE, SC_FAIL, SC_FILES, SC_DELPREVIEW, SC_COPY, SC_HWFIX, SC_RESCUE, SC_UNLOCK, SC_TRUST, SC_COUNT };
static const wchar_t* SCREEN_NAME[] = { L"home", L"password", L"pick", L"confirm", L"progress", L"done", L"fail", L"files", L"delpreview", L"copy", L"hwfix", L"rescue", L"unlock", L"trust" };
enum Flow { FL_NONE, FL_RESTORE, FL_FILES, FL_HWFIX, FL_RESCUE, FL_CMD };
enum {
    ID_TITLE = 1001, ID_SUB, ID_CREDIT, ID_LANG, ID_RESTART, ID_SHUTDOWN, ID_CMD,
    ID_BIG_RESTORE = 1101, ID_BIG_FILES, ID_BIG_HWFIX, ID_BIG_RESCUE,
    ID_LIST = 1201, ID_NEXT, ID_BACK, ID_EDIT, ID_INFO, ID_BAR, ID_PCT, ID_LIST2, ID_OPT1, ID_OPT2, ID_CHECK, ID_DETAILS, ID_REFRESH, ID_LABEL1, ID_LABEL2, ID_WARN, ID_REQ
};
struct Snap { std::wstring num, date, drive, label; bool locked = false; std::wstring seal; };   // seal: ok old other bad pw (sec fix 5)
struct Disk { int num = -1; std::wstring size, bus, letters, model; bool empty = false, store = false; };
static HWND g_main = nullptr;
HWND g_mainWnd() { return g_main; }
static Screen g_screen = SC_HOME;
static Flow g_flow = FL_NONE;
static bool g_boot = false, g_selftest = false, g_busy = false, g_arabicOk = true;
static int g_exitCode = 0, g_lastCode = 0, g_pwFails = 0, g_ulFails = 0;
static std::wstring g_ulReq;                  // sec fix 3: request code shown on the technician unlock screen
static std::wstring g_pwHex;                  // accepted restore password (hex) for this session
static bool g_trustOnce = false;              // sec fix 5: the user confirmed the chosen unsealed snapshot (SK_TRUST_UNVERIFIED=1)
static int g_trustDisk = -1;                  // sec fix 5: rescue: the chosen new disk while the trust screen is shown
static int g_pwState = -1;                    // -1 unknown, 0 no password set, 1 set
static std::vector<Snap> g_snaps;
static Snap g_sel;                            // chosen snapshot
static std::vector<Disk> g_disks;
static std::vector<std::pair<std::wstring, std::wstring>> g_folders;   // (shown text, snapshot path)
static std::vector<std::wstring> g_targets;    // drive roots for copy
static std::vector<std::wstring> g_hwWin;      // "E:" of offline Windows
static std::wstring g_details, g_doneText, g_progTitle, g_pctText, g_delText, g_copyDest, g_warn;
static int g_pct = -1; static DWORD g_t0 = 0; static bool g_marquee = false; static int g_marqPos = 0;
static int g_delFiles = 0, g_delDirs = 0; static std::vector<std::wstring> g_delList;
static std::wstring g_auto, g_autoKind, g_autoSel, g_autoPw, g_autoA, g_autoB;
static int g_autoStep = 0;
static int g_cw = 800, g_ch = 600; static double g_s = 1.0;
static std::wstring g_faceEn = L"Segoe UI", g_faceAr = L"Segoe UI";
static HFONT g_fTitle, g_fBig, g_fDesc, g_fNorm, g_fSmall;
static std::vector<HWND> g_ctl;
struct Desc { int id; std::wstring text; };
static std::vector<Desc> g_desc;               // second line of the big buttons
static const UINT WM_APP_PROG = WM_APP + 1, WM_APP_DONE = WM_APP + 2, WM_APP_STAGE = WM_APP + 3;
static const COLORREF C_BG = RGB(244, 246, 249), C_TEXT = RGB(28, 32, 38), C_MUTED = RGB(90, 98, 110), C_BLUE = RGB(0, 95, 184),
                      C_BLUE_HI = RGB(0, 120, 215), C_GREY = RGB(225, 229, 235), C_RED = RGB(176, 0, 32), C_GREEN = RGB(16, 124, 16);
static HBRUSH g_bgBrush;

static int Sx(int v) { return (int)(v * g_s + 0.5); }
static void focus(HWND h) { if (h && g_auto.empty()) SetFocus(h); }    // the test hook never moves the keyboard focus
static DWORD rtlEx() { return g_lang ? WS_EX_LAYOUTRTL : 0; }
static EnvList pwEnv() { EnvList e; if (!g_pwHex.empty()) e.push_back({L"SK_PASSWORD", g_pwHex}); if (g_trustOnce) e.push_back({L"SK_TRUST_UNVERIFIED", L"1"}); return e; }

// ---------------------------------------------------------------- fonts (Arabic check, private fonts from the image)
static bool faceExists(HDC dc, const std::wstring& face) {
    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, face.c_str());
    HGDIOBJ o = SelectObject(dc, f); wchar_t got[LF_FACESIZE] = {0}; GetTextFaceW(dc, LF_FACESIZE, got);
    SelectObject(dc, o); DeleteObject(f);
    return _wcsicmp(got, face.c_str()) == 0;
}
static bool faceHasArabic(HDC dc, const std::wstring& face) {
    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ARABIC_CHARSET, 0, 0, 0, 0, face.c_str());
    HGDIOBJ o = SelectObject(dc, f);
    const wchar_t* test = L"\x0627\x0644\x0639\x0631\x0628\x064A\x0629\x0633\x062A\x0646\x0643\x0647\x0640";   // alef lam ain ra ba ya ta-marbuta sin ta nun kaf ha tatweel
    WORD idx[16] = {0}; DWORD n = (DWORD)wcslen(test);
    bool ok = GetGlyphIndicesW(dc, test, (int)n, idx, GGI_MARK_NONEXISTING_GLYPHS) == n;
    for (DWORD i = 0; ok && i < n; ++i) if (idx[i] == 0xFFFF) ok = false;
    wchar_t got[LF_FACESIZE] = {0}; GetTextFaceW(dc, LF_FACESIZE, got);
    SelectObject(dc, o); DeleteObject(f);
    return ok && _wcsicmp(got, face.c_str()) == 0;
}
static int g_privFonts = 0;
static void loadPrivateFonts() {    // fonts setup / build-winpe.cmd copied into the image (System32\SnapKitFonts)
    std::wstring dir = exeDir() + L"\\SnapKitFonts";
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((dir + L"\\*.tt?").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do { if (AddFontResourceExW((dir + L"\\" + fd.cFileName).c_str(), FR_PRIVATE, nullptr) > 0) ++g_privFonts; } while (FindNextFileW(h, &fd));
    FindClose(h);
}
static void chooseFaces() {
    loadPrivateFonts();
    HDC dc = GetDC(nullptr);
    const wchar_t* cands[] = { L"Segoe UI", L"Tahoma", L"Arial", L"Microsoft Sans Serif", L"Times New Roman" };
    g_faceEn.clear(); g_faceAr.clear();
    for (auto c : cands) if (g_faceEn.empty() && faceExists(dc, c)) g_faceEn = c;
    if (g_faceEn.empty()) g_faceEn = L"MS Shell Dlg";
    bool usp = LoadLibraryW(L"usp10.dll") != nullptr;           // Arabic shaping (Uniscribe) must be in the image
    if (usp) for (auto c : cands) if (g_faceAr.empty() && faceHasArabic(dc, c)) g_faceAr = c;
    ReleaseDC(nullptr, dc);
    g_arabicOk = usp && !g_faceAr.empty() && envOf(L"SK_BOOTGUI_NOARABIC") != L"1";
    if (!g_arabicOk) g_faceAr = g_faceEn;
}
static void makeFonts() {
    for (HFONT f : { g_fTitle, g_fBig, g_fDesc, g_fNorm, g_fSmall }) if (f) DeleteObject(f);
    const std::wstring& face = g_lang ? g_faceAr : g_faceEn;
    BYTE cs = g_lang ? ARABIC_CHARSET : DEFAULT_CHARSET;
    auto mk = [&](int px, int w) { return CreateFontW(-Sx(px), 0, 0, 0, w, 0, 0, 0, cs, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face.c_str()); };
    g_fTitle = mk(30, FW_SEMIBOLD); g_fBig = mk(22, FW_SEMIBOLD); g_fDesc = mk(14, FW_NORMAL); g_fNorm = mk(17, FW_NORMAL); g_fSmall = mk(13, FW_NORMAL);
}

// ---------------------------------------------------------------- controls
static HWND ctl(const wchar_t* cls, const std::wstring& text, DWORD style, int x, int y, int w, int h, int id, HFONT f, DWORD ex = 0) {
    if (g_lang) ex |= WS_EX_RTLREADING;
    HWND c = CreateWindowExW(ex, cls, text.c_str(), WS_CHILD | WS_VISIBLE | style, x, y, w, h, g_main, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
    g_ctl.push_back(c);
    return c;
}
static HWND label(const std::wstring& t, int x, int y, int w, int h, int id, HFONT f) { return ctl(L"STATIC", t, SS_LEFT | SS_NOPREFIX, x, y, w, h, id, f); }
static HWND button(const std::wstring& t, int x, int y, int w, int h, int id, const std::wstring& desc = L"") {
    if (!desc.empty()) g_desc.push_back({id, desc});
    return ctl(L"BUTTON", t, BS_OWNERDRAW | WS_TABSTOP, x, y, w, h, id, desc.empty() ? g_fNorm : g_fBig);
}
static HWND listbox(int x, int y, int w, int h, int id) { return ctl(L"LISTBOX", L"", LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL | WS_BORDER | WS_TABSTOP, x, y, w, h, id, g_fNorm); }
static HWND edit(int x, int y, int w, int h, int id, bool pw) { return ctl(L"EDIT", L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP | (pw ? ES_PASSWORD : 0), x, y, w, h, id, g_fNorm); }
static std::wstring textOf(HWND h) { int n = GetWindowTextLengthW(h); std::wstring s(n + 1, 0); GetWindowTextW(h, &s[0], n + 1); s.resize(n); return s; }
static HWND item(int id) { return GetDlgItem(g_main, id); }
static std::wstring descOf(int id) { for (auto& d : g_desc) if (d.id == id) return d.text; return L""; }
static void clearScreen() { for (HWND h : g_ctl) DestroyWindow(h); g_ctl.clear(); g_desc.clear(); }

// common frame: title, optional sub line, credit at the bottom, Back (+ optional next button) on the nav row
static int navY() { return g_ch - Sx(36) - Sx(48); }
static void frame(const std::wstring& title, const std::wstring& sub) {
    int m = Sx(28);
    label(title, m, Sx(14), g_cw - 2 * m, Sx(44), ID_TITLE, g_fTitle);
    if (!sub.empty()) label(sub, m, Sx(62), g_cw - 2 * m, Sx(46), ID_SUB, g_fNorm);
    label(g_lang ? CREDIT_AR : CREDIT_EN, m, g_ch - Sx(30), g_cw - 2 * m, Sx(22), ID_CREDIT, g_fSmall);
}
static void navRow(bool back, const std::wstring& next, int nextId = ID_NEXT) {
    int m = Sx(28), w = Sx(200), h = Sx(46), y = navY();
    if (back) button(T(T_BACK), m, y, Sx(150), h, ID_BACK);
    if (!next.empty()) button(next, g_cw - m - w, y, w, h, nextId);
}
static int listTop(bool sub) { return sub ? Sx(116) : Sx(68); }

// ---------------------------------------------------------------- data loading (engine)
static bool loadSnaps() {
    g_snaps.clear(); std::wstring o;
    int rc = runEngine(L"list --tsv", o, pwEnv());
    for (auto& l : splitLines(o)) {
        auto c = splitTab(l);
        if (c.size() < 8 || c[0].empty() || !iswdigit(c[0][0]) || c[7] != L"1") continue;      // only complete snapshots
        Snap s; s.num = c[0]; s.date = c[1]; s.drive = c[2]; s.label = c[4]; s.locked = c[5] == L"1";
        if (c.size() >= 15) s.seal = c[14];
        g_snaps.push_back(s);
    }
    std::stable_sort(g_snaps.begin(), g_snaps.end(), [](const Snap& a, const Snap& b) { return a.date > b.date; });   // newest first
    return rc == 0;
}
static std::wstring snapText(const Snap& s) {
    std::wstring t = niceDate(s.date) + L"     " + F(T_DRIVE, s.drive.c_str());
    if (!s.label.empty()) t += L"     \u201c" + s.label + L"\u201d";
    if (s.locked) t += L"   (" + std::wstring(T(T_LOCKED)) + L")";
    if (s.seal == L"old" || s.seal == L"other") t += L"   (" + std::wstring(T(T_NOT_SEALED)) + L")";   // sec fix 5
    return t;
}
static void fillSnapList(HWND l) {
    SendMessageW(l, LB_RESETCONTENT, 0, 0);
    for (auto& s : g_snaps) SendMessageW(l, LB_ADDSTRING, 0, (LPARAM)snapText(s).c_str());
    if (!g_snaps.empty()) SendMessageW(l, LB_SETCURSEL, 0, 0);
}
static void loadDisks() {
    g_disks.clear(); std::wstring o;
    runEngine(L"disks --tsv", o);
    for (auto& l : splitLines(o)) {
        auto c = splitTab(l);
        if (c.size() < 7 || c[0].empty() || !iswdigit(c[0][0])) continue;
        Disk d; d.num = _wtoi(c[0].c_str()); d.size = sizeText(_wcstoui64(c[1].c_str(), nullptr, 10)); d.bus = c[2]; d.letters = c[4]; d.model = trim(c[6]);
        d.empty = c[5].find(L"EMPTY") != std::wstring::npos; d.store = c[5].find(L"HAS-SNAPSHOTS") != std::wstring::npos;
        bool win = c[5].find(L"WINDOWS") != std::wstring::npos;
        if (!d.store && !win) g_disks.push_back(d);      // never offer the disk with the snapshots or the running Windows
    }
}
static std::wstring diskText(const Disk& d) {
    wchar_t b[256]; swprintf(b, 256, L"Disk %d   %ls   %ls   %ls   (%ls)", d.num, d.size.c_str(), d.bus.c_str(), d.model.c_str(), d.empty ? T(T_DISK_EMPTY) : T(T_DISK_DATA));
    return b;
}
static void loadTargets(const std::wstring& exclude) {
    g_targets.clear();
    DWORD mask = GetLogicalDrives();
    wchar_t sys[MAX_PATH] = {0}; GetSystemDirectoryW(sys, MAX_PATH);
    for (int i = 2; i < 26; ++i) if (mask & (1u << i)) {
        std::wstring r = std::wstring(1, (wchar_t)(L'A' + i)) + L":\\";
        UINT t = GetDriveTypeW(r.c_str());
        if (t != DRIVE_FIXED && t != DRIVE_REMOVABLE && t != DRIVE_REMOTE) continue;
        if (towupper(sys[0]) == r[0] && g_boot) continue;                  // X: = the WinPE RAM disk
        if (!exclude.empty() && towupper(exclude[0]) == r[0]) continue;     // not the drive the files come from
        ULARGE_INTEGER fr{}; if (!GetDiskFreeSpaceExW(r.c_str(), &fr, nullptr, nullptr)) continue;
        g_targets.push_back(r);
    }
}
static std::wstring targetText(const std::wstring& r) {
    ULARGE_INTEGER fr{}; GetDiskFreeSpaceExW(r.c_str(), &fr, nullptr, nullptr);
    wchar_t name[MAX_PATH] = {0}; GetVolumeInformationW(r.c_str(), name, MAX_PATH, nullptr, nullptr, nullptr, nullptr, 0);
    UINT t = GetDriveTypeW(r.c_str());
    std::wstring s = r.substr(0, 2) + L"   " + (t == DRIVE_REMOVABLE ? L"USB   " : L"") + (*name ? std::wstring(name) + L"   " : L"") + F(T_FREE, sizeText(fr.QuadPart).c_str());
    return s;
}
static void loadFolders() {
    g_folders.clear(); std::wstring o;
    runEngine(L"files " + g_sel.num + L" \\Users --tsv", o, pwEnv());
    static const wchar_t* skip[] = { L"Public", L"Default", L"Default User", L"All Users", L"defaultuser0", L"desktop.ini" };
    struct K { S s; const wchar_t* dir; };
    static const K kinds[] = { {T_F_DESKTOP, L"Desktop"}, {T_F_DOCUMENTS, L"Documents"}, {T_F_PICTURES, L"Pictures"}, {T_F_DOWNLOADS, L"Downloads"}, {T_F_VIDEOS, L"Videos"}, {T_F_MUSIC, L"Music"} };
    for (auto& l : splitLines(o)) {
        auto c = splitTab(l);
        if (c.size() < 3 || c[0] != L"D") continue;
        bool sk = false; for (auto s : skip) if (_wcsicmp(c[2].c_str(), s) == 0) sk = true;
        if (sk) continue;
        std::wstring u = c[2];
        for (auto& k : kinds) g_folders.push_back({u + L"  \u2013  " + T(k.s), L"\\Users\\" + u + L"\\" + k.dir});
        g_folders.push_back({F(T_F_ALL, u.c_str()), L"\\Users\\" + u});
    }
    if (g_folders.empty()) {   // a data drive (no Users folder): offer the whole drive
        std::wstring o2; runEngine(L"files " + g_sel.num + L" --tsv", o2, pwEnv());
        for (auto& l : splitLines(o2)) {
            auto c = splitTab(l);
            if (c.size() < 3 || c[0] != L"D" || c[2].empty() || c[2][0] == L'$' || _wcsicmp(c[2].c_str(), L"System Volume Information") == 0 || _wcsicmp(c[2].c_str(), L"snapkit") == 0) continue;
            g_folders.push_back({c[2], L"\\" + c[2]});
        }
    }
}
static void loadHwWin() {
    g_hwWin.clear(); std::wstring o;
    runEngine(L"hwfix list", o);
    for (auto& l : splitLines(o)) {
        std::wstring t = trim(l);
        if (t.size() >= 3 && iswalpha(t[0]) && t[1] == L':' && t[2] == L' ') g_hwWin.push_back(t);
    }
}

// ---------------------------------------------------------------- screens
static void layoutHome() {
    frame(T(T_TITLE), T(T_HOME_Q));
    int m = Sx(28), gap = Sx(16), top = Sx(112);
    int bottomRow = g_ch - Sx(36) - Sx(42);
    int w = (g_cw - 2 * m - gap) / 2, h = std::min(Sx(150), (bottomRow - Sx(16) - top - gap) / 2);
    button(T(T_B_RESTORE), m, top, w, h, ID_BIG_RESTORE, T(T_B_RESTORE_D));
    button(T(T_B_FILES), m + w + gap, top, w, h, ID_BIG_FILES, T(T_B_FILES_D));
    button(T(T_B_HWFIX), m, top + h + gap, w, h, ID_BIG_HWFIX, T(T_B_HWFIX_D));
    button(T(T_B_RESCUE), m + w + gap, top + h + gap, w, h, ID_BIG_RESCUE, T(T_B_RESCUE_D));
    int bh = Sx(38), g = Sx(10), bw = (int)((g_cw - 2 * m - 3 * g) / 4.6), cw = g_cw - 2 * m - 3 * g - 3 * bw;
    HWND lb = button(T(T_LANG), m, bottomRow, bw, bh, ID_LANG);
    if (!g_arabicOk) EnableWindow(lb, FALSE);
    button(T(T_RESTART), m + (bw + g), bottomRow, bw, bh, ID_RESTART);
    button(T(T_SHUTDOWN), m + 2 * (bw + g), bottomRow, bw, bh, ID_SHUTDOWN);
    button(T(T_CMD), m + 3 * (bw + g), bottomRow, cw, bh, ID_CMD);
}
static void layoutPassword() {
    frame(T(T_PW_TITLE), T(T_PW_TEXT));
    int m = Sx(28);
    HWND e = edit(m, Sx(124), std::min(Sx(420), g_cw - 2 * m), Sx(36), ID_EDIT, true);
    label(g_pwFails ? T(T_PW_WRONG) : L"", m, Sx(170), g_cw - 2 * m, Sx(28), ID_WARN, g_fNorm);
    navRow(true, T(T_OK));
    focus(e);
}
static void layoutPick() {
    std::wstring sub = g_warn.empty() ? T(T_PICK_TEXT) : g_warn;
    frame(T(T_PICK_TITLE), g_snaps.empty() ? T(T_NO_SNAPS) : sub);
    int m = Sx(28), top = listTop(true);
    HWND l = listbox(m, top, g_cw - 2 * m, navY() - Sx(14) - top, ID_LIST);
    fillSnapList(l);
    navRow(true, T(T_NEXT));
    int w = Sx(170); button(T(T_REFRESH), (g_cw - w) / 2, navY(), w, Sx(46), ID_REFRESH);
    focus(l);
}
static void layoutConfirm() {
    frame(T(T_CONF_TITLE), L"");
    int m = Sx(28);
    std::wstring d = niceDate(g_sel.date);
    label(F(T_CONF_TEXT, g_sel.drive.c_str(), d.c_str(), g_sel.drive.c_str()), m, Sx(74), g_cw - 2 * m, navY() - Sx(90), ID_INFO, g_fNorm);
    navRow(true, T(T_RESTORE_NOW));
    focus(item(ID_BACK));             // the safe button has the keyboard focus
}
static void layoutProgress() {
    frame(g_progTitle, T(T_PROG_NOTE));
    int m = Sx(28);
    ctl(L"STATIC", L"", SS_OWNERDRAW, m, Sx(150), g_cw - 2 * m, Sx(34), ID_BAR, g_fNorm);
    label(g_pctText.empty() ? T(T_STARTING) : g_pctText, m, Sx(196), g_cw - 2 * m, Sx(30), ID_PCT, g_fNorm);
}
static void layoutDone() {
    frame(T(T_DONE_TITLE), L"");
    int m = Sx(28);
    label(g_doneText, m, Sx(80), g_cw - 2 * m, navY() - Sx(100), ID_INFO, g_fBig);
    bool restart = g_flow == FL_RESTORE || g_flow == FL_HWFIX || g_flow == FL_RESCUE;
    int w = Sx(220), h = Sx(46), y = navY();
    button(T(T_HOME), m, y, w, h, ID_BACK);
    if (restart) button(T(T_RESTART_NOW), g_cw - m - w, y, w, h, ID_RESTART);
    focus(item(restart ? ID_RESTART : ID_BACK));
}
static void layoutFail() {
    frame(T(T_FAIL_TITLE), g_lastCode == 20 ? T(T_FAIL_PW) : (g_lastCode >= 80 && g_lastCode <= 89) ? T(T_FAIL_LIC) :
          g_lastCode == 47 ? T(T_FAIL_SEAL) : g_lastCode == 46 ? T(T_FAIL_UNSEALED) : F(T_FAIL_TEXT, g_lastCode));   // 0.7: licence / trial stop; sec fix 5
    int m = Sx(28), top = listTop(true);
    HWND e = ctl(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_BORDER, m, top, g_cw - 2 * m, navY() - Sx(14) - top, ID_DETAILS, g_fSmall);
    std::wstring t; for (auto& l : splitLines(g_details)) t += l + L"\r\n";
    if (t.size() > 6000) t = t.substr(t.size() - 6000);
    SetWindowTextW(e, t.c_str());
    SendMessageW(e, EM_SETSEL, t.size(), t.size()); SendMessageW(e, EM_SCROLLCARET, 0, 0);
    int w = Sx(220); button(T(T_HOME), m, navY(), w, Sx(46), ID_BACK);
}
static void layoutFiles() {
    std::wstring d = niceDate(g_sel.date);
    frame(T(T_FILES_TITLE), F(T_FILES_TEXT, g_sel.drive.c_str(), d.c_str()));
    int m = Sx(28), gap = Sx(16), top = Sx(124), w = (g_cw - 2 * m - gap) / 2, h = std::min(Sx(170), navY() - Sx(20) - top);
    button(T(T_B_DELETED), m, top, w, h, ID_OPT1, T(T_B_DELETED_D));
    button(T(T_B_COPYUSB), m + w + gap, top, w, h, ID_OPT2, T(T_B_COPYUSB_D));
    navRow(true, L"");
}
static void layoutDelPreview() {
    frame(T(T_DEL_TITLE), g_delFiles + g_delDirs ? F(T_DEL_LIST, g_delFiles, g_delDirs) : T(T_DEL_NONE));
    int m = Sx(28), top = listTop(true);
    HWND l = listbox(m, top, g_cw - 2 * m, navY() - Sx(14) - top, ID_LIST);
    for (size_t i = 0; i < g_delList.size() && i < 3000; ++i) SendMessageW(l, LB_ADDSTRING, 0, (LPARAM)g_delList[i].c_str());
    navRow(true, g_delFiles + g_delDirs ? T(T_COPY_BACK) : L"");
}
static void layoutCopy() {
    frame(T(T_COPY_TITLE), g_warn);
    int m = Sx(28), top = Sx(116), lh = Sx(26), avail = navY() - Sx(14) - top;
    int h1 = (avail - 2 * lh - Sx(10)) * 6 / 10, h2 = avail - 2 * lh - Sx(10) - h1;
    label(T(T_COPY_WHAT), m, top, g_cw - 2 * m, lh, ID_LABEL1, g_fNorm);
    HWND l1 = listbox(m, top + lh, g_cw - 2 * m, h1, ID_LIST);
    for (auto& f : g_folders) SendMessageW(l1, LB_ADDSTRING, 0, (LPARAM)f.first.c_str());
    if (g_folders.empty()) SendMessageW(l1, LB_ADDSTRING, 0, (LPARAM)T(T_NO_FOLDERS)); else SendMessageW(l1, LB_SETCURSEL, 0, 0);
    int y2 = top + lh + h1 + Sx(10);
    label(T(T_COPY_WHERE), m, y2, g_cw - 2 * m, lh, ID_LABEL2, g_fNorm);
    HWND l2 = listbox(m, y2 + lh, g_cw - 2 * m, h2, ID_LIST2);
    for (auto& t : g_targets) SendMessageW(l2, LB_ADDSTRING, 0, (LPARAM)targetText(t).c_str());
    if (g_targets.empty()) SendMessageW(l2, LB_ADDSTRING, 0, (LPARAM)T(T_NO_TARGET));
    navRow(true, T(T_COPY_NOW));
    int w = Sx(170); button(T(T_REFRESH), (g_cw - w) / 2, navY(), w, Sx(46), ID_REFRESH);
    focus(l1);
}
static void layoutHwfix() {
    frame(T(T_HW_TITLE), L"");
    int m = Sx(28), y = Sx(64);
    label(T(T_HW_TEXT), m, y, g_cw - 2 * m, Sx(66), ID_INFO, g_fDesc);
    y += Sx(70);
    int lh = Sx(70);
    HWND l = listbox(m, y, g_cw - 2 * m, lh, ID_LIST);
    for (auto& w : g_hwWin) SendMessageW(l, LB_ADDSTRING, 0, (LPARAM)w.c_str());
    if (g_hwWin.empty()) SendMessageW(l, LB_ADDSTRING, 0, (LPARAM)T(T_HW_NONE)); else SendMessageW(l, LB_SETCURSEL, 0, 0);
    y += lh + Sx(6);
    label(T(T_HW_DRV), m, y, g_cw - 2 * m, Sx(24), ID_LABEL1, g_fDesc); y += Sx(24);
    edit(m, y, g_cw - 2 * m, Sx(30), ID_EDIT, false); y += Sx(36);
    ctl(L"EDIT", g_details, ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_BORDER, m, y, g_cw - 2 * m, std::max(Sx(20), navY() - Sx(10) - y), ID_DETAILS, g_fSmall);
    navRow(true, T(T_HW_FIX));
    int w = Sx(170); button(T(T_HW_CHECK), (g_cw - w) / 2, navY(), w, Sx(46), ID_CHECK);
    if (g_hwWin.empty()) { EnableWindow(item(ID_NEXT), FALSE); EnableWindow(item(ID_CHECK), FALSE); }
}
static void layoutRescue() {
    frame(T(T_RS_TITLE), L"");
    int m = Sx(28), y = Sx(62);
    label(T(T_RS_TEXT), m, y, g_cw - 2 * m, Sx(44), ID_INFO, g_fDesc); y += Sx(46);
    int lh = Sx(24), avail = navY() - Sx(14) - y - 2 * lh - Sx(44);
    int h1 = avail / 2, h2 = avail - h1;
    label(T(T_RS_SNAP), m, y, g_cw - 2 * m, lh, ID_LABEL1, g_fNorm); y += lh;
    HWND l1 = listbox(m, y, g_cw - 2 * m, h1, ID_LIST); y += h1 + Sx(4);
    fillSnapList(l1);
    for (size_t i = 0; i < g_snaps.size(); ++i) if (_wcsicmp(g_snaps[i].drive.c_str(), L"C:") == 0) { SendMessageW(l1, LB_SETCURSEL, i, 0); break; }
    label(T(T_RS_DISK), m, y, g_cw - 2 * m, lh, ID_LABEL2, g_fNorm); y += lh;
    HWND l2 = listbox(m, y, g_cw - 2 * m, h2, ID_LIST2); y += h2 + Sx(8);
    for (auto& d : g_disks) SendMessageW(l2, LB_ADDSTRING, 0, (LPARAM)diskText(d).c_str());
    if (g_disks.empty()) SendMessageW(l2, LB_ADDSTRING, 0, (LPARAM)T(T_NO_DISKS));
    int tw = std::min(Sx(300), (g_cw - 2 * m) / 2);
    label(g_warn.empty() ? T(T_RS_TYPE) : g_warn, m, y + Sx(6), g_cw - 2 * m - tw - Sx(10), Sx(30), ID_WARN, g_fDesc);
    edit(g_cw - m - tw, y, tw, Sx(32), ID_EDIT, false);
    navRow(true, T(T_RS_START));
    int w = Sx(170); button(T(T_REFRESH), (g_cw - w) / 2, navY(), w, Sx(46), ID_REFRESH);
}
// sec fix 3 (H3a): no restore password set -> the command prompt needs a technician unlock code (signed by the vendor)
static void layoutUnlock() {
    frame(T(T_UL_TITLE), L"");
    int m = Sx(28), y = Sx(64);
    label(T(T_UL_TEXT), m, y, g_cw - 2 * m, Sx(88), ID_INFO, g_fDesc); y += Sx(92);
    label(g_ulReq, m, y, g_cw - 2 * m, Sx(34), ID_REQ, g_fBig); y += Sx(42);
    label(T(T_UL_CODE), m, y, g_cw - 2 * m, Sx(26), ID_LABEL1, g_fNorm); y += Sx(28);
    HWND e = edit(m, y, g_cw - 2 * m, Sx(34), ID_EDIT, false); y += Sx(40);
    label(g_ulFails ? T(T_UL_WRONG) : L"", m, y, g_cw - 2 * m, Sx(28), ID_WARN, g_fNorm);
    navRow(true, T(T_UL_OPEN));
    focus(e);
}
// sec fix 5 (H2): the chosen snapshot has no seal from this PC - say so plainly, the safe button (Back) has the focus
static void layoutTrust() {
    frame(T(T_TR_TITLE), L"");
    int m = Sx(28);
    std::wstring d = niceDate(g_sel.date);
    label(F(T_TR_TEXT, g_sel.drive.c_str(), d.c_str(), T(g_sel.seal == L"other" ? T_TR_OTHER : T_TR_OLD)), m, Sx(74), g_cw - 2 * m, navY() - Sx(90), ID_INFO, g_fNorm);
    navRow(true, T(T_TR_GO));
    focus(item(ID_BACK));
}
static void show(Screen s) {
    g_screen = s;
    clearScreen();
    makeFonts();
    switch (s) {
    case SC_HOME: layoutHome(); break;
    case SC_PASSWORD: layoutPassword(); break;
    case SC_PICK: layoutPick(); break;
    case SC_CONFIRM: layoutConfirm(); break;
    case SC_PROGRESS: layoutProgress(); break;
    case SC_DONE: layoutDone(); break;
    case SC_FAIL: layoutFail(); break;
    case SC_FILES: layoutFiles(); break;
    case SC_DELPREVIEW: layoutDelPreview(); break;
    case SC_COPY: layoutCopy(); break;
    case SC_HWFIX: layoutHwfix(); break;
    case SC_RESCUE: layoutRescue(); break;
    case SC_UNLOCK: layoutUnlock(); break;
    case SC_TRUST: layoutTrust(); break;
    default: break;
    }
    if (g_screen == SC_HOME) focus(item(ID_BIG_RESTORE));
    InvalidateRect(g_main, nullptr, TRUE);
    logLine(L"SCREEN " + std::wstring(SCREEN_NAME[s]) + (g_lang ? L" ar" : L" en"));
}
static void setLanguage(int lang) {
    if (lang == 1 && !g_arabicOk) return;
    g_lang = lang;
    LONG_PTR ex = GetWindowLongPtrW(g_main, GWL_EXSTYLE);
    ex = lang ? (ex | WS_EX_LAYOUTRTL) : (ex & ~(LONG_PTR)WS_EX_LAYOUTRTL);
    SetWindowLongPtrW(g_main, GWL_EXSTYLE, ex);
    SetWindowTextW(g_main, (std::wstring(T(T_TITLE)) + L" " + SK_BOOT_VER + L" - " + (lang ? CREDIT_AR : CREDIT_EN)).c_str());
    show(g_screen == SC_PROGRESS ? SC_PROGRESS : g_screen);
}

// ---------------------------------------------------------------- jobs (background thread)
struct Job { std::wstring cmd; EnvList env; bool marquee; };
static DWORD WINAPI jobThread(LPVOID p) {
    Job* j = (Job*)p; std::wstring out; std::string tail;
    int rc = runCmd(j->cmd, out, j->env, [&](const std::string& chunk) {
        tail += chunk; if (tail.size() > 400) tail.erase(0, tail.size() - 400);
        // progress: the last "NN%" in the stream (engine prints "\r  NN%")
        int pct = -1;
        for (size_t i = 0; i < tail.size(); ++i) if (tail[i] == '%' && i > 0 && isdigit((unsigned char)tail[i - 1])) {
            size_t k = i; while (k > 0 && isdigit((unsigned char)tail[k - 1]) && i - k < 3) --k;
            int v = atoi(tail.substr(k, i - k).c_str()); if (v >= 0 && v <= 100) pct = v;
        }
        if (pct >= 0) PostMessageW(g_main, WM_APP_PROG, (WPARAM)pct, 0);
        size_t st = tail.rfind("] ");    // rescue.cmd stages "[2/4] Restoring ..."
        if (st != std::string::npos && st >= 4 && tail[st - 4] == '[') { size_t e = tail.find_first_of("\r\n", st); if (e != std::string::npos) PostMessageW(g_main, WM_APP_STAGE, 0, (LPARAM)new std::wstring(fromUtf8(tail.substr(st - 4, e - st + 4)))); }
    });
    PostMessageW(g_main, WM_APP_DONE, (WPARAM)rc, (LPARAM)new std::wstring(out));
    delete j;
    return 0;
}
static void startJob(const std::wstring& title, const std::wstring& cmd, bool marquee) {
    g_busy = true; g_progTitle = title; g_pct = -1; g_pctText.clear(); g_marquee = marquee; g_t0 = GetTickCount();
    logLine(L"JOB " + cmd.substr(cmd.find(L' ') == std::wstring::npos ? 0 : cmd.find(L' ') + 1));
    show(SC_PROGRESS);
    if (marquee) SetTimer(g_main, 2, 60, nullptr);
    Job* j = new Job{cmd, pwEnv(), marquee};
    HANDLE t = CreateThread(nullptr, 0, jobThread, j, 0, nullptr);
    if (t) CloseHandle(t);
}
static std::wstring engineCmd(const std::wstring& args) { return quoteArg(enginePath()) + L" " + args; }
static std::wstring restoreCmd(const Snap& s) { return engineCmd(L"restore " + s.num + L" --target auto --yes"); }
static std::wstring rescueCmd(const Snap& s, int disk) {
    wchar_t sys[MAX_PATH] = {0}; GetSystemDirectoryW(sys, MAX_PATH);
    return quoteArg(std::wstring(sys) + L"\\cmd.exe") + L" /c \"\"" + exeDir() + L"\\rescue.cmd\" /auto " + s.num + L" " + std::to_wstring(disk) + L"\"";
}
static std::wstring hwfixArgs(const std::wstring& drive, const std::wstring& drivers, bool dry) {
    std::wstring a = L"hwfix " + drive; if (!drivers.empty()) a += L" --drivers " + quoteArg(drivers);
    return a + (dry ? L" --dryrun" : L" --yes");
}
static std::wstring copyDestFor(const std::wstring& root, const Snap& s) {
    std::wstring d = s.date; for (auto& c : d) if (c == L':') c = L'-'; else if (c == L' ') c = L'_';
    return root.substr(0, 2) + L"\\SnapKit copy " + d;
}

// ---------------------------------------------------------------- flow
static void goPick();
static void afterPassword() {
    switch (g_flow) {
    case FL_RESTORE: case FL_FILES: goPick(); break;
    case FL_HWFIX: g_details.clear(); loadHwWin(); show(SC_HWFIX); break;
    case FL_RESCUE: g_warn.clear(); loadSnaps(); loadDisks(); show(SC_RESCUE); break;
    case FL_CMD: g_exitCode = 12; DestroyWindow(g_main); break;
    default: show(SC_HOME); break;
    }
}
static void startFlow(Flow f) {
    g_flow = f; g_trustOnce = false; g_trustDisk = -1;   // sec fix 5: a confirmation is for one chosen snapshot only
    if (g_pwState < 0) { std::wstring o; g_pwState = runEngine(L"password status", o) == 0 ? 1 : 0; }
    if (f == FL_CMD) {   // sec fix 3 (H3a): never a command prompt without the restore password or a technician unlock code
        if (g_pwState == 1) { g_pwHex.clear(); g_pwFails = 0; show(SC_PASSWORD); return; }   // always typed again for the prompt
        std::wstring o; int rc = runEngine(L"boot-unlock request", o);
        g_ulReq.clear();
        for (auto& l : splitLines(o)) if (l.rfind(L"Request code: ", 0) == 0) g_ulReq = trim(l.substr(14));
        logLine(L"UNLOCK request " + (g_ulReq.empty() ? L"(none)" : g_ulReq));
        if (rc != 0 || g_ulReq.empty()) { g_lastCode = rc ? rc : 22; g_details = o; show(SC_FAIL); if (HWND sb = item(ID_SUB)) SetWindowTextW(sb, F(T_UL_NOREQ, g_lastCode).c_str()); return; }
        g_ulFails = 0; show(SC_UNLOCK); return;
    }
    if (g_pwState == 1 && g_pwHex.empty()) { g_pwFails = 0; show(SC_PASSWORD); return; }
    afterPassword();
}
static void onUnlockOk() {
    std::wstring code = trim(textOf(item(ID_EDIT))), o;
    if (code.empty()) return;
    bool okChars = code.size() <= 200;
    for (wchar_t c : code) if (!(iswalnum(c) && c < 128) && c != L'-' && c != L' ') okChars = false;
    int rc = okChars ? runEngine(L"boot-unlock apply " + quoteArg(code), o) : 31;
    logLine(L"UNLOCK " + std::wstring(rc == 0 ? L"accepted" : L"refused"));
    if (rc == 0) { g_exitCode = 12; DestroyWindow(g_main); return; }
    ++g_ulFails; g_lastCode = rc;
    if (g_ulFails >= 3) Sleep(3000);
    show(SC_UNLOCK);
}
static void goPick() { g_warn.clear(); loadSnaps(); show(SC_PICK); }
static void onPasswordOk() {
    std::wstring pw = textOf(item(ID_EDIT));
    if (pw.empty()) return;
    std::wstring hex = hexPw(pw), o;
    SetWindowTextW(item(ID_EDIT), L""); pw.assign(pw.size(), L'\0');
    int rc = runEngine(L"password check", o, {{L"SK_PASSWORD", hex}});
    logLine(L"PASSWORD check " + std::wstring(rc == 0 ? L"accepted" : L"refused"));
    if (rc == 0) { g_pwHex = hex; afterPassword(); return; }
    ++g_pwFails; g_lastCode = rc;
    if (g_pwFails >= 5) Sleep(3000);
    show(SC_PASSWORD);
}
static int curSel(int id) { HWND l = item(id); return l ? (int)SendMessageW(l, LB_GETCURSEL, 0, 0) : -1; }
static void onNext() {
    switch (g_screen) {
    case SC_PASSWORD: onPasswordOk(); break;
    case SC_UNLOCK: onUnlockOk(); break;
    case SC_PICK: {
        int i = curSel(ID_LIST);
        if (i < 0 || i >= (int)g_snaps.size()) { g_warn = g_snaps.empty() ? L"" : T(T_SELECT_ONE); show(SC_PICK); return; }
        g_sel = g_snaps[i]; g_trustOnce = false; g_trustDisk = -1;
        if (g_sel.seal == L"bad") { g_lastCode = 47; g_details = L"snapshot " + g_sel.num + L": seal does not match"; show(SC_FAIL); return; }   // sec fix 5
        if (g_sel.seal == L"old" || g_sel.seal == L"other") { show(SC_TRUST); return; }
        if (g_flow == FL_RESTORE) show(SC_CONFIRM); else show(SC_FILES);
        break;
    }
    case SC_TRUST:          // sec fix 5: the user chose "Use it anyway" for this one snapshot
        g_trustOnce = true;
        logLine(L"TRUST confirmed for snapshot " + g_sel.num);
        if (g_flow == FL_RESCUE && g_trustDisk >= 0 && g_trustDisk < (int)g_disks.size()) { startJob(T(T_PROG_RS), rescueCmd(g_sel, g_disks[g_trustDisk].num), false); break; }
        if (g_flow == FL_RESTORE) show(SC_CONFIRM); else show(SC_FILES);
        break;
    case SC_CONFIRM: startJob(F(T_PROG_RESTORE, g_sel.drive.c_str()), restoreCmd(g_sel), false); break;
    case SC_DELPREVIEW: startJob(T(T_PROG_DELETED), engineCmd(L"restore-deleted " + g_sel.num + L" --yes"), true); break;
    case SC_COPY: {
        int a = curSel(ID_LIST), b = curSel(ID_LIST2);
        if (a < 0 || a >= (int)g_folders.size() || b < 0 || b >= (int)g_targets.size()) { g_warn = T(T_CHOOSE_BOTH); show(SC_COPY); return; }
        g_copyDest = copyDestFor(g_targets[b], g_sel);
        startJob(T(T_PROG_COPY), engineCmd(L"extract " + g_sel.num + L" " + quoteArg(g_folders[a].second) + L" " + quoteArg(g_copyDest)), true);
        break;
    }
    case SC_HWFIX: {
        int i = curSel(ID_LIST); if (i < 0 || i >= (int)g_hwWin.size()) return;
        startJob(T(T_PROG_HW), engineCmd(hwfixArgs(g_hwWin[i].substr(0, 2), trim(textOf(item(ID_EDIT))), false)), true);
        break;
    }
    case SC_RESCUE: {
        int a = curSel(ID_LIST), b = curSel(ID_LIST2);
        if (a < 0 || a >= (int)g_snaps.size() || b < 0 || b >= (int)g_disks.size() || textOf(item(ID_EDIT)) != L"ERASE") { g_warn = T(T_RS_TYPE_ERR); show(SC_RESCUE); return; }
        g_sel = g_snaps[a]; g_trustOnce = false; g_trustDisk = -1;
        if (g_sel.seal == L"bad") { g_lastCode = 47; g_details = L"snapshot " + g_sel.num + L": seal does not match"; show(SC_FAIL); return; }   // sec fix 5
        if (g_sel.seal == L"old" || g_sel.seal == L"other") { g_trustDisk = b; show(SC_TRUST); return; }
        startJob(T(T_PROG_RS), rescueCmd(g_sel, g_disks[b].num), false);
        break;
    }
    default: break;
    }
}
static void onBack() {
    if (g_busy) return;
    switch (g_screen) {
    case SC_CONFIRM: case SC_FILES: show(SC_PICK); break;
    case SC_TRUST: g_trustOnce = false; if (g_flow == FL_RESCUE) { g_warn.clear(); show(SC_RESCUE); } else show(SC_PICK); break;   // sec fix 5
    case SC_DELPREVIEW: case SC_COPY: g_warn.clear(); show(SC_FILES); break;
    case SC_HOME: break;
    default: g_flow = FL_NONE; g_warn.clear(); show(SC_HOME); break;
    }
}
static void onDeletedPreview() {
    std::wstring o; int rc = runEngine(L"restore-deleted " + g_sel.num + L" --preview --tsv", o, pwEnv(), 900);
    g_delFiles = g_delDirs = 0; g_delList.clear();
    if (rc != 0) { g_lastCode = rc; g_details = o; g_flow = FL_FILES; show(SC_FAIL); return; }
    for (auto& l : splitLines(o)) {
        auto c = splitTab(l);
        if (c.size() < 3 || c[0] != L"D") continue;
        if (c[1] == L"D") ++g_delDirs; else ++g_delFiles;
        g_delList.push_back(g_sel.drive + L"\\" + c[2]);
    }
    show(SC_DELPREVIEW);
}
static void onCopyScreen() { g_warn.clear(); loadFolders(); loadTargets(g_boot ? L"" : g_sel.drive); show(SC_COPY); }
static void onHwCheck() {
    int i = curSel(ID_LIST); if (i < 0 || i >= (int)g_hwWin.size()) return;
    std::wstring drv = trim(textOf(item(ID_EDIT))), o;
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    runEngine(hwfixArgs(g_hwWin[i].substr(0, 2), drv, true), o, {}, 600);
    g_details = o;
    show(SC_HWFIX);
    SetWindowTextW(item(ID_EDIT), drv.c_str());
}
static void onJobDone(int rc, const std::wstring& out) {
    g_busy = false; KillTimer(g_main, 2);
    g_lastCode = rc; g_details = out;
    logLine(L"RESULT " + std::to_wstring(rc));
    if (rc != 0) { show(SC_FAIL); return; }
    switch (g_flow) {
    case FL_RESTORE: g_doneText = T(T_DONE_RESTORE); break;
    case FL_HWFIX: g_doneText = T(T_DONE_HW); break;
    case FL_RESCUE: g_doneText = T(T_DONE_RS); break;
    default: g_doneText = g_screen == SC_PROGRESS && !g_copyDest.empty() && g_progTitle == T(T_PROG_COPY) ? F(T_DONE_COPY, g_copyDest.c_str()) : T(T_DONE_DELETED); break;
    }
    show(SC_DONE);
}
static void onProgress(int pct) {
    if (pct <= g_pct && g_pct >= 0) return;
    g_pct = pct;
    DWORD el = GetTickCount() - g_t0;
    if (pct <= 0) g_pctText = L"0%";
    else {
        double left = el / 1000.0 * (100 - pct) / pct;
        int mins = (int)(left / 60 + 0.5);
        g_pctText = left < 50 ? F(T_LEFT_LESS, pct) : mins <= 1 ? F(T_LEFT_ONE, pct) : F(T_LEFT_MIN, pct, mins);
    }
    if (pct >= 100) g_pctText = F(T_LEFT_LESS, 100);
    if (HWND p = item(ID_PCT)) SetWindowTextW(p, g_pctText.c_str());
    if (HWND b = item(ID_BAR)) InvalidateRect(b, nullptr, FALSE);
    logLine(L"PROGRESS " + std::to_wstring(pct) + L" | " + g_pctText);
}

// ---------------------------------------------------------------- painting
static void drawButton(DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC; RECT r = d->rcItem;
    bool big = !descOf((int)d->CtlID).empty(), dis = (d->itemState & ODS_DISABLED) != 0, foc = (d->itemState & ODS_FOCUS) != 0, sel = (d->itemState & ODS_SELECTED) != 0;
    bool primary = big || d->CtlID == ID_NEXT || (d->CtlID == ID_RESTART && g_screen == SC_DONE);
    COLORREF bg = dis ? RGB(236, 238, 241) : primary ? (sel ? C_BLUE : C_BLUE_HI) : (sel ? RGB(205, 210, 218) : C_GREY);
    if (d->CtlID == ID_CMD) bg = dis ? RGB(236, 238, 241) : (sel ? RGB(205, 210, 218) : RGB(234, 236, 240));
    COLORREF fg = dis ? RGB(160, 165, 172) : primary ? RGB(255, 255, 255) : C_TEXT;
    HBRUSH br = CreateSolidBrush(bg); HPEN pen = CreatePen(PS_SOLID, foc ? Sx(3) : 1, foc ? RGB(20, 20, 20) : bg);
    HGDIOBJ ob = SelectObject(dc, br), op = SelectObject(dc, pen);
    FillRect(dc, &r, g_bgBrush);
    RoundRect(dc, r.left + 1, r.top + 1, r.right - 1, r.bottom - 1, Sx(12), Sx(12));
    SelectObject(dc, ob); SelectObject(dc, op); DeleteObject(br); DeleteObject(pen);
    SetBkMode(dc, TRANSPARENT); SetTextColor(dc, fg);
    UINT rtl = g_lang ? DT_RTLREADING : 0;
    std::wstring t = textOf(d->hwndItem), ds = descOf((int)d->CtlID);
    RECT in = r; InflateRect(&in, -Sx(14), -Sx(8));
    if (big) {
        RECT a = in, b = in;
        HGDIOBJ of = SelectObject(dc, g_fBig);
        DrawTextW(dc, t.c_str(), -1, &a, DT_CENTER | DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX | rtl);
        SelectObject(dc, g_fDesc);
        DrawTextW(dc, ds.c_str(), -1, &b, DT_CENTER | DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX | rtl);
        int th = (a.bottom - a.top) + Sx(8) + (b.bottom - b.top), y = in.top + std::max(0, ((int)(in.bottom - in.top) - th) / 2);
        RECT ra = { in.left, y, in.right, y + (a.bottom - a.top) }, rb = { in.left, ra.bottom + Sx(8), in.right, in.bottom };
        SelectObject(dc, g_fBig); DrawTextW(dc, t.c_str(), -1, &ra, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX | rtl);
        SetTextColor(dc, dis ? fg : RGB(225, 236, 250));
        SelectObject(dc, g_fDesc); DrawTextW(dc, ds.c_str(), -1, &rb, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX | rtl);
        SelectObject(dc, of);
    } else {
        in = r; InflateRect(&in, -Sx(10), -Sx(4));
        HGDIOBJ of = SelectObject(dc, (d->CtlID == ID_CMD || d->CtlID == ID_LANG || (d->CtlID == ID_RESTART && g_screen == SC_HOME) || d->CtlID == ID_SHUTDOWN) ? g_fDesc : g_fNorm);
        DrawTextW(dc, t.c_str(), -1, &in, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX | rtl);
        SelectObject(dc, of);
    }
}
static void drawBar(DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC; RECT r = d->rcItem;
    HBRUSH back = CreateSolidBrush(RGB(214, 220, 228)), fill = CreateSolidBrush(C_GREEN);
    FillRect(dc, &r, back);
    RECT f = r;
    if (g_marquee) { int w = (r.right - r.left) / 4, span = (r.right - r.left) + w; int x = r.left - w + (g_marqPos % span); f.left = std::max(r.left, (LONG)x); f.right = std::min(r.right, (LONG)(x + w)); }
    else f.right = r.left + (LONG)((r.right - r.left) * (double)std::max(0, g_pct) / 100.0);
    if (f.right > f.left) FillRect(dc, &f, fill);
    DeleteObject(back); DeleteObject(fill);
}

// ---------------------------------------------------------------- window
static LRESULT CALLBACK MainProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_COMMAND: {
        int id = LOWORD(w), code = HIWORD(w);
        if (id == IDCANCEL) { onBack(); return 0; }
        if (id == IDOK) { if (g_screen == SC_PASSWORD || g_screen == SC_UNLOCK || GetFocus() == item(ID_EDIT)) onNext(); else { HWND f = GetFocus(); if (f && GetParent(f) == h) SendMessageW(f, BM_CLICK, 0, 0); } return 0; }
        if ((id == ID_LIST || id == ID_LIST2) && code == LBN_DBLCLK && id == ID_LIST && (g_screen == SC_PICK)) { onNext(); return 0; }
        if (code != BN_CLICKED && code != 0) return 0;
        if (g_busy || g_inCall) return 0;
        switch (id) {
        case ID_BIG_RESTORE: startFlow(FL_RESTORE); break;
        case ID_BIG_FILES: startFlow(FL_FILES); break;
        case ID_BIG_HWFIX: startFlow(FL_HWFIX); break;
        case ID_BIG_RESCUE: startFlow(FL_RESCUE); break;
        case ID_CMD: startFlow(FL_CMD); break;
        case ID_LANG: setLanguage(g_lang ? 0 : 1); break;
        case ID_RESTART: g_exitCode = 10; DestroyWindow(h); break;
        case ID_SHUTDOWN: g_exitCode = 11; DestroyWindow(h); break;
        case ID_NEXT: onNext(); break;
        case ID_BACK: if (g_screen == SC_DONE || g_screen == SC_FAIL) { g_flow = FL_NONE; show(SC_HOME); } else onBack(); break;
        case ID_OPT1: onDeletedPreview(); break;
        case ID_OPT2: onCopyScreen(); break;
        case ID_CHECK: onHwCheck(); break;
        case ID_REFRESH:
            if (g_screen == SC_PICK) goPick();
            else if (g_screen == SC_COPY) onCopyScreen();
            else if (g_screen == SC_RESCUE) { g_warn.clear(); loadSnaps(); loadDisks(); show(SC_RESCUE); }
            break;
        default: break;
        }
        return 0;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT* d = (DRAWITEMSTRUCT*)l;
        if (d->CtlID == ID_BAR) drawBar(d); else drawButton(d);
        return TRUE;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w; HWND c = (HWND)l; int id = GetDlgCtrlID(c);
        SetBkColor(dc, C_BG);
        SetTextColor(dc, id == ID_TITLE ? C_BLUE : id == ID_CREDIT ? C_MUTED : id == ID_WARN ? C_RED : C_TEXT);
        if (id == ID_DETAILS) { SetBkColor(dc, RGB(255, 255, 255)); return (LRESULT)GetStockObject(WHITE_BRUSH); }
        return (LRESULT)g_bgBrush;
    }
    case WM_ERASEBKGND: { RECT r; GetClientRect(h, &r); FillRect((HDC)w, &r, g_bgBrush); return 1; }
    case WM_TIMER:
        if (w == 2 && g_marquee) { g_marqPos += Sx(8); if (HWND b = item(ID_BAR)) InvalidateRect(b, nullptr, FALSE);
            DWORD s = (GetTickCount() - g_t0) / 1000; wchar_t t[64]; swprintf(t, 64, L"%u:%02u", s / 60, s % 60);
            if (HWND p = item(ID_PCT)) SetWindowTextW(p, (std::wstring(T(T_WORKING)) + L"   " + t).c_str()); }
        if (w == 3) { extern void autoTick(); autoTick(); }
        return 0;
    case WM_SIZE: {
        int cw = LOWORD(l), ch = HIWORD(l);
        if (cw > 0 && ch > 0 && (cw != g_cw || ch != g_ch)) {
            g_cw = cw; g_ch = ch; g_s = std::max(0.72, std::min(2.0, std::min(cw / 800.0, ch / 600.0)));
            if (!g_ctl.empty() && !g_inCall) show(g_screen);
        }
        return 0;
    }
    case WM_GETMINMAXINFO: { MINMAXINFO* mm = (MINMAXINFO*)l; mm->ptMaxTrackSize.x = std::max(mm->ptMaxTrackSize.x, (LONG)4096); mm->ptMaxTrackSize.y = std::max(mm->ptMaxTrackSize.y, (LONG)4096); return 0; }
    case WM_APP_PROG: onProgress((int)w); return 0;
    case WM_APP_STAGE: { std::wstring* s = (std::wstring*)l; if (HWND p = item(ID_SUB)) SetWindowTextW(p, (std::wstring(T(T_PROG_NOTE)) + L"   " + *s).c_str()); logLine(L"STAGE " + *s); delete s; return 0; }
    case WM_APP_DONE: { std::wstring* s = (std::wstring*)l; onJobDone((int)w, *s); delete s; return 0; }
    case WM_CLOSE: if (g_boot || g_busy) return 0; DestroyWindow(h); return 0;   // no closing by accident in WinPE / during a job
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

// ---------------------------------------------------------------- test hook: clicks through the real screens
static void click(int id) { HWND b = item(id); logLine(L"AUTO click " + std::to_wstring(id) + (b ? L"" : L" (missing)")); if (b && IsWindowEnabled(b)) SendMessageW(g_main, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), (LPARAM)b); }
static void autoFinish(int code) { logLine(L"AUTO end " + std::to_wstring(code)); g_exitCode = code; KillTimer(g_main, 3); DestroyWindow(g_main); }
static volatile LONG g_ticks = 0;
void autoTick() {
    if (InterlockedIncrement(&g_ticks) <= 3) logLine(L"AUTO tick on " + std::wstring(SCREEN_NAME[g_screen]));
    if (g_busy || g_inCall || !g_main) return;
    static Screen last = SC_COUNT; static int same = 0;
    if (g_screen == last) { if (++same > 600) { logLine(L"AUTO stuck on " + std::wstring(SCREEN_NAME[g_screen])); autoFinish(98); return; } } else { last = g_screen; same = 0; }
    if (same > 0 && g_screen != SC_PROGRESS && g_screen != SC_PASSWORD && g_screen != SC_UNLOCK) return;   // act once per screen
    switch (g_screen) {
    case SC_HOME:
        if (g_autoStep++ > 0) { autoFinish(g_lastCode ? g_lastCode : 97); return; }
        click(g_autoKind == L"restore" ? ID_BIG_RESTORE : g_autoKind == L"cmd" ? ID_CMD : ID_BIG_FILES); break;
    case SC_PASSWORD:
        if (same > 0 && !(g_pwFails > 0 && same == 1)) return;
        if (g_pwFails > 0) { logLine(L"AUTO password refused (" + std::to_wstring(g_pwFails) + L")"); autoFinish(20); return; }
        SetWindowTextW(item(ID_EDIT), g_autoPw.c_str()); click(ID_NEXT); break;
    case SC_UNLOCK:   // sec fix 3 test hook: --auto cmd[:-:<unlock code>] ; 30 = stopped at the lock, 31 = code refused
        if (same > 0 && !(g_ulFails > 0 && same == 1)) return;
        logLine(L"AUTO unlock screen, request " + g_ulReq);
        if (g_ulFails > 0) { autoFinish(31); return; }
        if (g_autoPw.empty()) { autoFinish(30); return; }
        SetWindowTextW(item(ID_EDIT), g_autoPw.c_str()); click(ID_NEXT); break;
    case SC_PICK: {
        int idx = -1; for (size_t i = 0; i < g_snaps.size(); ++i) if (g_snaps[i].num == g_autoSel) idx = (int)i;
        if (idx < 0) { logLine(L"AUTO snapshot " + g_autoSel + L" not in the list"); autoFinish(6); return; }
        SendMessageW(item(ID_LIST), LB_SETCURSEL, idx, 0); logLine(L"AUTO picked " + snapText(g_snaps[idx])); click(ID_NEXT); break;
    }
    case SC_CONFIRM: logLine(L"AUTO confirm: " + textOf(item(ID_INFO))); click(ID_NEXT); break;
    case SC_TRUST: {        // sec fix 5 test hook: SK_AUTO_TRUST=1 presses "Use it anyway", otherwise the run stops here (46)
        logLine(L"AUTO trust screen: " + textOf(item(ID_INFO)));
        wchar_t b[8] = {0}; GetEnvironmentVariableW(L"SK_AUTO_TRUST", b, 8);
        if (b[0] == L'1') click(ID_NEXT); else autoFinish(46);
        break;
    }
    case SC_FILES: click(g_autoKind == L"deleted" ? ID_OPT1 : ID_OPT2); break;
    case SC_DELPREVIEW:
        logLine(L"AUTO preview: " + textOf(item(ID_SUB)) + L" items=" + std::to_wstring(g_delList.size()));
        if (g_delFiles + g_delDirs == 0) { autoFinish(0); return; }
        click(ID_NEXT); break;
    case SC_COPY: {
        int a = -1, b = -1;
        for (size_t i = 0; i < g_folders.size(); ++i) if (_wcsicmp(g_folders[i].second.c_str(), g_autoA.c_str()) == 0) a = (int)i;
        for (size_t i = 0; i < g_targets.size(); ++i) if (towupper(g_targets[i][0]) == towupper(g_autoB.empty() ? L'?' : g_autoB[0])) b = (int)i;
        logLine(L"AUTO copy lists: folders=" + std::to_wstring(g_folders.size()) + L" targets=" + std::to_wstring(g_targets.size()));
        for (auto& f : g_folders) logLine(L"  folder " + f.second + L" = " + f.first);
        if (a < 0 || b < 0) { autoFinish(5); return; }
        SendMessageW(item(ID_LIST), LB_SETCURSEL, a, 0); SendMessageW(item(ID_LIST2), LB_SETCURSEL, b, 0); click(ID_NEXT); break;
    }
    case SC_DONE: logLine(L"AUTO done: " + textOf(item(ID_INFO))); autoFinish(0); break;
    case SC_FAIL: logLine(L"AUTO fail: " + textOf(item(ID_SUB))); autoFinish(g_lastCode ? g_lastCode : 99); break;
    default: break;
    }
}

// test hook watchdog: a hung screen ends the run quickly (exit 96) instead of waiting for the test's time limit
static DWORD WINAPI watchdog(LPVOID) {
    int bad = 0; LONG lastTicks = -1; int still = 0;
    for (;;) {
        Sleep(2000);
        DWORD_PTR r = 0;
        if (!SendMessageTimeoutW(g_main, WM_NULL, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 3000, &r)) ++bad; else bad = 0;
        LONG t = g_ticks; if (t == lastTicks && !g_busy && !g_inCall) ++still; else still = 0; lastTicks = t;
        if (bad >= 10 || still >= 30) { logLine(bad >= 10 ? L"WATCHDOG screen not responding (UI thread blocked)" : L"WATCHDOG no timer ticks for 60 s"); ExitProcess(96); }
    }
    return 0;
}

// ---------------------------------------------------------------- self test (headless)
static int selftest() {
    int fails = 0;
    auto check = [&](const std::wstring& name, bool ok) { logLine(std::wstring(ok ? L"PASS  " : L"FAIL  ") + name); if (!ok) ++fails; };
#ifdef _WIN64
    logLine(L"SnapKit boot screen selftest (64-bit build) " + std::wstring(SK_BOOT_VER));
#else
    logLine(L"SnapKit boot screen selftest (32-bit build) " + std::wstring(SK_BOOT_VER));
#endif
    bool complete = sizeof(STR) / sizeof(STR[0]) == T_COUNT_;
    for (int i = 0; complete && i < T_COUNT_; ++i) if (STR[i].id != i || !*STR[i].en || !*STR[i].ar) complete = false;
    check(L"string table complete (English + Arabic)", complete);
    logLine(L"font English: " + g_faceEn + L", Arabic: " + g_faceAr + L", arabic available: " + (g_arabicOk ? L"yes" : L"no") + L", private fonts loaded: " + std::to_wstring(g_privFonts));
    // fake data, so every screen can be built without disks
    g_snaps = { {L"3", L"2026-12-15 20:00", L"C:", L"before update", false}, {L"2", L"2026-12-14 20:00", L"C:", L"", true}, {L"1", L"2026-12-13 09:30", L"D:", L"", false} };
    g_sel = g_snaps[0];
    Disk dk; dk.num = 1; dk.size = L"465.8 GB"; dk.bus = L"SATA"; dk.model = L"Samsung SSD 870"; dk.empty = true; g_disks = { dk };
    g_folders = { {L"Anis  \u2013  Desktop", L"\\Users\\Anis\\Desktop"}, {L"All files of Anis", L"\\Users\\Anis"} };
    g_targets.clear(); g_hwWin = { L"E:  Windows 10 Pro 64-bit (build 19045)" };
    g_delList = { L"C:\\Users\\Anis\\Documents\\report.docx" }; g_delFiles = 1; g_delDirs = 0;
    g_ulReq = L"AEAB-CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ-2345";
    g_flow = FL_RESTORE; g_details = L"engine output line 1\nline 2"; g_doneText = L"Done text"; g_progTitle = L"Restoring drive C:"; g_lastCode = 7;
    struct Want { Screen s; std::vector<int> ids; };
    std::vector<Want> wants = {
        {SC_HOME, {ID_TITLE, ID_SUB, ID_CREDIT, ID_BIG_RESTORE, ID_BIG_FILES, ID_BIG_HWFIX, ID_BIG_RESCUE, ID_LANG, ID_RESTART, ID_SHUTDOWN, ID_CMD}},
        {SC_PASSWORD, {ID_TITLE, ID_EDIT, ID_NEXT, ID_BACK, ID_CREDIT}},
        {SC_PICK, {ID_TITLE, ID_LIST, ID_NEXT, ID_BACK, ID_REFRESH, ID_CREDIT}},
        {SC_CONFIRM, {ID_TITLE, ID_INFO, ID_NEXT, ID_BACK, ID_CREDIT}},
        {SC_PROGRESS, {ID_TITLE, ID_BAR, ID_PCT, ID_CREDIT}},
        {SC_DONE, {ID_TITLE, ID_INFO, ID_BACK, ID_RESTART, ID_CREDIT}},
        {SC_FAIL, {ID_TITLE, ID_DETAILS, ID_BACK, ID_CREDIT}},
        {SC_FILES, {ID_TITLE, ID_OPT1, ID_OPT2, ID_BACK, ID_CREDIT}},
        {SC_DELPREVIEW, {ID_TITLE, ID_LIST, ID_NEXT, ID_BACK, ID_CREDIT}},
        {SC_COPY, {ID_TITLE, ID_LIST, ID_LIST2, ID_NEXT, ID_BACK, ID_CREDIT}},
        {SC_HWFIX, {ID_TITLE, ID_LIST, ID_EDIT, ID_CHECK, ID_NEXT, ID_BACK, ID_DETAILS, ID_CREDIT}},
        {SC_RESCUE, {ID_TITLE, ID_LIST, ID_LIST2, ID_EDIT, ID_NEXT, ID_BACK, ID_CREDIT}},
        {SC_UNLOCK, {ID_TITLE, ID_INFO, ID_REQ, ID_EDIT, ID_NEXT, ID_BACK, ID_CREDIT}},
        {SC_TRUST, {ID_TITLE, ID_INFO, ID_NEXT, ID_BACK, ID_CREDIT}},
    };
    const int sizes[][2] = { {640, 480}, {800, 600}, {1024, 768} };
    HDC mdc = CreateCompatibleDC(nullptr);
    for (int lang = 0; lang < 2; ++lang) {
        if (lang == 1 && !g_arabicOk) { check(L"Arabic not available -> Arabic button disabled, screens stay English (no boxes)", true); break; }
        for (auto& sz : sizes) {
            RECT wr = {0, 0, sz[0], sz[1]}; AdjustWindowRectEx(&wr, (DWORD)GetWindowLongPtrW(g_main, GWL_STYLE), FALSE, (DWORD)GetWindowLongPtrW(g_main, GWL_EXSTYLE));
            SetWindowPos(g_main, nullptr, 0, 0, wr.right - wr.left, wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
            RECT cr; GetClientRect(g_main, &cr); g_cw = cr.right; g_ch = cr.bottom;
            g_s = std::max(0.72, std::min(2.0, std::min(g_cw / 800.0, g_ch / 600.0)));
            setLanguage(lang);
            std::wstring tag = std::wstring(lang ? L"AR " : L"EN ") + std::to_wstring(g_cw) + L"x" + std::to_wstring(g_ch);
            for (auto& wnt : wants) {
                show(wnt.s);
                std::wstring nm = tag + L" " + SCREEN_NAME[wnt.s];
                bool have = true; for (int id : wnt.ids) if (!item(id)) { have = false; logLine(L"  missing control " + std::to_wstring(id)); }
                check(nm + L": controls present", have);
                // every control inside the window, no two overlapping, texts fit
                bool inside = true, noOverlap = true, fits = true;
                std::vector<RECT> rs;
                for (HWND c : g_ctl) {
                    RECT r; GetWindowRect(c, &r); MapWindowPoints(nullptr, g_main, (POINT*)&r, 2);
                    if (r.left > r.right) std::swap(r.left, r.right);       // mirrored (RTL) coordinates
                    if (r.left < 0 || r.top < 0 || r.right > g_cw || r.bottom > g_ch) { inside = false; logLine(L"  outside: id " + std::to_wstring(GetDlgCtrlID(c))); }
                    for (auto& o : rs) { RECT x; if (IntersectRect(&x, &o, &r)) { noOverlap = false; logLine(L"  overlap: id " + std::to_wstring(GetDlgCtrlID(c))); } }
                    rs.push_back(r);
                    wchar_t cls[16] = {0}; GetClassNameW(c, cls, 16);
                    int id = GetDlgCtrlID(c);
                    if (_wcsicmp(cls, L"BUTTON") == 0 || id == ID_TITLE) {
                        std::wstring t = textOf(c), ds = descOf(id);
                        bool big = !ds.empty();
                        HGDIOBJ of = SelectObject(mdc, big ? g_fBig : id == ID_TITLE ? g_fTitle : (id == ID_CMD || id == ID_LANG || id == ID_SHUTDOWN || (id == ID_RESTART && wnt.s == SC_HOME)) ? g_fDesc : g_fNorm);
                        int padX = big ? Sx(14) : id == ID_TITLE ? 0 : Sx(10), padY = big ? Sx(8) : id == ID_TITLE ? 0 : Sx(4);
                        RECT a = {0, 0, (r.right - r.left) - 2 * padX, 0};
                        UINT fl = DT_NOPREFIX | DT_CALCRECT | (big || id == ID_TITLE ? DT_WORDBREAK : DT_SINGLELINE) | (lang ? DT_RTLREADING : 0);
                        DrawTextW(mdc, t.c_str(), -1, &a, fl);
                        int need = a.bottom - a.top, wneed = a.right - a.left;
                        if (big) { SelectObject(mdc, g_fDesc); RECT b = {0, 0, (r.right - r.left) - 2 * Sx(14), 0}; DrawTextW(mdc, ds.c_str(), -1, &b, fl); need += Sx(8) + (b.bottom - b.top); }
                        SelectObject(mdc, of);
                        int roomH = (r.bottom - r.top) - 2 * padY, roomW = (r.right - r.left) - 2 * padX;
                        if (need > roomH || (!big && id != ID_TITLE && wneed > roomW)) { fits = false; logLine(L"  text does not fit: id " + std::to_wstring(id) + L" '" + t + L"' need " + std::to_wstring(need) + L"x" + std::to_wstring(wneed) + L" room " + std::to_wstring(roomH) + L"x" + std::to_wstring(roomW)); }
                    }
                }
                check(nm + L": all controls inside the screen", inside);
                check(nm + L": no controls overlap", noOverlap);
                check(nm + L": button and title texts fit", fits);
                std::wstring cr2 = textOf(item(ID_CREDIT));
                check(nm + L": credit line (Developed by Anis Ansari + email)", cr2.find(L"Developed by Anis Ansari") != std::wstring::npos && cr2.find(L"anis.ansari1991@gmail.com") != std::wstring::npos);
                bool rtl = (GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0;
                check(nm + L": layout direction " + (lang ? L"right-to-left" : L"left-to-right"), rtl == (lang == 1));
                if (lang == 1) {
                    std::wstring t = textOf(item(ID_TITLE));
                    bool ar = false; for (wchar_t ch : t) if (ch >= 0x0600 && ch <= 0x06FF) ar = true;
                    check(nm + L": Arabic text shown", ar || wnt.s == SC_PROGRESS);
                    HWND anyc = item(ID_CREDIT);
                    check(nm + L": controls mirrored (RTL reading)", anyc && (GetWindowLongPtrW(anyc, GWL_EXSTYLE) & WS_EX_RTLREADING) != 0);
                }
            }
        }
    }
    // Arabic glyphs really present in the chosen font (no empty boxes)
    if (g_arabicOk) {
        HFONT f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, ARABIC_CHARSET, 0, 0, 0, 0, g_faceAr.c_str());
        HGDIOBJ o = SelectObject(mdc, f); int missing = 0;
        for (auto& r : STR) { std::wstring s = r.ar; std::vector<WORD> idx(s.size()); GetGlyphIndicesW(mdc, s.c_str(), (int)s.size(), idx.data(), GGI_MARK_NONEXISTING_GLYPHS);
            for (size_t i = 0; i < s.size(); ++i) if (s[i] >= 0x0600 && s[i] <= 0x06FF && idx[i] == 0xFFFF) ++missing; }
        SelectObject(mdc, o); DeleteObject(f);
        check(L"every Arabic letter has a glyph in " + g_faceAr + L" (missing " + std::to_wstring(missing) + L")", missing == 0);
    } else {
        setLanguage(0); show(SC_HOME);
        check(L"Arabic fallback: language button disabled", item(ID_LANG) && !IsWindowEnabled(item(ID_LANG)));
        setLanguage(1);
        check(L"Arabic fallback: switching to Arabic is refused (stays English)", g_lang == 0 && (GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) == 0);
    }
    DeleteDC(mdc);
    // commands the screens give to the engine / rescue.cmd
    Snap s; s.num = L"4"; s.drive = L"C:"; s.date = L"2026-12-15 20:00";
    check(L"restore command: restore <#> --target auto --yes", restoreCmd(s).find(L"\" restore 4 --target auto --yes") != std::wstring::npos);
    check(L"rescue command: rescue.cmd /auto <#> <disk>", rescueCmd(s, 2).find(L"\\rescue.cmd\" /auto 4 2") != std::wstring::npos);
    check(L"hwfix commands: dry run + apply with driver folder", hwfixArgs(L"E:", L"F:\\drv", true) == L"hwfix E: --drivers \"F:\\drv\" --dryrun" && hwfixArgs(L"E:", L"", false) == L"hwfix E: --yes");
    check(L"copy destination folder", copyDestFor(L"F:\\", s) == L"F:\\SnapKit copy 2026-12-15_20-00");
    g_lang = 0; check(L"plain date (English)", niceDate(L"2026-12-15 20:05") == L"15 December 2026, 20:05");
    g_lang = 1; check(L"plain date (Arabic)", niceDate(L"2026-12-15 20:05") == L"15 ديسمبر 2026، 20:05"); g_lang = 0;
    check(L"password is passed as hex in the environment, never on the command line", hexPw(L"ab") == L"hex:6162");
    logLine(std::to_wstring(fails) + L" failure(s)");
    return fails ? 1 : 0;
}

// ---------------------------------------------------------------- start
static std::vector<std::wstring> args() {   // own parser (no shell32 needed in WinPE)
    std::vector<std::wstring> v; const wchar_t* p = GetCommandLineW(); std::wstring cur; bool q = false, any = false;
    for (; *p; ++p) {
        if (*p == L'"') { q = !q; any = true; continue; }
        if ((*p == L' ' || *p == L'\t') && !q) { if (any || !cur.empty()) v.push_back(cur); cur.clear(); any = false; continue; }
        cur += *p;
    }
    if (any || !cur.empty()) v.push_back(cur);
    return v;
}
int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, LPWSTR, int) {
    std::wstring fail = envOf(L"SK_BOOTGUI_FAIL");
    if (!fail.empty()) return _wtoi(fail.c_str());          // test hook for the text-menu fallback
    auto a = args();
    std::wstring logPath; int lang = -1, w = 800, h = 600;
    for (size_t i = 1; i < a.size(); ++i) {
        if (a[i] == L"--boot") g_boot = true;
        else if (a[i] == L"--selftest") { g_selftest = true; if (i + 1 < a.size() && a[i + 1][0] != L'-') logPath = a[++i]; }
        else if (a[i] == L"--lang" && i + 1 < a.size()) lang = a[++i] == L"ar" ? 1 : 0;
        else if (a[i] == L"--size" && i + 1 < a.size()) swscanf(a[++i].c_str(), L"%dx%d", &w, &h);
        else if (a[i] == L"--auto" && i + 1 < a.size()) g_auto = a[++i];
        else if (a[i] == L"--log" && i + 1 < a.size()) logPath = a[++i];
    }
    if (!logPath.empty()) { g_logf = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr); DWORD wr; if (g_logf != INVALID_HANDLE_VALUE) WriteFile(g_logf, "\xEF\xBB\xBF", 3, &wr, nullptr); }
    if (!g_auto.empty()) {
        std::vector<std::wstring> p; std::wstring c;
        for (wchar_t x : g_auto) { if (x == L':' && p.size() < 3) { p.push_back(c); c.clear(); } else c += x; }   // the 4th part may hold "X:" or a path
        p.push_back(c);
        g_autoKind = p.size() > 0 ? p[0] : L""; g_autoSel = p.size() > 1 ? p[1] : L"1"; g_autoPw = p.size() > 2 ? p[2] : L"";
        if (g_autoPw == L"-") g_autoPw.clear();
        if (g_autoKind == L"copy" && p.size() > 3 && p[3].size() > 2) { g_autoB = p[3].substr(0, 2); g_autoA = p[3].substr(2); }
        logLine(L"AUTO " + g_autoKind + L" snapshot " + g_autoSel + (g_autoA.empty() ? L"" : L" folder " + g_autoA + L" to " + g_autoB));
    }
    chooseFaces();
    if (lang < 0) lang = (PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_ARABIC && !g_selftest && g_auto.empty()) ? 1 : 0;
    if (lang == 1 && !g_arabicOk) lang = 0;
    g_bgBrush = CreateSolidBrush(C_BG);
    WNDCLASSEXW wc{sizeof(wc)}; wc.lpfnWndProc = MainProc; wc.hInstance = hi; wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = g_bgBrush; wc.lpszClassName = L"SnapKitBootScreen"; wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    if (!RegisterClassExW(&wc)) return 13;
    DWORD style = g_boot ? (WS_POPUP | WS_CLIPCHILDREN) : (WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN);
    int x = 0, y = 0;
    if (g_boot) { w = GetSystemMetrics(SM_CXSCREEN); h = GetSystemMetrics(SM_CYSCREEN); if (w < 320 || h < 240) { w = 800; h = 600; } }
    else { RECT r = {0, 0, w, h}; AdjustWindowRectEx(&r, style, FALSE, 0); w = r.right - r.left; h = r.bottom - r.top; x = y = CW_USEDEFAULT; }
    g_lang = lang;
    g_main = CreateWindowExW(rtlEx() | (g_boot ? WS_EX_TOPMOST : 0), wc.lpszClassName, T(T_TITLE), style, x, y, w, h, nullptr, nullptr, hi, nullptr);
    if (!g_main) return 13;                                  // restore-start.cmd then opens the text menu
    RECT cr; GetClientRect(g_main, &cr); g_cw = cr.right; g_ch = cr.bottom;
    g_s = std::max(0.72, std::min(2.0, std::min(g_cw / 800.0, g_ch / 600.0)));
    setLanguage(lang);
    if (g_selftest) {
        if (logPath.empty()) { wchar_t t[MAX_PATH]; GetTempPathW(MAX_PATH, t); g_logf = CreateFileW((std::wstring(t) + L"skboot-selftest.txt").c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr); }
        int rc = selftest();
        DestroyWindow(g_main);
        if (g_logf != INVALID_HANDLE_VALUE) CloseHandle(g_logf);
        return rc;
    }
    ShowWindow(g_main, g_boot ? SW_SHOWMAXIMIZED : (g_auto.empty() ? SW_SHOWNORMAL : SW_SHOWNOACTIVATE));
    UpdateWindow(g_main);
    if (!g_auto.empty()) { SetTimer(g_main, 3, 100, nullptr); HANDLE t = CreateThread(nullptr, 0, watchdog, nullptr, 0, nullptr); if (t) CloseHandle(t); logLine(L"AUTO timer + watchdog started"); }
    if (g_boot) logLine(L"boot screen started");
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(g_main, &msg)) continue;
        TranslateMessage(&msg); DispatchMessageW(&msg);
    }
    if (g_logf != INVALID_HANDLE_VALUE) CloseHandle(g_logf);
    return g_exitCode;
}
