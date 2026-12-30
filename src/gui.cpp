// SnapKit GUI (SnapKit.exe) - Win32 API only, no third-party libraries. Windows 7..11, 32 and 64 bit.
// Copyright (c) 2026 Anis Ansari (anis.ansari1991@gmail.com). Developed by Anis Ansari. Written from scratch.
//
// The GUI drives the CLI engine (snapkit64.exe / snapkit32.exe next to it) with machine readable output
// (--tsv), so every action the GUI takes is the same tested code path as the command line.
// Languages: English and Arabic, switched live in the same window. Arabic uses a mirrored right-to-left layout
// (WS_EX_LAYOUTRTL on the main window and every control, rebuilt in place on each switch).
//
//   SnapKit.exe                 normal start
//   SnapKit.exe --lang ar|en    start in a language (otherwise the last one used)
//   SnapKit.exe --selftest [f]  headless test: English -> Arabic -> English, checks RTL flags + credits, exit 0 = pass
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <cstdio>
#include <cstdarg>
#include <cwchar>
#include <string>
#include <vector>
#include <functional>
#include <algorithm>
#include "sk_progfiles.h"   // self-repair of the program files (2026-12-24)
#include "sk_build.h"   // sec fix 4 (H4): TEST builds show "TEST BUILD" in the title and About; release builds show nothing extra
// sec fix 19 (audit M8): test hooks from the environment only in TEST builds (a release build ignores them)
#if SK_BUILD_IS_TEST
static DWORD skHookVar(const wchar_t* n, wchar_t* b, DWORD cap) {
    return GetEnvironmentVariableW(n, b, cap);
}
#else
static DWORD skHookNone(wchar_t* b, DWORD cap) { if (b && cap) b[0] = 0; return 0; }
#define skHookVar(n, b, cap) skHookNone((b), (cap))   // release: the hook name is not even in the program
#endif

static const wchar_t* APP_CLASS = L"SnapKitMain";
static const wchar_t* DLG_CLASS = L"SnapKitDialog";
static const wchar_t* CREDIT    = L"Developed by Anis Ansari";
static const wchar_t* EMAIL     = L"anis.ansari1991@gmail.com";

// ---------------------------------------------------------------- strings (English, Arabic)
enum Str {
    S_TITLE, S_REFRESH, S_CREATE, S_VERIFY, S_RESTORE, S_BROWSE, S_DELETE, S_LABEL, S_LOCK, S_PASSWORD, S_STORES, S_ABOUT, S_LANG,
    S_COL_NUM, S_COL_DATE, S_COL_DRIVE, S_COL_SIZE, S_COL_LABEL, S_COL_STATUS, S_LOCKED, S_ENCRYPTED, S_INCOMPLETE,
    S_READY, S_WORKING, S_DONE, S_FAILED, S_SELECT_FIRST, S_ENTER_PW, S_WRONG_PW, S_CONFIRM_RESTORE, S_CONFIRM_WINRESTORE,
    S_CONFIRM_DELETE, S_CHOOSE_DRIVES, S_ENCRYPT, S_LABEL_PROMPT, S_OKBTN, S_CANCEL, S_CLOSE, S_EXTRACT, S_UP, S_OPEN, S_NAME,
    S_TYPE, S_FOLDER, S_FILE, S_CHOOSE_DEST, S_NEW_PW, S_CONFIRM_PW, S_CUR_PW, S_PW_MISMATCH, S_PW_SET_BTN, S_PW_CLEAR_BTN,
    S_PW_RESET_BTN, S_PW_IS_SET, S_PW_NOT_SET, S_RESET_INFO, S_RESET_CODE, S_REQUEST_CODE, S_FOOTER, S_ABOUT_TEXT, S_NO_DRIVES,
    S_STORES_TITLE, S_EXTRACTED, S_LOCKED_NO_DELETE, S_ENGINE_MISSING, S_SNAPSHOT, S_SIZE_COL,
    // 0.5b
    S_SETTINGS, S_HEALTH, S_LEVEL, S_LV_FAST, S_LV_BAL, S_LV_MAX, S_FULL, S_BACKGROUND, S_TYPE_FULL, S_TYPE_INC, S_TYPE_OLD,
    S_EXCLUDE, S_EXCL_INFO, S_ADD_SKIP, S_ADD_KEEP, S_REMOVE, S_DEFAULTS, S_PATH, S_MODE_SKIP, S_MODE_KEEP,
    S_RETENTION_MODE, S_GFS, S_KEEPN, S_DEF_LEVEL, S_INCREMENTAL, S_SCH_SNAP, S_SCH_VERIFY, S_SCH_HEALTH, S_APPLY, S_SAVED,
    S_HEALTH_TITLE, S_COL_DISK, S_COL_MODEL, S_COL_HEALTH, S_COL_TEMP, S_COL_HOURS, S_COL_NOTE, S_H_OK, S_H_WARN, S_H_FAIL, S_H_UNKNOWN,
    S_COL_STORE, S_COL_FREE, S_COL_SNAPS, S_COL_KIND, S_COL_FOR, S_MOVE_STORE, S_ADD_NAS, S_PLAN, S_SPACE, S_DISKS,
    S_MOVE_DEST, S_NAS_UNC, S_NAS_USER, S_NAS_PASS, S_PLAN_APPLY, S_SPACE_LOW, S_SELECT_STORE, S_DEFAULT_MARK, S_LICENSES,
    S_SKIP_UNCHANGED,
    // 0.5c
    S_AUDIT, S_AUDIT_TITLE, S_COL_TIME, S_COL_USER, S_COL_ACTION, S_COL_RESULT, S_COL_DETAIL, S_AUDIT_VERIFY, S_EXPORT_CSV, S_EXPORT_TXT,
    S_AUDIT_OK, S_AUDIT_BAD, S_EXPORT_TO,
    S_RESTORE_TITLE, S_RM_FULL, S_RM_FULLALL,
    S_DIFF, S_DIFF_TITLE, S_DIFF_WITH, S_COL_CHANGE, S_COL_PATH, S_COL_OLDSIZE, S_COL_NEWSIZE, S_CH_ADDED, S_CH_CHANGED, S_CH_DELETED, S_DIFF_SUMMARY, S_RD_GO,
    S_RM_DELETED, S_RM_CHANGED, S_RD_TITLE, S_RD_NOTHING,
    S_PROTECT, S_PROTECT_TITLE, S_WATCH_ON, S_WATCH_GAP,
    S_REPORT, S_REPORT_SAVE,
    S_TELEGRAM, S_TG_TOKEN, S_TG_CHAT, S_TG_PIN, S_TG_TEST, S_TG_INFO, S_TG_CMDS,
    S_SHIELD_ON,
    S_RESCUE_ON,
    S_BOOTKEY_ON, S_BOOTMENU_ON,
    // 0.6
    S_CLONE, S_CLONE_INFO, S_CLONE_SRC, S_CLONE_DST, S_CLONE_CONFIRM,
    S_HWFIX, S_HWFIX_INFO, S_HWFIX_DRIVE, S_HWFIX_DRIVERS, S_HWFIX_CONFIRM,
    S_DATASHIFT, S_DS_TITLE, S_DS_INFO, S_DS_STEP1, S_DS_STEP2, S_DS_TO, S_DS_APPDATA, S_DS_REPLACE, S_DS_PREVIEW, S_DS_COPY, S_DS_APPS,
    S_DS_WINGET, S_DS_CONFIRM, S_DS_WINGET_CONFIRM, S_DS_NEED_SRC,
    S_CLOUD, S_CL_INFO, S_CL_ID, S_CL_SECRET, S_CL_PW, S_CL_KEEP, S_CL_AUTO, S_CL_CONNECT, S_CL_UPLOAD, S_CL_DISCONNECT, S_CL_BROWSER, S_CL_STATUS,
    S_CL_TITLE, S_CL_SIMPLE, S_CL_STEP1, S_CL_HELP_BTN, S_CL_HELP, S_CL_HELP_OPEN, S_CL_BROWSER_BTN, S_CL_DEVICE_BTN, S_CL_DEVICE_INFO, S_CL_CODE_SHOW,
    S_CL_STEP2, S_CL_KEEPN, S_CL_AUTO_CHK, S_CL_METERED_CHK, S_CL_SAVE, S_CL_COPIES, S_CL_COL_PC, S_CL_COL_HERE, S_CL_YES, S_CL_NO, S_CL_INC,
    S_CL_DOWNLOAD, S_CL_DL_DONE, S_CL_DEL_CONFIRM, S_CL_SELECT, S_CL_ST_ON, S_CL_ST_OFF, S_CL_ST_PW_CLOUD, S_CL_ST_PW_RESTORE, S_CL_ST_PW_NONE, S_CL_NEED_ID,
    S_CL_REFRESH_LIST,
    S_CONSOLE, S_LC_TITLE, S_LC_INFO, S_LC_COL_ADDR, S_LC_COL_STATE, S_LC_COL_LAST, S_LC_COL_PROT, S_LC_COL_ALERTS, S_LC_COL_JOB,
    S_LC_ONLINE, S_LC_OFFLINE, S_LC_UNPAIRED, S_LC_REFUSED, S_LC_PROT_ON, S_LC_PROT_OFF, S_LC_FIND, S_LC_ADD, S_LC_SNAP, S_LC_VIEW, S_LC_RESTORE,
    S_LC_ALERTS, S_LC_REPORT, S_LC_REMOVE, S_LC_ALLOW, S_LC_ADD_WHERE, S_LC_ADD_CODE, S_LC_ADD_HELP, S_LC_FOUND, S_LC_PAIRED_COL, S_LC_PAIR_SEL,
    S_LC_NONE_FOUND, S_LC_SELECT, S_LC_SNAP_CONFIRM, S_LC_STARTED, S_LC_SNAPS_TITLE, S_LC_RESTORE_SEL, S_LC_RESTORE_CONFIRM, S_LC_RESTORE_PW,
    S_LC_PICK_SNAP, S_LC_REMOVE_CONFIRM, S_LC_ALLOW_ON, S_LC_CODE, S_LC_YES, S_LC_NEW,
    // 0.7
    S_ACTIVATE, S_LIC_TITLE, S_LIC_INFO, S_LIC_ST_LICENSED, S_LIC_ST_TRIAL, S_LIC_ST_SNAPS, S_LIC_ST_ENDED, S_LIC_ST_CLOCK, S_LIC_ST_PC, S_LIC_ST_CHANGED,
    S_LIC_REQ, S_LIC_KEY, S_LIC_ACT_BTN, S_LIC_COPY, S_LIC_REMOVE, S_LIC_OK, S_LIC_BAD, S_LIC_E82, S_LIC_E83, S_LIC_E84, S_LIC_E85, S_LIC_E86,
    S_LIC_T_TRIAL, S_LIC_T_ENDED, S_LIC_T_ACT, S_LIC_OPEN, S_LIC_SAFE, S_LIC_DISK, S_LIC_NEED_KEY, S_LIC_REMOVE_CONFIRM, S_LIC_COPIED,
    // 0.7 F2 online activation + updates
    S_LIC_ST_DUP, S_LIC_ST_BLOCKED, S_LIC_ON_OK, S_LIC_ON_PENDING, S_LIC_T_STOP, S_LIC_OK_ONLINE,
    S_UPDATES, S_UPD_TITLE, S_UPD_CURRENT, S_UPD_INFO, S_UPD_CHECK, S_UPD_INSTALL, S_UPD_AUTO, S_UPD_UPTODATE, S_UPD_AVAIL, S_UPD_NONE,
    S_UPD_ERR, S_UPD_REFUSED, S_UPD_NOTES, S_UPD_CONFIRM, S_UPD_PRESS,
    // sec fix 5 (H2): sealed snapshots
    S_SEAL_OLD, S_SEAL_OTHER, S_SEAL_BAD, S_SEAL_ASK, S_SEAL_WHY_OLD, S_SEAL_WHY_OTHER, S_SEAL_BAD_MSG, S_SEAL_NEED, S_SEAL_FAIL,
    // sec fix 8 (H7 + M4): unsafe names in a snapshot / links in the target folder
    S_UNSAFE_ITEM, S_UNSAFE_MSG,
    // sec fix 9: restore system (boot entry) updated by SnapKitSetup /update
    S_IMG_UPDATED, S_IMG_FAILED,
    // sec fix 10: "Trust this backup drive" (snapkit store-register from the window app)
    S_TRUST_STORE, S_TRUST_WHERE, S_TRUST_CONFIRM, S_TRUST_WORKING, S_TRUST_OK, S_TRUST_NOT_STORE, S_TRUST_ADMIN, S_TRUST_PW, S_TRUST_FAIL,
    // sec fix 13 (M1): office agent off until allowed; new PCs show no name before pairing
    S_LC_AGENT_OFF, S_LC_AGENT_OFF_CONFIRM, S_LC_AGENT_OFF_DONE, S_LC_NEWPC,
    // sec fix 15 (M3): remote restore password lockout
    S_LC_PW_WRONG, S_LC_PW_LOCKED,
    // sec fix 16 (M5): password + PIN strength
    S_PW_HINT, S_PW_SHORT, S_PW_WEAK, S_TG_PIN_SHORT,
    // sec fix 27: Arabic text for messages of sec fixes 17, 18 and 22 that only showed the engine's English text
    S_TG_CHAT_BAD, S_RESET_REFUSED, S_SCHED_ADMIN,
    // gui pass 1: CLI-only features now in the window app (add backup drive, store encryption, remove NAS, Rescue USB,
    // check all snapshots + history, resume a program paused by the shield, Telegram status + turn off)
    S_ADD_STORE, S_ADD_STORE_PICK, S_ADD_STORE_DEF, S_ADD_STORE_NONE, S_COL_FS,
    S_STORE_ENC, S_STORE_ENC_ASK, S_STORE_ENC_PW, S_NAS_REMOVE, S_NAS_REMOVE_ASK, S_NAS_NOT, S_RESCUE_USB, S_RUSB_PICK, S_RUSB_CONFIRM, S_RUSB_NONE,
    S_VERIFY_ALL, S_VERIFY_LOG, S_SHIELD_RESUME, S_SHIELD_RESUME_ASK, S_SHIELD_NONE, S_TG_OFF, S_TG_OFF_ASK, S_TG_ST_NONE, S_TG_ST_SET, S_W_ON, S_W_OFF,
    S_TIMING_LOG,
    // vss writers fix round (2026-12-23): real reason of a failed snapshot + offer to take one; licence reason with dates
    S_SNAP_FAIL_ASK, S_SNAP_NONE_ASK, S_SNAP_NOWRITERS, S_LIC_WHY_TRIAL, S_LIC_WHY_ENDED, S_LIC_WHY_CLOCK, S_LIC_WHY_DAMAGED, S_LIC_WHY_KEYPC,
    S_LIC_T_CLOCK, S_LIC_T_PC, S_LIC_START_ASK, S_WHY_DETAILS,
    // extra stores fix (2026-12-24): SnapKit store partitions left by an earlier install
    S_SP_BTN, S_SP_ASK, S_SP_NONE, S_SP_EXTRA, S_SP_DONE,
    // self-repair (2026-12-24): program files changed by another program (virus) are put back from the sealed copies
    S_PF_NOTICE, S_PF_OK, S_PF_REPAIRED_ON, S_PF_CHANGED, S_PF_BTN, S_PF_ALL_OK, S_PF_FAILED, S_PF_FILES, S_PF_RESTART,
    // New 4 real PC fix: one line per file in the log panel, antivirus block, lock state
    S_PF_ROW_OK, S_PF_ROW_REPAIRED, S_PF_ROW_PENDING, S_PF_ROW_CHANGED, S_PF_ROW_MISSING, S_PF_ROW_NOSEALED, S_PF_ROW_SEALEDBAD, S_PF_ROW_FAILED,
    S_PF_ROW_BLOCKED, S_PF_ROW_UNREADABLE, S_PF_LOCK_YES, S_PF_LOCK_NO, S_PF_AV, S_PF_RESEALED,
    S_COUNT
};
struct StrRow { Str id; const wchar_t* en; const wchar_t* ar; };
static const StrRow STRINGS[] = {
    {S_TITLE, L"SnapKit 0.7 - Developed by Anis Ansari", L"SnapKit 0.7 - تطوير أنيس أنصاري - Developed by Anis Ansari"},
    {S_REFRESH, L"Refresh", L"تحديث"},
    {S_CREATE, L"Create snapshot...", L"إنشاء لقطة..."},
    {S_VERIFY, L"Verify", L"تحقق"},
    {S_RESTORE, L"Restore...", L"استعادة..."},
    {S_BROWSE, L"Browse files...", L"استعراض الملفات..."},
    {S_DELETE, L"Delete", L"حذف"},
    {S_LABEL, L"Label...", L"تسمية..."},
    {S_LOCK, L"Lock / Unlock", L"قفل / فتح القفل"},
    {S_PASSWORD, L"Password...", L"كلمة المرور..."},
    {S_STORES, L"Stores && disks", L"المخازن والأقراص"},
    {S_ABOUT, L"About", L"حول"},
    {S_LANG, L"العربية", L"English"},
    {S_COL_NUM, L"#", L"#"},
    {S_COL_DATE, L"Date", L"التاريخ"},
    {S_COL_DRIVE, L"Drive", L"القرص"},
    {S_COL_SIZE, L"Size", L"الحجم"},
    {S_COL_LABEL, L"Label", L"التسمية"},
    {S_COL_STATUS, L"Status", L"الحالة"},
    {S_LOCKED, L"Locked", L"مقفلة"},
    {S_ENCRYPTED, L"Encrypted", L"مشفرة"},
    {S_INCOMPLETE, L"Incomplete", L"غير مكتملة"},
    {S_READY, L"Ready", L"جاهز"},
    {S_WORKING, L"Working...", L"جارٍ التنفيذ..."},
    {S_DONE, L"Done.", L"تم بنجاح."},
    {S_FAILED, L"Failed (code %d).", L"فشلت العملية (الرمز %d)."},
    {S_SELECT_FIRST, L"Select a snapshot first.", L"اختر لقطة أولاً."},
    {S_ENTER_PW, L"Enter the restore password:", L"أدخل كلمة مرور الاستعادة:"},
    {S_WRONG_PW, L"Wrong password.", L"كلمة المرور غير صحيحة."},
    {S_CONFIRM_RESTORE, L"Restore snapshot %ls onto drive %ls?\nALL data on that drive will be replaced.",
                        L"هل تريد استعادة اللقطة %ls على القرص %ls؟\nسيتم استبدال جميع البيانات الموجودة على هذا القرص."},
    {S_CONFIRM_WINRESTORE, L"Drive %ls is the running Windows drive. It is restored from SnapKit Restore at the next start.\nRestart into SnapKit Restore now?",
                           L"القرص %ls هو قرص ويندوز قيد التشغيل، وتتم استعادته من SnapKit Restore عند بدء التشغيل التالي.\nهل تريد إعادة التشغيل إلى SnapKit Restore الآن؟"},
    {S_CONFIRM_DELETE, L"Delete snapshot %ls?", L"هل تريد حذف اللقطة %ls؟"},
    {S_CHOOSE_DRIVES, L"Drives to snapshot:", L"الأقراص المراد أخذ لقطة لها:"},
    {S_ENCRYPT, L"Encrypt (AES-256, needs a restore password)", L"تشفير (AES-256، يتطلب كلمة مرور الاستعادة)"},
    {S_LABEL_PROMPT, L"Label:", L"التسمية:"},
    {S_OKBTN, L"OK", L"موافق"},
    {S_CANCEL, L"Cancel", L"إلغاء"},
    {S_CLOSE, L"Close", L"إغلاق"},
    {S_EXTRACT, L"Extract...", L"استخراج..."},
    {S_UP, L"Up", L"للأعلى"},
    {S_OPEN, L"Open", L"فتح"},
    {S_NAME, L"Name", L"الاسم"},
    {S_TYPE, L"Type", L"النوع"},
    {S_FOLDER, L"Folder", L"مجلد"},
    {S_FILE, L"File", L"ملف"},
    {S_CHOOSE_DEST, L"Choose where to put the restored files", L"اختر مكان حفظ الملفات المستعادة"},
    {S_NEW_PW, L"New password:", L"كلمة المرور الجديدة:"},
    {S_CONFIRM_PW, L"Repeat new password:", L"أعد إدخال كلمة المرور الجديدة:"},
    {S_CUR_PW, L"Current password:", L"كلمة المرور الحالية:"},
    {S_PW_MISMATCH, L"The two passwords are different.", L"كلمتا المرور غير متطابقتين."},
    {S_PW_SET_BTN, L"Set / change", L"تعيين / تغيير"},
    {S_PW_CLEAR_BTN, L"Remove", L"إزالة"},
    {S_PW_RESET_BTN, L"Forgot password", L"نسيت كلمة المرور"},
    {S_PW_IS_SET, L"A restore password is set. It is needed for restore and delete.", L"تم تعيين كلمة مرور للاستعادة، وهي مطلوبة للاستعادة والحذف."},
    {S_PW_NOT_SET, L"No restore password is set.", L"لم يتم تعيين كلمة مرور للاستعادة."},
    {S_RESET_INFO, L"Send the request code to Anis Ansari (anis.ansari1991@gmail.com) and type the reset code you get back. Leave the new password empty to remove the password.",
                   L"أرسل رمز الطلب إلى أنيس أنصاري (anis.ansari1991@gmail.com) ثم اكتب رمز إعادة التعيين الذي تتلقاه. اترك كلمة المرور الجديدة فارغة لإزالة كلمة المرور."},
    {S_RESET_CODE, L"Reset code:", L"رمز إعادة التعيين:"},
    {S_REQUEST_CODE, L"Request code:", L"رمز الطلب:"},
    {S_FOOTER, L"Developed by Anis Ansari  -  anis.ansari1991@gmail.com", L"تطوير أنيس أنصاري  -  Developed by Anis Ansari  -  anis.ansari1991@gmail.com"},
    {S_ABOUT_TEXT, L"SnapKit 0.7 - driver-free snapshot & restore for Windows 7 to 11\n\nDeveloped by Anis Ansari\nanis.ansari1991@gmail.com\n\nCompression: zstd 1.5.7 (BSD licence, Copyright (c) Meta Platforms, Inc. and affiliates)",
                   L"SnapKit 0.7 - لقطات واستعادة بدون تعريفات لنظام ويندوز 7 إلى 11\n\nتطوير أنيس أنصاري\nDeveloped by Anis Ansari\nanis.ansari1991@gmail.com\n\nالضغط: zstd 1.5.7 (ترخيص BSD، حقوق النشر Meta Platforms, Inc. and affiliates)"},
    {S_NO_DRIVES, L"Select at least one drive.", L"اختر قرصاً واحداً على الأقل."},
    {S_STORES_TITLE, L"Stores and disks", L"المخازن والأقراص"},
    {S_EXTRACTED, L"Extraction finished.", L"اكتمل الاستخراج."},
    {S_LOCKED_NO_DELETE, L"This snapshot is locked. Unlock it first.", L"هذه اللقطة مقفلة. افتح القفل أولاً."},
    {S_ENGINE_MISSING, L"SnapKit engine not found: %ls", L"لم يتم العثور على محرك SnapKit: %ls"},
    {S_SNAPSHOT, L"Snapshot", L"اللقطة"},
    {S_SIZE_COL, L"Size", L"الحجم"},
    // 0.5b
    {S_SETTINGS, L"Settings...", L"الإعدادات..."},
    {S_HEALTH, L"Disk health", L"صحة الأقراص"},
    {S_LEVEL, L"Compression:", L"الضغط:"},
    {S_LV_FAST, L"Fast", L"سريع"},
    {S_LV_BAL, L"Balanced", L"متوازن"},
    {S_LV_MAX, L"Max (smallest)", L"أقصى (أصغر حجم)"},
    {S_FULL, L"Full snapshot (not incremental)", L"لقطة كاملة (غير تزايدية)"},
    {S_BACKGROUND, L"Low priority (background, pauses on battery)", L"أولوية منخفضة (في الخلفية، تتوقف عند العمل على البطارية)"},
    {S_TYPE_FULL, L"Full", L"كاملة"},
    {S_TYPE_INC, L"Incremental (on #%ls)", L"تزايدية (على #%ls)"},
    {S_TYPE_OLD, L"Full (older format)", L"كاملة (تنسيق أقدم)"},
    {S_EXCLUDE, L"Exclude list", L"قائمة الاستثناء"},
    {S_EXCL_INFO, L"Skip = not saved in snapshots. Keep = never rolled back by a restore. Paths start at the drive root; * and ? work. Example: \\Users\\*\\Downloads or D:\\Games",
                  L"تخطٍ = لا يُحفظ في اللقطات. إبقاء = لا يُرجَع أبداً عند الاستعادة. المسارات تبدأ من جذر القرص، ويمكن استخدام * و ?. مثال: \\Users\\*\\Downloads أو D:\\Games"},
    {S_ADD_SKIP, L"Add Skip", L"إضافة تخطٍ"},
    {S_ADD_KEEP, L"Add Keep", L"إضافة إبقاء"},
    {S_REMOVE, L"Remove", L"إزالة"},
    {S_DEFAULTS, L"Defaults", L"الافتراضي"},
    {S_PATH, L"Path:", L"المسار:"},
    {S_MODE_SKIP, L"Skip", L"تخطٍ"},
    {S_MODE_KEEP, L"Keep", L"إبقاء"},
    {S_RETENTION_MODE, L"Retention (gfs = smart, keep = newest N):", L"الاحتفاظ (gfs = ذكي، keep = أحدث N):"},
    {S_GFS, L"Smart retention: daily,weekly,monthly (e.g. 7,4,12):", L"الاحتفاظ الذكي: يومي,أسبوعي,شهري (مثال 7,4,12):"},
    {S_KEEPN, L"Keep the newest N per drive (0 = all):", L"الاحتفاظ بأحدث N لكل قرص (0 = الكل):"},
    {S_DEF_LEVEL, L"Default compression (fast / balanced / max):", L"الضغط الافتراضي (fast / balanced / max):"},
    {S_INCREMENTAL, L"Incremental snapshots (on / off):", L"اللقطات التزايدية (on / off):"},
    {S_SCH_SNAP, L"Daily snapshot at HH:MM (off = none):", L"لقطة يومية عند HH:MM (off = بدون):"},
    {S_SCH_VERIFY, L"Weekly verify: DAY HH:MM (e.g. SUN 03:00, off = none):", L"تحقق أسبوعي: اليوم HH:MM (مثال SUN 03:00، off = بدون):"},
    {S_SCH_HEALTH, L"Daily disk health check at HH:MM (off = none):", L"فحص صحة الأقراص يومياً عند HH:MM (off = بدون):"},
    {S_APPLY, L"Apply", L"تطبيق"},
    {S_SAVED, L"Settings saved.", L"تم حفظ الإعدادات."},
    {S_HEALTH_TITLE, L"Disk Health Guard (SMART)", L"حارس صحة الأقراص (SMART)"},
    {S_COL_DISK, L"Disk", L"القرص"},
    {S_COL_MODEL, L"Model", L"الطراز"},
    {S_COL_HEALTH, L"Health", L"الحالة"},
    {S_COL_TEMP, L"Temp C", L"الحرارة"},
    {S_COL_HOURS, L"Power-on hours", L"ساعات التشغيل"},
    {S_COL_NOTE, L"Details", L"التفاصيل"},
    {S_H_OK, L"OK", L"سليم"},
    {S_H_WARN, L"Warning", L"تحذير"},
    {S_H_FAIL, L"Failing - replace soon", L"معطل - استبدله قريباً"},
    {S_H_UNKNOWN, L"Unknown", L"غير معروف"},
    {S_COL_STORE, L"Store", L"المخزن"},
    {S_COL_FREE, L"Free", L"المساحة الحرة"},
    {S_COL_SNAPS, L"Snapshots", L"اللقطات"},
    {S_COL_KIND, L"Kind", L"النوع"},
    {S_COL_FOR, L"For drives", L"للأقراص"},
    {S_MOVE_STORE, L"Move store...", L"نقل المخزن..."},
    {S_ADD_NAS, L"Add NAS...", L"إضافة NAS..."},
    {S_PLAN, L"Cross-store plan", L"خطة التخزين المتقاطع"},
    {S_SPACE, L"Check space", L"فحص المساحة"},
    {S_DISKS, L"Disks", L"الأقراص"},
    {S_MOVE_DEST, L"Move all snapshots of the selected store to (a drive like E:, a folder, or \\\\server\\share). Each one is copied and verified before the old copy is removed.",
                  L"نقل جميع لقطات المخزن المحدد إلى (قرص مثل E: أو مجلد أو \\\\server\\share). يتم نسخ كل لقطة والتحقق منها قبل حذف النسخة القديمة."},
    {S_NAS_UNC, L"Network share (\\\\server\\share\\folder):", L"المجلد المشترك على الشبكة (\\\\server\\share\\folder):"},
    {S_NAS_USER, L"User name (empty = current user):", L"اسم المستخدم (فارغ = المستخدم الحالي):"},
    {S_NAS_PASS, L"Password:", L"كلمة المرور:"},
    {S_PLAN_APPLY, L"Apply this plan? From now on each drive's snapshots go to the store shown (another disk where possible).",
                   L"هل تريد تطبيق هذه الخطة؟ من الآن ستُحفظ لقطات كل قرص في المخزن الظاهر (على قرص آخر إن أمكن)."},
    {S_SPACE_LOW, L"Low space on a snapshot store. Advice: move the store to a bigger disk, delete old snapshots, or use Max compression.",
                  L"المساحة منخفضة في مخزن اللقطات. ننصح بنقل المخزن إلى قرص أكبر أو حذف اللقطات القديمة أو استخدام الضغط الأقصى."},
    {S_SELECT_STORE, L"Select a store first.", L"اختر مخزناً أولاً."},
    {S_DEFAULT_MARK, L"default", L"افتراضي"},
    {S_LICENSES, L"Licences", L"التراخيص"},
    {S_SKIP_UNCHANGED, L"Skip daily snapshot when nothing changed", L"تخطي اللقطة اليومية عند عدم وجود أي تغيير"},
    // 0.5c
    {S_AUDIT, L"Audit log", L"سجل التدقيق"},
    {S_AUDIT_TITLE, L"Audit log - who did what and when (tamper-evident)", L"سجل التدقيق - من فعل ماذا ومتى (مقاوم للتلاعب)"},
    {S_COL_TIME, L"Time (UTC)", L"الوقت (UTC)"},
    {S_COL_USER, L"User", L"المستخدم"},
    {S_COL_ACTION, L"Action", L"الإجراء"},
    {S_COL_RESULT, L"Result", L"النتيجة"},
    {S_COL_DETAIL, L"Details", L"التفاصيل"},
    {S_AUDIT_VERIFY, L"Verify chain", L"التحقق من السلسلة"},
    {S_EXPORT_CSV, L"Export CSV...", L"تصدير CSV..."},
    {S_EXPORT_TXT, L"Export text...", L"تصدير نص..."},
    {S_AUDIT_OK, L"The audit log is intact: the hash chain is unbroken.", L"سجل التدقيق سليم: سلسلة التجزئة غير منقطعة."},
    {S_AUDIT_BAD, L"WARNING: the audit log was changed!", L"تحذير: تم تغيير سجل التدقيق!"},
    {S_EXPORT_TO, L"Save to file:", L"حفظ في الملف:"},
    {S_RESTORE_TITLE, L"Restore snapshot", L"استعادة لقطة"},
    {S_RM_FULL, L"Full restore - the whole drive goes back to this snapshot (fast: only changed parts are written)",
                L"استعادة كاملة - يعود القرص بالكامل إلى هذه اللقطة (سريعة: تتم كتابة الأجزاء المتغيرة فقط)"},
    {S_RM_FULLALL, L"Write every part of the drive (slower, same result)", L"كتابة كل أجزاء القرص (أبطأ، النتيجة نفسها)"},
    {S_DIFF, L"Compare...", L"مقارنة..."},
    {S_DIFF_TITLE, L"Snapshot diff - files added, changed and deleted", L"مقارنة اللقطات - الملفات المضافة والمعدلة والمحذوفة"},
    {S_DIFF_WITH, L"Compare the selected snapshot with the older snapshot number (or 'live' for the drive now):",
                  L"قارن اللقطة المحددة مع رقم اللقطة الأقدم (أو 'live' للقرص الآن):"},
    {S_COL_CHANGE, L"Change", L"التغيير"},
    {S_COL_PATH, L"Path", L"المسار"},
    {S_COL_OLDSIZE, L"Old size", L"الحجم القديم"},
    {S_COL_NEWSIZE, L"New size", L"الحجم الجديد"},
    {S_CH_ADDED, L"Added", L"مضاف"},
    {S_CH_CHANGED, L"Changed", L"معدل"},
    {S_CH_DELETED, L"Deleted", L"محذوف"},
    {S_DIFF_SUMMARY, L"%d added, %d changed, %d deleted", L"%d مضاف، %d معدل، %d محذوف"},
    {S_RD_GO, L"Restore these files", L"استعادة هذه الملفات"},
    {S_RM_DELETED, L"Restore deleted files only - copy back just the files and folders that are missing now (nothing else is touched, nothing is overwritten)",
                   L"استعادة الملفات المحذوفة فقط - إعادة الملفات والمجلدات المفقودة الآن فقط (لا يتم المساس بأي شيء آخر ولا الكتابة فوق أي ملف)"},
    {S_RM_CHANGED, L"Also copy the snapshot version of changed files into this folder:", L"انسخ أيضاً نسخة اللقطة من الملفات المعدلة إلى هذا المجلد:"},
    {S_RD_TITLE, L"Preview - files that will be copied back", L"معاينة - الملفات التي ستتم استعادتها"},
    {S_RD_NOTHING, L"Nothing is missing on the drive - nothing to restore.", L"لا يوجد شيء مفقود على القرص - لا شيء للاستعادة."},
    {S_PROTECT, L"Protection...", L"الحماية..."},
    {S_PROTECT_TITLE, L"Protection - automatic safety features", L"الحماية - ميزات الأمان التلقائية"},
    {S_WATCH_ON, L"Take a snapshot before software installs and Windows Update installs", L"أخذ لقطة قبل تثبيت البرامج وتحديثات ويندوز"},
    {S_WATCH_GAP, L"At most one pre-install snapshot every (minutes):", L"لقطة واحدة قبل التثبيت كحد أقصى كل (دقائق):"},
    {S_REPORT, L"Health report (PDF)...", L"تقرير الصحة (PDF)..."},
    {S_REPORT_SAVE, L"Save the one-page health report to:", L"حفظ تقرير الصحة (صفحة واحدة) في:"},
    {S_TELEGRAM, L"Telegram alerts...", L"تنبيهات تيليجرام..."},
    {S_TG_TOKEN, L"Bot token (from @BotFather):", L"رمز البوت (من @BotFather):"},
    {S_TG_CHAT, L"Your chat id:", L"معرّف المحادثة الخاص بك:"},
    {S_TG_PIN, L"PIN for /status and /snapshot commands (6+ digits):", L"رمز PIN لأوامر /status و /snapshot (6 أرقام أو أكثر):"},
    {S_TG_TEST, L"Send test", L"إرسال اختبار"},
    {S_TG_INFO, L"Alerts: snapshot failed, low space, disk health, ransomware. The token is stored encrypted (Windows DPAPI).", L"التنبيهات: فشل اللقطة، المساحة المنخفضة، صحة القرص، برامج الفدية. يُحفظ الرمز مشفراً (Windows DPAPI)."},
    {S_TG_CMDS, L"Allow Telegram commands (/status, /snapshot with PIN)", L"السماح بأوامر تيليجرام (/status و /snapshot مع PIN)"},
    {S_SHIELD_ON, L"Ransomware shield: watch for mass encryption, lock good snapshots, pause the attacker", L"درع برامج الفدية: مراقبة التشفير الجماعي وقفل اللقطات السليمة وإيقاف المهاجم"},
    {S_RESCUE_ON, L"Open SnapKit Restore automatically when Windows fails to start (2 failed starts in a row)", L"فتح استعادة SnapKit تلقائياً عند فشل بدء ويندوز (مرتان متتاليتان)"},
    {S_BOOTKEY_ON, L"Boot hotkey: press F11 while the PC starts to open SnapKit Restore", L"مفتاح الإقلاع: اضغط F11 أثناء بدء التشغيل لفتح استعادة SnapKit"},
    {S_BOOTMENU_ON, L"Also show the boot menu with SnapKit Restore for 5 seconds at every start", L"إظهار قائمة الإقلاع مع استعادة SnapKit لمدة 5 ثوانٍ عند كل تشغيل"},
    {S_CLONE, L"Clone disk...", L"نسخ القرص..."},
    {S_CLONE_INFO, L"Copy a whole disk (Windows, EFI, recovery, data) to a new disk or SSD. Only used space is copied; the last partition grows to fill a bigger disk. The target disk is ERASED.",
                   L"نسخ قرص كامل (ويندوز و EFI والاسترداد والبيانات) إلى قرص جديد أو SSD. يتم نسخ المساحة المستخدمة فقط ويتم توسيع القسم الأخير ليملأ القرص الأكبر. سيتم مسح القرص الهدف."},
    {S_CLONE_SRC, L"Source disk number (see Disks):", L"رقم القرص المصدر (انظر الأقراص):"},
    {S_CLONE_DST, L"Target disk number - it will be ERASED:", L"رقم القرص الهدف - سيتم مسحه:"},
    {S_CLONE_CONFIRM, L"ALL DATA ON THE TARGET DISK WILL BE ERASED. Clone now?", L"سيتم مسح جميع البيانات على القرص الهدف. هل تريد النسخ الآن؟"},
    {S_HWFIX, L"Fix for new PC...", L"إصلاح لجهاز جديد..."},
    {S_HWFIX_INFO, L"Make a restored Windows start on a PC with different hardware: switches on the built-in disk drivers (AHCI, NVMe, RAID, IDE, USB storage), can add drivers from a folder (DISM), fixes the drive letter and rebuilds the boot files. Windows version and 32/64-bit stay the same; an OEM licence may need activation again. Windows 7 has no built-in NVMe or USB 3 driver - give a driver folder.",
                   L"تشغيل ويندوز المستعاد على جهاز بعتاد مختلف: يفعّل برامج تشغيل الأقراص المدمجة (AHCI و NVMe و RAID و IDE وتخزين USB)، ويمكنه إضافة برامج تشغيل من مجلد (DISM)، ويصلح حرف القرص ويعيد بناء ملفات الإقلاع. يبقى إصدار ويندوز و32/64 بت كما هو؛ قد يحتاج ترخيص OEM إلى تفعيل جديد. ويندوز 7 لا يحتوي على برنامج تشغيل NVMe أو USB 3 مدمج - حدّد مجلد برامج التشغيل."},
    {S_HWFIX_DRIVE, L"Drive of the restored Windows (e.g. E:):", L"قرص ويندوز المستعاد (مثلاً E:):"},
    {S_HWFIX_DRIVERS, L"Driver folder (optional):", L"مجلد برامج التشغيل (اختياري):"},
    {S_HWFIX_CONFIRM, L"Apply these changes to the restored Windows?", L"هل تريد تطبيق هذه التغييرات على ويندوز المستعاد؟"},
    {S_DATASHIFT, L"Data shift...", L"نقل البيانات..."},
    {S_DS_TITLE, L"Data shift wizard - old PC to new Windows", L"معالج نقل البيانات - من الجهاز القديم إلى ويندوز الجديد"},
    {S_DS_INFO, L"Moves user files (Desktop, Documents, Downloads, Pictures, Music, Videos...) and app data (Chrome, Edge, Firefox, Outlook PST + signatures, Tally data) from a snapshot or an old Windows drive into this Windows, old user -> new user. Existing files are never overwritten (newer kept, older saved as \"(old PC)\"). Installed programs do NOT move: use the software list to install them again. Windows version and 32/64-bit stay as they are - a restore never changes them.",
     L"ينقل ملفات المستخدم (سطح المكتب، المستندات، التنزيلات، الصور، الموسيقى، الفيديو...) وبيانات البرامج (Chrome وEdge وFirefox وملفات Outlook PST والتواقيع وبيانات Tally) من لقطة أو من قرص ويندوز قديم إلى ويندوز هذا، من المستخدم القديم إلى المستخدم الجديد. لا تتم الكتابة فوق أي ملف موجود (يُحتفظ بالأحدث، ويُحفظ الأقدم باسم \"(old PC)\"). البرامج المثبتة لا تنتقل: استخدم قائمة البرامج لتثبيتها من جديد. إصدار ويندوز و32/64 بت يبقيان كما هما - الاستعادة لا تغيّرهما أبداً."},
    {S_DS_STEP1, L"1. Old Windows: snapshot number (e.g. 3), old drive (E:) or folder (C:\\Windows.old):", L"1. ويندوز القديم: رقم اللقطة (مثلاً 3) أو القرص القديم (E:) أو مجلد (C:\\Windows.old):"},
    {S_DS_STEP2, L"2. Users old=new, separated by spaces (empty = same names):", L"2. المستخدمون قديم=جديد، مفصولون بمسافات (فارغ = نفس الأسماء):"},
    {S_DS_TO, L"Copy to (empty = this Windows):", L"النسخ إلى (فارغ = ويندوز هذا):"},
    {S_DS_APPDATA, L"Copy app data (browsers, Outlook, Tally)", L"نسخ بيانات البرامج (المتصفحات، Outlook، Tally)"},
    {S_DS_REPLACE, L"Replace app profiles already used here (the new one is kept as a backup)", L"استبدال ملفات تعريف البرامج المستخدمة هنا (يُحتفظ بالجديد كنسخة احتياطية)"},
    {S_DS_PREVIEW, L"3. Preview", L"3. معاينة"},
    {S_DS_COPY, L"4. Copy now", L"4. انسخ الآن"},
    {S_DS_APPS, L"Software list", L"قائمة البرامج"},
    {S_DS_WINGET, L"Reinstall free apps", L"إعادة تثبيت البرامج المجانية"},
    {S_DS_CONFIRM, L"Copy these files now? Existing files are never overwritten.", L"هل تريد نسخ هذه الملفات الآن؟ لا تتم الكتابة فوق أي ملف موجود."},
    {S_DS_WINGET_CONFIRM, L"Install these free apps with winget now?", L"هل تريد تثبيت هذه البرامج المجانية باستخدام winget الآن؟"},
    {S_DS_NEED_SRC, L"Enter the old Windows first (snapshot number, drive or folder).", L"أدخل ويندوز القديم أولاً (رقم اللقطة أو القرص أو المجلد)."},
    {S_CLOUD, L"Google Drive copy...", L"نسخة على Google Drive..."},
    {S_CL_INFO, L"Optional: an encrypted (AES-256) copy of your snapshots in YOUR own Google Drive. Create a free OAuth client (Desktop app) in your Google Cloud project and enter it here. SnapKit sees only its own files. Keep the cloud password safe: it opens the copies on a new PC.",
     L"اختياري: نسخة مشفرة (AES-256) من لقطاتك في Google Drive الخاص بك. أنشئ عميل OAuth مجاني (تطبيق سطح مكتب) في مشروع Google Cloud الخاص بك وأدخله هنا. يرى SnapKit ملفاته فقط. احفظ كلمة مرور السحابة جيداً: فهي تفتح النسخ على جهاز جديد."},
    {S_CL_ID, L"OAuth client id (...apps.googleusercontent.com):", L"معرّف عميل OAuth (...apps.googleusercontent.com):"},
    {S_CL_SECRET, L"OAuth client secret:", L"سر عميل OAuth:"},
    {S_CL_PW, L"Cloud password (8+ characters; empty = keep / use the restore password):", L"كلمة مرور السحابة (8 أحرف أو أكثر؛ فارغ = إبقاء الحالية / استخدام كلمة مرور الاستعادة):"},
    {S_CL_KEEP, L"Copies to keep in the cloud per drive:", L"عدد النسخ المحفوظة في السحابة لكل قرص:"},
    {S_CL_AUTO, L"Upload after the daily snapshot (on / off):", L"الرفع بعد اللقطة اليومية (on / off):"},
    {S_CL_CONNECT, L"Connect", L"اتصال"},
    {S_CL_UPLOAD, L"Upload now", L"ارفع الآن"},
    {S_CL_DISCONNECT, L"Disconnect", L"قطع الاتصال"},
    {S_CL_BROWSER, L"A browser window opens: sign in to Google and allow SnapKit. Progress is shown in the main window.", L"ستفتح نافذة المتصفح: سجّل الدخول إلى Google واسمح لـ SnapKit. يظهر التقدم في النافذة الرئيسية."},
    {S_CL_STATUS, L"Status: %ls", L"الحالة: %ls"},
    {S_CL_TITLE, L"Google Drive copy", L"نسخة على Google Drive"},
    {S_CL_SIMPLE, L"SnapKit can keep a locked (encrypted) copy of your snapshots in your own Google Drive. Only you can open it. If this PC is lost or broken, you can bring a snapshot back from here.",
     L"يمكن لـ SnapKit حفظ نسخة مقفلة (مشفرة) من لقطاتك في Google Drive الخاص بك. أنت وحدك تستطيع فتحها. إذا ضاع هذا الجهاز أو تعطل، يمكنك إرجاع لقطة من هنا."},
    {S_CL_STEP1, L"Step 1 - Your free Google sign-in key (Client ID and Client secret):", L"الخطوة 1 - مفتاح تسجيل الدخول المجاني من Google (Client ID و Client secret):"},
    {S_CL_HELP_BTN, L"How do I get this key?", L"كيف أحصل على هذا المفتاح؟"},
    {S_CL_HELP, L"Make your free Google sign-in key (about 5 minutes, one time only):\n\n1. Open console.cloud.google.com and sign in with your Google account. It is free.\n2. At the top, create a new project. Any name is fine, for example SnapKit.\n3. Go to APIs & Services > Library. Search for Google Drive API and press Enable.\n4. Go to OAuth consent screen (Google Auth Platform). Choose External, type an app name (SnapKit) and your email, and save.\n5. Under Audience press Publish app. If you skip this, Google signs SnapKit out after 7 days.\n6. Go to Clients (Credentials) > Create client. Application type: Desktop app. Press Create.\n   For the phone-code sign-in choose TVs and Limited Input devices instead.\n7. Copy the Client ID and the Client secret into SnapKit, then press Sign in with browser.\n\nGoogle may say the app is not verified: this is your own key, so press Advanced > Go to SnapKit.",
     L"أنشئ مفتاح تسجيل الدخول المجاني من Google (حوالي 5 دقائق، مرة واحدة فقط):\n\n1. افتح console.cloud.google.com وسجّل الدخول بحساب Google الخاص بك. هذا مجاني.\n2. في الأعلى، أنشئ مشروعاً جديداً. أي اسم مناسب، مثلاً SnapKit.\n3. اذهب إلى APIs & Services > Library. ابحث عن Google Drive API واضغط Enable.\n4. اذهب إلى OAuth consent screen (Google Auth Platform). اختر External، واكتب اسم التطبيق (SnapKit) وبريدك، ثم احفظ.\n5. في Audience اضغط Publish app. إذا تخطيت هذا، يقوم Google بتسجيل خروج SnapKit بعد 7 أيام.\n6. اذهب إلى Clients (Credentials) > Create client. نوع التطبيق: Desktop app. اضغط Create.\n   لتسجيل الدخول برمز على الهاتف اختر TVs and Limited Input devices بدلاً من ذلك.\n7. انسخ Client ID و Client secret إلى SnapKit، ثم اضغط تسجيل الدخول بالمتصفح.\n\nقد يقول Google إن التطبيق غير موثّق: هذا مفتاحك الخاص، فاضغط Advanced > Go to SnapKit."},
    {S_CL_HELP_OPEN, L"Open the Google Cloud page now?", L"هل تريد فتح صفحة Google Cloud الآن؟"},
    {S_CL_BROWSER_BTN, L"Sign in with browser", L"تسجيل الدخول بالمتصفح"},
    {S_CL_DEVICE_BTN, L"Sign in with a code (phone)", L"تسجيل الدخول برمز (الهاتف)"},
    {S_CL_DEVICE_INFO, L"SnapKit will show a short code. Open google.com/device on your phone, type the code and allow SnapKit.", L"سيعرض SnapKit رمزاً قصيراً. افتح google.com/device على هاتفك، واكتب الرمز واسمح لـ SnapKit."},
    {S_CL_CODE_SHOW, L"On your phone (or any PC) open  %ls  and type this code:\n\n        %ls\n\nThen allow SnapKit. You can close this message - SnapKit keeps waiting.", L"على هاتفك (أو أي جهاز) افتح  %ls  واكتب هذا الرمز:\n\n        %ls\n\nثم اسمح لـ SnapKit. يمكنك إغلاق هذه الرسالة - SnapKit يواصل الانتظار."},
    {S_CL_STEP2, L"Step 2 - Cloud password (8 or more characters). Write it down: it opens your copies on a new PC.", L"الخطوة 2 - كلمة مرور السحابة (8 أحرف أو أكثر). اكتبها واحفظها: فهي تفتح نسخك على جهاز جديد."},
    {S_CL_KEEPN, L"Keep the newest copies per drive:", L"الاحتفاظ بأحدث النسخ لكل قرص:"},
    {S_CL_AUTO_CHK, L"Upload automatically after the daily snapshot", L"الرفع تلقائياً بعد اللقطة اليومية"},
    {S_CL_METERED_CHK, L"Also upload on a limited (metered / paid) internet connection", L"الرفع أيضاً على اتصال إنترنت محدود (بالتكلفة)"},
    {S_CL_SAVE, L"Save", L"حفظ"},
    {S_CL_COPIES, L"Your copies in Google Drive:", L"نسخك في Google Drive:"},
    {S_CL_COL_PC, L"PC", L"الجهاز"},
    {S_CL_COL_HERE, L"On this PC", L"على هذا الجهاز"},
    {S_CL_YES, L"Yes", L"نعم"},
    {S_CL_NO, L"No", L"لا"},
    {S_CL_INC, L"Incremental", L"تزايدية"},
    {S_CL_DOWNLOAD, L"Download (to restore)", L"تنزيل (للاستعادة)"},
    {S_CL_DL_DONE, L"Download finished. The snapshot is back in the list: select it and press Restore.", L"اكتمل التنزيل. عادت اللقطة إلى القائمة: اخترها واضغط استعادة."},
    {S_CL_DEL_CONFIRM, L"Delete this copy from Google Drive? Snapshots on this PC are not touched.", L"هل تريد حذف هذه النسخة من Google Drive؟ لا تتأثر اللقطات الموجودة على هذا الجهاز."},
    {S_CL_SELECT, L"Select a copy in the list first.", L"اختر نسخة من القائمة أولاً."},
    {S_CL_ST_ON, L"Connected to Google Drive.", L"متصل بـ Google Drive."},
    {S_CL_ST_OFF, L"Not connected yet - do step 1.", L"غير متصل بعد - قم بالخطوة 1."},
    {S_CL_ST_PW_CLOUD, L"Copies open on a new PC with your cloud password.", L"تُفتح النسخ على جهاز جديد بكلمة مرور السحابة."},
    {S_CL_ST_PW_RESTORE, L"Copies open on a new PC with your restore password.", L"تُفتح النسخ على جهاز جديد بكلمة مرور الاستعادة."},
    {S_CL_ST_PW_NONE, L"Set a cloud password (step 2) - without it the copies open only on this PC.", L"عيّن كلمة مرور السحابة (الخطوة 2) - بدونها تُفتح النسخ على هذا الجهاز فقط."},
    {S_CL_NEED_ID, L"Enter the Client ID and Client secret first (press \"How do I get this key?\").", L"أدخل Client ID و Client secret أولاً (اضغط \"كيف أحصل على هذا المفتاح؟\")."},
    {S_CL_REFRESH_LIST, L"Refresh list", L"تحديث القائمة"},
    {S_CONSOLE, L"Office PCs...", L"أجهزة المكتب..."},
    {S_LC_TITLE, L"Office console - all SnapKit PCs", L"وحدة تحكم المكتب - كل أجهزة SnapKit"},
    {S_LC_INFO, L"See and manage every SnapKit PC in this office from here. It works only inside your office network; nothing goes to the internet, and everything between the PCs is encrypted.",
     L"شاهد وأدر كل أجهزة SnapKit في هذا المكتب من هنا. يعمل فقط داخل شبكة مكتبك؛ لا شيء يذهب إلى الإنترنت، وكل ما بين الأجهزة مشفّر."},
    {S_LC_COL_ADDR, L"Address", L"العنوان"},
    {S_LC_COL_STATE, L"Status", L"الحالة"},
    {S_LC_COL_LAST, L"Last snapshot", L"آخر لقطة"},
    {S_LC_COL_PROT, L"Protection", L"الحماية"},
    {S_LC_COL_ALERTS, L"Alerts", L"التنبيهات"},
    {S_LC_COL_JOB, L"Working on", L"قيد التنفيذ"},
    {S_LC_ONLINE, L"Online", L"متصل"},
    {S_LC_OFFLINE, L"Offline", L"غير متصل"},
    {S_LC_UNPAIRED, L"Add it again", L"أضفه مرة أخرى"},
    {S_LC_REFUSED, L"Refused - add it again", L"مرفوض - أضفه مرة أخرى"},
    {S_LC_PROT_ON, L"Shield on", L"الدرع مفعّل"},
    {S_LC_PROT_OFF, L"Shield off", L"الدرع متوقف"},
    {S_LC_FIND, L"Find PCs", L"البحث عن الأجهزة"},
    {S_LC_ADD, L"Add PC (code)", L"إضافة جهاز (رمز)"},
    {S_LC_SNAP, L"Take snapshot now", L"التقاط لقطة الآن"},
    {S_LC_VIEW, L"View snapshots", L"عرض اللقطات"},
    {S_LC_RESTORE, L"Restore...", L"استعادة..."},
    {S_LC_ALERTS, L"Alerts and health", L"التنبيهات والصحة"},
    {S_LC_REPORT, L"Health report (PDF)", L"تقرير الصحة (PDF)"},
    {S_LC_REMOVE, L"Remove PC", L"إزالة الجهاز"},
    {S_LC_ALLOW, L"This PC: allow a console", L"هذا الجهاز: السماح لوحدة تحكم"},
    {S_LC_ADD_WHERE, L"Address of that PC (see Find PCs), like 192.168.1.20:", L"عنوان ذلك الجهاز (انظر البحث عن الأجهزة)، مثل 192.168.1.20:"},
    {S_LC_ADD_CODE, L"Pairing code shown on that PC (12 letters, like ABCD-EFGH-JKLM):", L"رمز الإقران الظاهر على ذلك الجهاز (12 حرفاً، مثل ABCD-EFGH-JKLM):"},
    {S_LC_ADD_HELP, L"On the other PC open SnapKit > Office PCs > This PC: allow a console. It shows a code for 10 minutes. Type that code here.",
     L"على الجهاز الآخر افتح SnapKit > أجهزة المكتب > هذا الجهاز: السماح لوحدة تحكم. سيظهر رمز لمدة 10 دقائق. اكتب ذلك الرمز هنا."},
    {S_LC_FOUND, L"SnapKit PCs found in this office", L"أجهزة SnapKit الموجودة في هذا المكتب"},
    {S_LC_PAIRED_COL, L"Added", L"مُضاف"},
    {S_LC_PAIR_SEL, L"Add selected PC...", L"إضافة الجهاز المحدد..."},
    {S_LC_NONE_FOUND, L"No SnapKit PC answered. On the other PCs SnapKit must be installed and allowed (Office PCs > This PC: allow a console).", L"لم يرد أي جهاز SnapKit. يجب تثبيت SnapKit على الأجهزة الأخرى والسماح لها (أجهزة المكتب > هذا الجهاز: السماح لوحدة تحكم)."},
    {S_LC_SELECT, L"Select a PC in the list first.", L"اختر جهازاً من القائمة أولاً."},
    {S_LC_SNAP_CONFIRM, L"Take a snapshot on %ls now? It runs in the background at low priority.", L"هل تريد التقاط لقطة على %ls الآن؟ تعمل في الخلفية بأولوية منخفضة."},
    {S_LC_STARTED, L"Started on %ls. Press Refresh to follow it.", L"بدأ على %ls. اضغط تحديث للمتابعة."},
    {S_LC_SNAPS_TITLE, L"Snapshots on %ls", L"اللقطات على %ls"},
    {S_LC_RESTORE_SEL, L"Restore selected...", L"استعادة المحدد..."},
    {S_LC_RESTORE_CONFIRM, L"Restore snapshot #%ls on %ls?\n\nAll files on that drive go back to the time of the snapshot. Newer files on that drive are lost. Make sure nobody is working on that PC.",
     L"هل تريد استعادة اللقطة رقم %ls على %ls؟\n\nستعود كل الملفات على ذلك القرص إلى وقت اللقطة. ستُفقد الملفات الأحدث على ذلك القرص. تأكد من أن لا أحد يعمل على ذلك الجهاز."},
    {S_LC_RESTORE_PW, L"Restore password of %ls:", L"كلمة مرور الاستعادة لـ %ls:"},
    {S_LC_PICK_SNAP, L"Select a snapshot first.", L"اختر لقطة أولاً."},
    {S_LC_REMOVE_CONFIRM, L"Remove %ls from this console? That PC also forgets this console.", L"هل تريد إزالة %ls من وحدة التحكم هذه؟ سينسى ذلك الجهاز وحدة التحكم أيضاً."},
    {S_LC_ALLOW_ON, L"The office agent is off on this PC. Turn it on now? It starts with Windows, uses very little power and answers only inside the office network.",
     L"وكيل المكتب متوقف على هذا الجهاز. هل تريد تشغيله الآن؟ يبدأ مع ويندوز، ويستهلك القليل جداً، ويرد فقط داخل شبكة المكتب."},
    {S_LC_CODE, L"Pairing code for this PC:\n\n        %ls\n\nOn the office console PC press Add PC and type this code within 10 minutes. It works only once.",
     L"رمز الإقران لهذا الجهاز:\n\n        %ls\n\nعلى جهاز وحدة التحكم اضغط إضافة جهاز واكتب هذا الرمز خلال 10 دقائق. يعمل مرة واحدة فقط."},
    {S_LC_YES, L"Yes", L"نعم"},
    {S_LC_NEW, L"No", L"لا"},
    // ---- 0.7 licensing + trial
    {S_ACTIVATE, L"Activate...", L"تفعيل..."},
    {S_LIC_TITLE, L"Activate SnapKit", L"تفعيل SnapKit"},
    {S_LIC_INFO, L"Send the request code of this PC to your SnapKit seller. You get an activation key back that works only on this PC. Paste it below and press Activate.",
     L"أرسل رمز الطلب الخاص بهذا الجهاز إلى بائع SnapKit. ستحصل على مفتاح تفعيل يعمل على هذا الجهاز فقط. الصقه أدناه واضغط تفعيل."},
    {S_LIC_ST_LICENSED, L"Activated - %ls edition, serial %ls, valid until %ls.", L"مُفعّل - إصدار %ls، الرقم التسلسلي %ls، صالح حتى %ls."},
    {S_LIC_ST_TRIAL, L"Trial: %d of %d days left.", L"الفترة التجريبية: متبقٍ %d من %d يوماً."},
    {S_LIC_ST_SNAPS, L"Trial snapshots left: %d of %d.", L"اللقطات التجريبية المتبقية: %d من %d."},
    {S_LIC_ST_ENDED, L"Trial ended - activate to restore or take snapshots. Your snapshots are safe and kept.", L"انتهت الفترة التجريبية - فعّل البرنامج للاستعادة أو لالتقاط اللقطات. لقطاتك آمنة ومحفوظة."},
    {S_LIC_ST_CLOCK, L"Stopped: the PC clock was set back. Set the correct date and time.", L"متوقف: تم إرجاع ساعة الجهاز إلى الوراء. اضبط التاريخ والوقت الصحيحين."},
    {S_LIC_ST_PC, L"This PC's motherboard changed. Send the new request code below to get a key for this PC.", L"تغيّرت اللوحة الأم لهذا الجهاز. أرسل رمز الطلب الجديد أدناه للحصول على مفتاح لهذا الجهاز."},
    {S_LIC_ST_CHANGED, L"Stopped: the SnapKit program file is not the original file from setup - its content was changed or damaged. Reinstall SnapKit. Your snapshots are safe.", L"متوقف: ملف برنامج SnapKit ليس الملف الأصلي من برنامج التثبيت - تم تغيير محتواه أو تلف. أعد تثبيت SnapKit. لقطاتك آمنة."},
    {S_LIC_REQ, L"Request code of this PC:", L"رمز الطلب لهذا الجهاز:"},
    {S_LIC_KEY, L"Activation key:", L"مفتاح التفعيل:"},
    {S_LIC_ACT_BTN, L"Activate", L"تفعيل"},
    {S_LIC_COPY, L"Copy code", L"نسخ الرمز"},
    {S_LIC_REMOVE, L"Remove licence", L"إزالة الترخيص"},
    {S_LIC_OK, L"SnapKit is activated. All snapshots on this PC can be restored again.", L"تم تفعيل SnapKit. يمكن استعادة كل اللقطات على هذا الجهاز مرة أخرى."},
    {S_LIC_BAD, L"The key was not accepted.", L"لم يُقبل المفتاح."},
    {S_LIC_E82, L"This is not a valid SnapKit key (typing mistake, changed or fake key).", L"هذا ليس مفتاح SnapKit صالحاً (خطأ في الكتابة أو مفتاح معدّل أو مزيف)."},
    {S_LIC_E83, L"The key's serial number does not belong to the seller's credit pack.", L"الرقم التسلسلي للمفتاح لا ينتمي إلى رصيد البائع."},
    {S_LIC_E84, L"This key has expired. Ask your seller for a new key.", L"انتهت صلاحية هذا المفتاح. اطلب مفتاحاً جديداً من البائع."},
    {S_LIC_E85, L"This key was made for a different PC. Send the request code of THIS PC to your seller.", L"هذا المفتاح مخصص لجهاز آخر. أرسل رمز الطلب الخاص بهذا الجهاز إلى البائع."},
    {S_LIC_E86, L"The trial snapshot limit is reached. Activate SnapKit to take more snapshots.", L"تم بلوغ حد اللقطات التجريبية. فعّل SnapKit لالتقاط المزيد من اللقطات."},
    {S_LIC_T_TRIAL, L"Trial: %d days left", L"تجريبي: متبقٍ %d يوم"},
    {S_LIC_T_ENDED, L"Trial ended - activate", L"انتهت الفترة التجريبية - فعّل"},
    {S_LIC_T_ACT, L"Activated", L"مُفعّل"},
    {S_LIC_OPEN, L"Open the Activate SnapKit screen now?", L"هل تريد فتح شاشة تفعيل SnapKit الآن؟"},
    {S_LIC_SAFE, L"Nothing is deleted: activating unlocks your existing snapshots.", L"لا يُحذف أي شيء: التفعيل يفتح لقطاتك الموجودة."},
    {S_LIC_DISK, L"Note: the Windows disk changed since activation (same motherboard) - the licence stays valid.", L"ملاحظة: تغيّر قرص ويندوز منذ التفعيل (نفس اللوحة الأم) - يبقى الترخيص صالحاً."},
    {S_LIC_NEED_KEY, L"Paste the activation key first.", L"الصق مفتاح التفعيل أولاً."},
    {S_LIC_REMOVE_CONFIRM, L"Remove the licence from this PC? Snapshots are not touched.", L"هل تريد إزالة الترخيص من هذا الجهاز؟ لن تُمس اللقطات."},
    {S_LIC_COPIED, L"The request code was copied. Paste it into a message to your seller.", L"تم نسخ رمز الطلب. الصقه في رسالة إلى البائع."},
    // ---- 0.7 F2 online activation + updates
    {S_LIC_ST_DUP, L"Stopped: this key is already activated on another PC. One key works on one PC only. Your snapshots are safe and kept.",
     L"متوقف: هذا المفتاح مُفعّل بالفعل على جهاز آخر. المفتاح الواحد يعمل على جهاز واحد فقط. لقطاتك آمنة ومحفوظة."},
    {S_LIC_ST_BLOCKED, L"Stopped: this key is blocked by SnapKit. Contact your seller. Your snapshots are safe and kept.",
     L"متوقف: هذا المفتاح محظور من SnapKit. تواصل مع البائع. لقطاتك آمنة ومحفوظة."},
    {S_LIC_ON_OK, L"Online: confirmed by the SnapKit server (%ls).", L"عبر الإنترنت: تم التأكيد من خادم SnapKit (%ls)."},
    {S_LIC_ON_PENDING, L"Online: not confirmed yet - SnapKit keeps working and checks again by itself when the PC has internet.",
     L"عبر الإنترنت: لم يتم التأكيد بعد - يستمر SnapKit في العمل ويتحقق تلقائياً عند توفر الإنترنت."},
    {S_LIC_T_STOP, L"Stopped - see Activate", L"متوقف - انظر التفعيل"},
    {S_LIC_OK_ONLINE, L"SnapKit is activated and confirmed online. All snapshots on this PC can be restored again.", L"تم تفعيل SnapKit وتأكيده عبر الإنترنت. يمكن استعادة كل اللقطات على هذا الجهاز مرة أخرى."},
    {S_UPDATES, L"Updates...", L"التحديثات..."},
    {S_UPD_TITLE, L"SnapKit updates", L"تحديثات SnapKit"},
    {S_UPD_CURRENT, L"Installed version: %ls", L"الإصدار المثبت: %ls"},
    {S_UPD_INFO, L"Updates are signed by SnapKit. Before installing, SnapKit checks the signature and the file (SHA-256). Your snapshots, settings and licence are kept.",
     L"التحديثات موقّعة من SnapKit. قبل التثبيت يتحقق SnapKit من التوقيع ومن الملف (SHA-256). تبقى لقطاتك وإعداداتك وترخيصك كما هي."},
    {S_UPD_CHECK, L"Check for updates", L"البحث عن تحديثات"},
    {S_UPD_INSTALL, L"Download and install", L"تنزيل وتثبيت"},
    {S_UPD_AUTO, L"Install updates automatically (recommended)", L"تثبيت التحديثات تلقائياً (موصى به)"},
    {S_UPD_UPTODATE, L"SnapKit is up to date.", L"SnapKit محدّث."},
    {S_UPD_AVAIL, L"New version %ls is available (%ls MB).", L"الإصدار الجديد %ls متاح (%ls ميغابايت)."},
    {S_UPD_NONE, L"No update has been published yet.", L"لم يُنشر أي تحديث بعد."},
    {S_UPD_ERR, L"Could not check for updates: %ls", L"تعذّر البحث عن تحديثات: %ls"},
    {S_UPD_REFUSED, L"Updates are refused for this copy: %ls", L"التحديثات مرفوضة لهذه النسخة: %ls"},
    {S_UPD_NOTES, L"What is new:", L"ما الجديد:"},
    {S_UPD_CONFIRM, L"Download and install SnapKit %ls now? Snapshots, settings and licence are kept.", L"هل تريد تنزيل SnapKit %ls وتثبيته الآن؟ تبقى اللقطات والإعدادات والترخيص."},
    {S_UPD_PRESS, L"Press \"Check for updates\".", L"اضغط \"البحث عن تحديثات\"."},
    // sec fix 5 (H2)
    {S_SEAL_OLD, L"Not sealed (older format)", L"غير مختومة (تنسيق أقدم)"},
    {S_SEAL_OTHER, L"Not sealed (other PC)", L"غير مختومة (جهاز آخر)"},
    {S_SEAL_BAD, L"CHANGED - do not use", L"تم تغييرها - لا تستخدمها"},
    {S_SEAL_ASK, L"Snapshot %ls has no seal from this PC (%ls). SnapKit cannot prove that nobody changed it.\n\nTrust it only if this disk was always in safe hands. SnapKit then checks every part of it again and seals it for this PC.\n\nTrust this snapshot?",
                 L"اللقطة %ls لا تحمل ختم هذا الجهاز (%ls). لا يستطيع SnapKit إثبات أن أحداً لم يغيّرها.\n\nثق بها فقط إذا كان هذا القرص دائماً في أيدٍ أمينة. بعد ذلك يفحص SnapKit كل أجزائها مرة أخرى ويختمها لهذا الجهاز.\n\nهل تثق بهذه اللقطة؟"},
    {S_SEAL_WHY_OLD, L"made by an older SnapKit", L"أُنشئت بإصدار أقدم من SnapKit"},
    {S_SEAL_WHY_OTHER, L"made on another PC", L"أُنشئت على جهاز آخر"},
    {S_SEAL_BAD_MSG, L"Snapshot %ls was changed outside SnapKit. It will not be used.\n\nTake a new snapshot and keep the snapshot disk away from untrusted PCs.",
                     L"تم تغيير اللقطة %ls خارج SnapKit. لن يتم استخدامها.\n\nالتقط لقطة جديدة وأبعد قرص اللقطات عن الأجهزة غير الموثوقة."},
    {S_SEAL_NEED, L"This snapshot is not sealed by this PC. Select it in the list and press Verify: SnapKit will ask you whether to trust it.",
                  L"هذه اللقطة غير مختومة من هذا الجهاز. اخترها في القائمة واضغط تحقق: سيسألك SnapKit هل تثق بها."},
    {S_SEAL_FAIL, L"The snapshot could not be sealed (code %d). Details are in the log below.", L"تعذّر ختم اللقطة (الرمز %d). التفاصيل في السجل أدناه."},
    {S_UNSAFE_ITEM, L"Unsafe name - skipped", L"اسم غير آمن - تم تخطيه"},
    {S_UNSAFE_MSG, L"Some items were NOT restored for your safety: their names are not valid Windows names, or a shortcut-folder (junction / link) was in the way. Nothing was written outside the folder you chose.\n\nThe snapshot may be damaged or crafted. The other files were restored normally.\n\nSnapKit - Developed by Anis Ansari",
                   L"لم تتم استعادة بعض العناصر حفاظاً على أمانك: أسماؤها غير صالحة في Windows، أو كان في الطريق مجلد اختصار (رابط). لم يُكتب أي شيء خارج المجلد الذي اخترته.\n\nقد تكون اللقطة تالفة أو معدّلة عمداً. تمت استعادة باقي الملفات بشكل طبيعي.\n\nSnapKit - تطوير أنيس أنصاري - Developed by Anis Ansari"},
    {S_IMG_UPDATED, L"SnapKit also updated its restore system on this PC (the \"SnapKit Restore\" screen you can start when the PC starts), so it has the newest protection.\n\nIf you made a SnapKit Rescue USB before, please make it again: the old USB still restores, but it does not have the new protection.\n\nSnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com",
                    L"قام SnapKit أيضاً بتحديث نظام الاستعادة على هذا الجهاز (شاشة \"SnapKit Restore\" التي يمكنك فتحها عند بدء تشغيل الجهاز) ليحصل على أحدث حماية.\n\nإذا كنت قد صنعت قرص USB للإنقاذ من SnapKit من قبل، فيرجى صنعه مرة أخرى: القرص القديم ما زال يستعيد، لكنه لا يملك الحماية الجديدة.\n\nSnapKit - تطوير أنيس أنصاري - Developed by Anis Ansari - anis.ansari1991@gmail.com"},
    {S_IMG_FAILED, L"SnapKit was updated, but its restore system on this PC could NOT be updated (%ls).\n\nThe previous restore system is kept and still works. SnapKit tries again at the next update. If this message comes back, please contact anis.ansari1991@gmail.com.\n\nSnapKit - Developed by Anis Ansari",
                   L"تم تحديث SnapKit، لكن تعذّر تحديث نظام الاستعادة على هذا الجهاز.\n\nتم الإبقاء على نظام الاستعادة السابق وما زال يعمل. سيحاول SnapKit مرة أخرى في التحديث القادم. إذا ظهرت هذه الرسالة مرة أخرى، يرجى التواصل مع anis.ansari1991@gmail.com.\n\nSnapKit - تطوير أنيس أنصاري - Developed by Anis Ansari"},
    {S_TRUST_STORE, L"Trust this backup drive", L"الوثوق بقرص النسخ هذا"},
    {S_TRUST_WHERE, L"Drive letter or folder of your backup drive (USB disk or NAS), for example E:", L"حرف القرص أو مجلد قرص النسخ الاحتياطي (قرص USB أو NAS)، مثلاً E:"},
    {S_TRUST_CONFIRM, L"Trust %ls? Only do this if the backup drive is yours: the restore screen of this PC will then use its snapshots.",
                      L"هل تريد الوثوق بـ %ls؟ افعل ذلك فقط إذا كان قرص النسخ ملكك: ستستخدم شاشة الاستعادة في هذا الجهاز لقطاته."},
    {S_TRUST_WORKING, L"Trusting the backup drive...", L"جارٍ الوثوق بقرص النسخ..."},
    {S_TRUST_OK, L"Done. This PC now trusts the backup drive %ls; its restore screen can use it.", L"تم. أصبح هذا الجهاز يثق بقرص النسخ %ls، ويمكن لشاشة الاستعادة استخدامه."},
    {S_TRUST_NOT_STORE, L"%ls is not a SnapKit backup drive, or it could not be marked. Check the drive and try again.", L"%ls ليس قرص نسخ SnapKit، أو تعذّر تمييزه. تحقق من القرص وحاول مرة أخرى."},
    {S_TRUST_ADMIN, L"Please start SnapKit as Administrator to trust a backup drive.", L"يرجى تشغيل SnapKit كمسؤول للوثوق بقرص نسخ."},
    {S_TRUST_PW, L"The restore password is needed to trust a backup drive.", L"كلمة مرور الاستعادة مطلوبة للوثوق بقرص نسخ."},
    {S_TRUST_FAIL, L"The backup drive could not be trusted (code %d).", L"تعذّر الوثوق بقرص النسخ (الرمز %d)."},
    {S_LC_AGENT_OFF, L"This PC: stop allowing consoles", L"هذا الجهاز: إيقاف السماح لوحدات التحكم"},
    {S_LC_AGENT_OFF_CONFIRM, L"Turn off the office agent on this PC? Office consoles cannot see or manage this PC until you press \"This PC: allow a console\" again. Pairings are kept.",
     L"هل تريد إيقاف وكيل المكتب على هذا الجهاز؟ لن تتمكن وحدات التحكم من رؤية هذا الجهاز أو إدارته حتى تضغط \"هذا الجهاز: السماح لوحدة تحكم\" مرة أخرى. تبقى عمليات الإقران محفوظة."},
    {S_LC_AGENT_OFF_DONE, L"The office agent is off on this PC. Nothing on the network can reach SnapKit here.", L"وكيل المكتب متوقف على هذا الجهاز. لا يمكن لأي شيء على الشبكة الوصول إلى SnapKit هنا."},
    {S_LC_NEWPC, L"New PC (name shows after adding)", L"جهاز جديد (يظهر الاسم بعد الإضافة)"},
    {S_LC_PW_WRONG, L"Wrong restore password for %ls. After 5 wrong passwords in a row, remote restores of that PC are blocked for 15 minutes.",
     L"كلمة مرور الاستعادة غير صحيحة لـ %ls. بعد 5 كلمات مرور خاطئة متتالية تُمنع الاستعادة عن بُعد لذلك الجهاز لمدة 15 دقيقة."},
    {S_LC_PW_LOCKED, L"Too many wrong restore passwords for %ls. Remote restores of that PC are blocked for 15 minutes, and that PC shows an alert. Try again later or restore at that PC.",
     L"كلمات مرور استعادة خاطئة كثيرة لـ %ls. الاستعادة عن بُعد لذلك الجهاز ممنوعة لمدة 15 دقيقة، ويظهر تنبيه على ذلك الجهاز. حاول لاحقاً أو قم بالاستعادة من ذلك الجهاز."},
    {S_PW_HINT, L"At least 8 characters. Longer is stronger: a short sentence you can remember is best (for example: my shop opens at 9).",
     L"8 أحرف على الأقل. كلما طالت كانت أقوى: أفضلها جملة قصيرة تتذكرها (مثال: محلي يفتح الساعة 9)."},
    {S_PW_SHORT, L"The restore password needs at least 8 characters. A short sentence you can remember is best.", L"تحتاج كلمة مرور الاستعادة إلى 8 أحرف على الأقل. أفضلها جملة قصيرة تتذكرها."},
    {S_PW_WEAK, L"This password is easy to guess (only one kind of character, a simple run like 12345678, or a common word). A longer one is much safer.\n\nUse it anyway?",
     L"كلمة المرور هذه سهلة التخمين (نوع واحد فقط من الأحرف، أو تسلسل بسيط مثل 12345678، أو كلمة شائعة). الأطول أكثر أماناً بكثير.\n\nهل تريد استخدامها على أي حال؟"},
    {S_TG_PIN_SHORT, L"The PIN needs at least 6 digits (numbers only).", L"يحتاج رمز PIN إلى 6 أرقام على الأقل (أرقام فقط)."},
    {S_TG_CHAT_BAD, L"The chat id must be the number of your own private chat with the bot (digits only). Group ids (starting with -) are not allowed: commands are taken only from your private chat.",
                    L"يجب أن يكون معرّف المحادثة رقم محادثتك الخاصة مع البوت (أرقام فقط). لا يُسمح بمعرّفات المجموعات (التي تبدأ بـ -): تُقبل الأوامر من محادثتك الخاصة فقط."},
    {S_RESET_REFUSED, L"The reset code was not accepted. A code works only once, only for the newest request, for 7 days, and only while the password has not changed. Make a new request and ask for a new code.",
                      L"لم يُقبل رمز إعادة التعيين. يعمل الرمز مرة واحدة فقط، ولأحدث طلب فقط، لمدة 7 أيام، وما دامت كلمة المرور لم تتغير. أنشئ طلباً جديداً واطلب رمزاً جديداً."},
    {S_SCHED_ADMIN, L"Not saved: scheduled tasks run as SYSTEM, so they are made only for SnapKit installed with SnapKitSetup (in Program Files), not for a copy in a folder that normal users can change.",
                    L"لم يُحفظ: المهام المجدولة تعمل بصلاحيات SYSTEM، لذلك تُنشأ فقط لبرنامج SnapKit المثبّت عبر SnapKitSetup (في Program Files)، وليس لنسخة في مجلد يستطيع المستخدمون العاديون تغييره."},
    // gui pass 1
    {S_ADD_STORE, L"Add backup drive...", L"إضافة قرص نسخ احتياطي..."},
    {S_ADD_STORE_PICK, L"Choose the drive (a second hard disk or a USB hard disk) where snapshots should be kept:", L"اختر القرص (قرص صلب ثانٍ أو قرص USB خارجي) الذي تُحفظ عليه اللقطات:"},
    {S_ADD_STORE_DEF, L"Save new snapshots on %ls from now on?\n\nYes = %ls becomes the main place for new snapshots.\nNo = add it only as an extra backup drive.", L"هل تريد حفظ اللقطات الجديدة على %ls من الآن؟\n\nنعم = يصبح %ls المكان الرئيسي للقطات الجديدة.\nلا = يُضاف فقط كقرص نسخ احتياطي إضافي."},
    {S_ADD_STORE_NONE, L"No other drive was found. Connect a second hard disk or a USB hard disk (NTFS) and try again.", L"لم يتم العثور على قرص آخر. وصّل قرصاً صلباً ثانياً أو قرص USB خارجياً (NTFS) ثم حاول مرة أخرى."},
    {S_COL_FS, L"Format", L"التنسيق"},
    {S_STORE_ENC, L"Encryption...", L"التشفير..."},
    {S_STORE_ENC_ASK, L"Encrypt new snapshots saved in %ls?\n\nYes = encrypt (AES-256, the restore password is needed).\nNo = do not encrypt new snapshots.\n\nSnapshots already made stay as they are.", L"هل تريد تشفير اللقطات الجديدة المحفوظة في %ls؟\n\nنعم = تشفير (AES-256، وتلزم كلمة مرور الاستعادة).\nلا = عدم تشفير اللقطات الجديدة.\n\nاللقطات الموجودة تبقى كما هي."},
    {S_STORE_ENC_PW, L"Set a restore password first (button \"Password...\" in the main window). Encrypted snapshots need it.", L"عيّن كلمة مرور الاستعادة أولاً (زر \"كلمة المرور...\" في النافذة الرئيسية). اللقطات المشفرة تحتاج إليها."},
    {S_NAS_REMOVE, L"Remove network store", L"إزالة مخزن الشبكة"},
    {S_NAS_REMOVE_ASK, L"Stop using the network store %ls?\n\nThe snapshots on it are NOT deleted. SnapKit only stops saving there.", L"هل تريد إيقاف استخدام مخزن الشبكة %ls؟\n\nلن تُحذف اللقطات الموجودة عليه. يتوقف SnapKit فقط عن الحفظ هناك."},
    {S_NAS_NOT, L"First select a network store (\\\\server\\share) in the list.", L"اختر أولاً مخزن شبكة (\\\\server\\share) من القائمة."},
    {S_RESCUE_USB, L"Make Rescue USB...", L"إنشاء USB للإنقاذ..."},
    {S_RUSB_PICK, L"Choose the USB disk for the SnapKit Rescue USB. Start the PC from it when its hard disk has failed.", L"اختر قرص USB لإنشاء USB الإنقاذ من SnapKit. شغّل الجهاز منه عند تعطل القرص الصلب."},
    {S_RUSB_CONFIRM, L"Disk %ls (%ls) will be COMPLETELY ERASED and made into a SnapKit Rescue USB.\n\nContinue?", L"سيتم مسح القرص %ls (%ls) بالكامل وتحويله إلى USB إنقاذ من SnapKit.\n\nهل تريد المتابعة؟"},
    {S_RUSB_NONE, L"No USB disk was found. Plug in a USB pendrive or a USB hard disk and try again.", L"لم يتم العثور على قرص USB. وصّل ذاكرة USB أو قرص USB خارجياً ثم حاول مرة أخرى."},
    {S_VERIFY_ALL, L"Check all snapshots now", L"فحص كل اللقطات الآن"},
    {S_VERIFY_LOG, L"Check history", L"سجل الفحص"},
    {S_SHIELD_RESUME, L"Resume paused program", L"استئناف البرنامج المتوقف"},
    {S_SHIELD_RESUME_ASK, L"The ransomware shield paused a program that changed many files. Resume it only if you are sure it is safe (for example your own backup or photo program).\n\nResume it now?", L"أوقف درع برامج الفدية برنامجاً غيّر ملفات كثيرة. استأنفه فقط إذا كنت متأكداً أنه آمن (مثل برنامج النسخ الاحتياطي أو الصور الخاص بك).\n\nهل تريد استئنافه الآن؟"},
    {S_SHIELD_NONE, L"No program is paused by the ransomware shield right now.", L"لا يوجد الآن أي برنامج أوقفه درع برامج الفدية."},
    {S_TG_OFF, L"Turn off", L"إيقاف"},
    {S_TG_OFF_ASK, L"Turn off Telegram alerts and commands, and remove the saved bot token from this PC?", L"هل تريد إيقاف تنبيهات وأوامر تيليجرام وإزالة رمز البوت المحفوظ من هذا الجهاز؟"},
    {S_TG_ST_NONE, L"Now: Telegram is not set up.", L"الحالة الآن: تيليجرام غير مُعد."},
    {S_TG_ST_SET, L"Now: set up (chat %ls). Commands: %ls.", L"الحالة الآن: مُعد (المحادثة %ls). الأوامر: %ls."},
    {S_W_ON, L"on", L"مفعّلة"},
    {S_W_OFF, L"off", L"متوقفة"},
    {S_TIMING_LOG, L"Timing log", L"سجل الوقت"},   // feature timing: how long each snapshot / restore took
    {S_SNAP_FAIL_ASK, L"The last snapshot was not taken (%ls).\n\nReason: %ls\n\nTake a snapshot now?", L"لم تُؤخذ آخر لقطة (%ls).\n\nالسبب: %ls\n\nهل تريد التقاط لقطة الآن؟"},
    {S_SNAP_NONE_ASK, L"There is no snapshot on this PC yet. Take a snapshot now?", L"لا توجد أي لقطة على هذا الجهاز بعد. هل تريد التقاط لقطة الآن؟"},
    {S_SNAP_NOWRITERS, L"Note: the last snapshot was made without the Windows VSS writers (they did not answer). It is crash-consistent: Windows and normal files are fine.",
                       L"ملاحظة: أُخذت آخر لقطة بدون برامج النسخ في ويندوز (VSS writers) لأنها لم تستجب. اللقطة سليمة كما لو انقطع التيار: ويندوز والملفات العادية سليمة."},
    {S_LIC_WHY_TRIAL, L"Trial started %ls, ends %ls.", L"بدأت الفترة التجريبية في %ls وتنتهي في %ls."},
    {S_LIC_WHY_ENDED, L"The 15-day trial started %ls and ended %ls.", L"بدأت الفترة التجريبية (15 يوماً) في %ls وانتهت في %ls."},
    {S_LIC_WHY_CLOCK, L"SnapKit already saw the date %ls on this PC, and the clock is earlier now. Set the correct date and time - no key is needed for this.",
                      L"رأى SnapKit التاريخ %ls على هذا الجهاز من قبل، والساعة الآن أقدم منه. اضبط التاريخ والوقت الصحيحين - لا حاجة إلى مفتاح لذلك."},
    {S_LIC_WHY_DAMAGED, L"The trial data on this PC is damaged or comes from another PC (or older hardware), so the trial cannot continue here. Send the request code below to get a key.",
                        L"بيانات الفترة التجريبية على هذا الجهاز تالفة أو من جهاز آخر (أو من عتاد سابق)، لذلك لا يمكن متابعة الفترة التجريبية هنا. أرسل رمز الطلب أدناه للحصول على مفتاح."},
    {S_LIC_WHY_KEYPC, L"An activation key made for another PC is saved on this PC.", L"يوجد على هذا الجهاز مفتاح تفعيل مخصص لجهاز آخر."},
    {S_LIC_T_CLOCK, L"Stopped - PC clock set back", L"متوقف - تم إرجاع ساعة الجهاز"},
    {S_LIC_T_PC, L"Not activated for this PC", L"غير مُفعّل لهذا الجهاز"},
    {S_LIC_START_ASK, L"%ls\n\nOpen the Activate SnapKit screen now?", L"%ls\n\nهل تريد فتح شاشة تفعيل SnapKit الآن؟"},
    {S_WHY_DETAILS, L"Details", L"التفاصيل"},
    {S_SP_BTN, L"SnapKit partitions...", L"أقسام SnapKit..."},
    {S_SP_ASK, L"%ls\n\nFound %d unused SnapKit partition(s) (%ls, no snapshots) left by an earlier install.\n\nRemove the unused SnapKit partition and give the space back to C:?\n(The partition SnapKit uses and your snapshots are not touched.)",
               L"%ls\n\nتم العثور على %d قسم SnapKit غير مستخدم (%ls، بلا لقطات) من تثبيت سابق.\n\nهل تريد حذف قسم SnapKit غير المستخدم وإرجاع المساحة إلى C:؟\n(لن يُمس القسم الذي يستخدمه SnapKit ولا لقطاتك.)"},
    {S_SP_NONE, L"No unused SnapKit partition on this PC - nothing to remove.", L"لا يوجد قسم SnapKit غير مستخدم على هذا الجهاز - لا شيء للحذف."},
    {S_SP_EXTRA, L"extra SnapKit partition (disk %ls, partition %ls) - kept", L"قسم SnapKit إضافي (القرص %ls، القسم %ls) - يُحتفظ به"},
    {S_SP_DONE, L"Done: the unused SnapKit partition was removed.", L"تم: حُذف قسم SnapKit غير المستخدم."},
    {S_PF_NOTICE, skpf::NOTICE_EN, skpf::NOTICE_AR},   // the same words as the engine (src/sk_progfiles.h)
    {S_PF_OK, L"Program files: OK", L"ملفات البرنامج: سليمة"},
    {S_PF_REPAIRED_ON, L"Program files: OK - repaired on %ls", L"ملفات البرنامج: سليمة - تم إصلاحها في %ls"},
    {S_PF_CHANGED, L"Program files: CHANGED - press \"Check & repair program files\"", L"ملفات البرنامج: تم تغييرها - اضغط \"فحص وإصلاح ملفات البرنامج\""},
    {S_PF_BTN, L"Check && repair program files", L"فحص وإصلاح ملفات البرنامج"},
    {S_PF_ALL_OK, L"All SnapKit program files are the original files from setup.", L"كل ملفات برنامج SnapKit هي الملفات الأصلية من برنامج التثبيت."},
    {S_PF_FAILED, L"SnapKit could not repair: %ls.\nA SnapKit program file was changed by another program (often a virus). Run SnapKitSetup.exe /update (it puts back the original program files), then scan this PC for viruses.",
                  L"لم يتمكن SnapKit من إصلاح: %ls.\nغيّر برنامج آخر (غالباً فيروس) أحد ملفات برنامج SnapKit. شغّل SnapKitSetup.exe /update (يعيد ملفات البرنامج الأصلية)، ثم افحص هذا الجهاز بحثاً عن الفيروسات."},
    {S_PF_ROW_OK, L"OK", L"سليم"},
    {S_PF_ROW_REPAIRED, L"repaired", L"تم إصلاحه"},
    {S_PF_ROW_PENDING, L"repaired - finished at the next restart of the PC", L"تم إصلاحه - يكتمل عند إعادة تشغيل الجهاز"},
    {S_PF_ROW_CHANGED, L"changed - press \"Check & repair program files\"", L"تم تغييره - اضغط \"فحص وإصلاح ملفات البرنامج\""},
    {S_PF_ROW_MISSING, L"missing", L"مفقود"},
    {S_PF_ROW_NOSEALED, L"could not repair - setup saved no clean copy of it (run SnapKitSetup.exe /update)", L"تعذّر الإصلاح - لم يحفظ برنامج التثبيت نسخة سليمة منه (شغّل SnapKitSetup.exe /update)"},
    {S_PF_ROW_SEALEDBAD, L"could not repair - the saved clean copy was changed too (run SnapKitSetup.exe /update)", L"تعذّر الإصلاح - النسخة السليمة المحفوظة تغيّرت أيضاً (شغّل SnapKitSetup.exe /update)"},
    {S_PF_ROW_FAILED, L"could not repair - the clean copy could not be written (run SnapKitSetup.exe /update)", L"تعذّر الإصلاح - لم تُكتب النسخة السليمة (شغّل SnapKitSetup.exe /update)"},
    {S_PF_ROW_BLOCKED, L"could not repair - blocked by your antivirus (it may be infected)", L"تعذّر الإصلاح - حظره برنامج مكافحة الفيروسات (قد يكون مصاباً)"},
    {S_PF_ROW_UNREADABLE, L"could not be read right now (not a change)", L"تعذّرت قراءته الآن (ليس تغييراً)"},
    {S_PF_LOCK_YES, L"Program folder locked: yes", L"مجلد البرنامج مقفل: نعم"},
    {S_PF_LOCK_NO, L"Program folder locked: NO - %ls", L"مجلد البرنامج مقفل: لا - %ls"},
    {S_PF_AV, skpf::AV_EN, skpf::AV_AR},   // the same words as the engine (src/sk_progfiles.h)
    {S_PF_RESEALED, L"Clean copies saved again: %ls", L"حُفظت نسخ سليمة من جديد: %ls"},
    {S_PF_FILES, L"Repaired: %ls", L"تم إصلاح: %ls"},
    {S_PF_RESTART, L"The SnapKit window app itself was repaired - it starts again now.", L"تم إصلاح نافذة SnapKit نفسها - ستبدأ من جديد الآن."},
};
static int g_lang = 0;                       // 0 English, 1 Arabic
static const wchar_t* T(Str id) {
    for (auto& r : STRINGS) if (r.id == id) return g_lang ? r.ar : r.en;
    return L"?";
}
static std::wstring F(Str id, ...) {
    wchar_t buf[2048]; va_list ap; va_start(ap, id); vswprintf(buf, 2048, T(id), ap); va_end(ap);
    return buf;
}

// ---------------------------------------------------------------- engine (CLI) runner
static std::wstring exeDir() {
    wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p; return s.substr(0, s.find_last_of(L'\\'));
}
static bool os64() {
#ifdef _WIN64
    return true;
#else
    typedef BOOL (WINAPI *F_)(HANDLE, PBOOL);
    F_ f = (F_)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
    BOOL w = FALSE; if (f) f(GetCurrentProcess(), &w); return w != FALSE;
#endif
}
static std::wstring enginePath() {
    wchar_t e[MAX_PATH] = {0};
    if (skHookVar(L"SK_ENGINE", e, MAX_PATH)) return e;
    return exeDir() + (os64() ? L"\\snapkit64.exe" : L"\\snapkit32.exe");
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
// optional start-up trace for CI diagnostics: set SK_GUI_TRACE=<file>
static void trace(const std::wstring& t) {
    wchar_t p[MAX_PATH] = {0};
    if (!skHookVar(L"SK_GUI_TRACE", p, MAX_PATH)) return;
    HANDLE f = CreateFileW(p, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    std::string u = toUtf8(t + L"\r\n"); DWORD w; WriteFile(f, u.data(), (DWORD)u.size(), &w, nullptr); CloseHandle(f);
}
static std::wstring hexPw(const std::wstring& pw) {   // passed as SK_PASSWORD=hex:..., never on the command line
    std::string u = toUtf8(pw); static const wchar_t* H = L"0123456789abcdef"; std::wstring r = L"hex:";
    for (unsigned char c : u) { r += H[c >> 4]; r += H[c & 15]; }
    return r;
}
static std::wstring quoteArg(const std::wstring& a) {
    std::wstring r = L"\"";
    for (wchar_t c : a) { if (c == L'"') r += L"\\\""; else r += c; }
    if (!r.empty() && r.back() == L'\\') r += L'\\';
    return r + L"\"";
}
typedef std::vector<std::pair<std::wstring, std::wstring>> EnvList;
static int runCmdLine(std::wstring cmd, std::wstring& out, const EnvList& env, std::function<void(const std::wstring&)> onLine, const std::wstring& exe);
static int runEngine(const std::wstring& args, std::wstring& out, const EnvList& env = {}, std::function<void(const std::wstring&)> onLine = nullptr) {
    out.clear();
    std::wstring exe = enginePath();
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) { out = F(S_ENGINE_MISSING, exe.c_str()); return -1; }
    return runCmdLine(quoteArg(exe) + L" " + args, out, env, onLine, exe);
}
// gui pass 1: any command line (also a SnapKit .cmd script through cmd.exe), output captured like the engine's
static int runCmdLine(std::wstring cmd, std::wstring& out, const EnvList& env, std::function<void(const std::wstring&)> onLine, const std::wstring& exe) {
    out.clear();
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    for (auto& e : env) SetEnvironmentVariableW(e.first.c_str(), e.second.c_str());
    SetEnvironmentVariableW(L"SK_GUI", L"1");
    BOOL ok = CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    for (auto& e : env) SetEnvironmentVariableW(e.first.c_str(), nullptr);   // child has its own copy; do not keep secrets around
    CloseHandle(wr); if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) { CloseHandle(rd); out = L"cannot start " + exe; return -1; }
    std::string all, acc; char b[4096]; DWORD n;
    while (ReadFile(rd, b, sizeof(b), &n, nullptr) && n) {
        all.append(b, n);
        if (onLine) {
            acc.append(b, n);
            size_t p;
            while ((p = acc.find_first_of("\r\n")) != std::string::npos) {
                std::string l = acc.substr(0, p); acc.erase(0, p + 1);
                if (!l.empty()) onLine(fromUtf8(l));
            }
        }
    }
    if (onLine && !acc.empty()) onLine(fromUtf8(acc));
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    out = fromUtf8(all);
    return (int)code;
}
static std::vector<std::wstring> splitLines(const std::wstring& s) {
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : s) { if (c == L'\n') { if (!cur.empty() && cur.back() == L'\r') cur.pop_back(); v.push_back(cur); cur.clear(); } else cur += c; }
    if (!cur.empty()) v.push_back(cur);
    return v;
}
static std::vector<std::wstring> splitTab(const std::wstring& s) {
    std::vector<std::wstring> v; std::wstring cur;
    for (wchar_t c : s) { if (c == L'\t') { v.push_back(cur); cur.clear(); } else cur += c; }
    v.push_back(cur); return v;
}

// ---------------------------------------------------------------- main window state
enum { ID_LIST = 100, ID_LOG, ID_STATUS, ID_BTN0 = 200 };
static const Str BUTTONS[] = { S_REFRESH, S_CREATE, S_VERIFY, S_RESTORE, S_BROWSE, S_DELETE, S_LABEL, S_LOCK, S_PASSWORD, S_STORES, S_SETTINGS, S_HEALTH, S_DIFF, S_AUDIT, S_PROTECT, S_DATASHIFT, S_CONSOLE, S_ACTIVATE, S_UPDATES, S_ABOUT, S_LANG };
static const int NBUTTONS = sizeof(BUTTONS) / sizeof(BUTTONS[0]);
static HWND g_main, g_list, g_log, g_status, g_btn[NBUTTONS];
// 0.7 licence state shown in the title and the Activate screen ('license status --tsv')
struct LicInfo { std::wstring state = L"", edition, serial, expiry, request, boardSrc, online, onlineDate, reason, trialStart, trialEnd, lastSeen, why; int daysLeft = 0, trialDays = 15, snaps = 0, snapsMax = 0; bool diskChanged = false; };
static LicInfo g_lic;
static void licRefresh();
static HFONT g_font, g_mono;
static bool g_busy = false, g_selftest = false;
struct Row { std::wstring num, date, drive, label, path; unsigned long long size = 0; bool locked = false, enc = false, complete = true; std::wstring kind, parent, seal; };
static std::vector<Row> g_rows;
static const UINT WM_APP_LOG = WM_APP + 1, WM_APP_DONE = WM_APP + 2, WM_APP_START = WM_APP + 3, WM_APP_STATUS = WM_APP + 4, WM_APP_CODE = WM_APP + 5;

static DWORD rtlEx() { return g_lang ? WS_EX_LAYOUTRTL : 0; }
static UINT mbFlags() { return g_lang ? (MB_RTLREADING | MB_RIGHT) : 0; }
static int msg(HWND owner, const std::wstring& text, UINT flags) { return MessageBoxW(owner, text.c_str(), L"SnapKit", flags | mbFlags()); }
// sec fix 9: SnapKitSetup /update writes %ProgramData%\SnapKit\restore-image.txt (state=updated|failed, reason, notice=1).
// The window app shows its message once (in the chosen language), then marks it shown (notice=0).
struct ImgNote { std::wstring state, reason; bool notice = false; };
static void appendLog(const std::wstring& s);
static std::wstring imgNotePath() { wchar_t b[MAX_PATH] = {0}; ExpandEnvironmentStringsW(L"%ProgramData%\\SnapKit\\restore-image.txt", b, MAX_PATH); return b; }
static bool readImgNote(const std::wstring& path, ImgNote& n, std::string* raw = nullptr) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char b[4096]; DWORD r = 0; BOOL ok = ReadFile(h, b, sizeof(b), &r, nullptr); CloseHandle(h);
    if (!ok) return false;
    std::string s(b, r); if (raw) *raw = s;
    size_t st = 0;
    while (st < s.size()) {
        size_t e = s.find('\n', st); if (e == std::string::npos) e = s.size();
        std::string l = s.substr(st, e - st); st = e + 1;
        while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
        size_t q = l.find('='); if (q == std::string::npos) continue;
        std::string k = l.substr(0, q), v = l.substr(q + 1);
        if (k == "state") n.state = fromUtf8(v); else if (k == "reason") n.reason = fromUtf8(v).substr(0, 300); else if (k == "notice") n.notice = v == "1";
    }
    return true;
}
static std::wstring imgNoteText(const ImgNote& n) {
    if (n.state == L"updated") return T(S_IMG_UPDATED);
    if (n.state == L"failed") return F(S_IMG_FAILED, n.reason.empty() ? L"-" : n.reason.c_str());
    return L"";
}
static void showImageNotice(HWND h) {
    std::wstring p = imgNotePath(); ImgNote n; std::string raw;
    if (!readImgNote(p, n, &raw) || !n.notice) return;
    std::wstring t = imgNoteText(n); if (t.empty()) return;
    size_t at = raw.find("notice=1");
    if (at != std::string::npos) {   // shown once: notice=0 (same file, the rest kept)
        raw[at + 7] = '0';
        HANDLE f = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, raw.data(), (DWORD)raw.size(), &w, nullptr); CloseHandle(f); }
    }
    appendLog(t);
    msg(h, t, n.state == L"updated" ? MB_ICONINFORMATION : MB_ICONWARNING);
}
// vss writers fix round: at start, say plainly why SnapKit does not run (licence) and offer a snapshot when the last one failed
static void actLicense();
static void startJob(const std::wstring& args, const EnvList& env, bool raw);
static std::wstring licStatusText(const LicInfo& li);
struct GuiWhy { const wchar_t* kind; const wchar_t* en; const wchar_t* ar; };
static const GuiWhy GUI_WHY[] = {
    {L"vss-writers", L"Windows' shadow copy (VSS) did not work: its writers did not answer, and a snapshot without them failed too. Restart the PC, then take the snapshot.",
                     L"لم تعمل النسخ الظلية في ويندوز (VSS): لم تستجب برامج النسخ، وفشلت اللقطة بدونها أيضاً. أعد تشغيل الجهاز ثم التقط اللقطة."},
    {L"vss-busy", L"Another program was making a Windows shadow copy at the same time.", L"كان برنامج آخر يأخذ نسخة ظلية في ويندوز في الوقت نفسه."},
    {L"vss-space", L"Windows needs more free space on the protected drive for the shadow copy.", L"يحتاج ويندوز إلى مساحة فارغة أكبر على القرص المحمي لأخذ النسخة الظلية."},
    {L"vss-missing", L"Windows' shadow copy (VSS) is not available here.", L"النسخ الظلية في ويندوز (VSS) غير متاحة هنا."},
    {L"vss", L"Windows' shadow copy (VSS) failed. Restarting the PC usually helps.", L"فشلت النسخ الظلية في ويندوز (VSS). إعادة تشغيل الجهاز تساعد عادةً."},
    {L"store-full", L"The snapshot store is full. Delete old snapshots or use a bigger store.", L"مساحة تخزين اللقطات ممتلئة. احذف اللقطات القديمة أو استخدم مساحة تخزين أكبر."},
    {L"licence", L"SnapKit is not activated on this PC.", L"SnapKit غير مُفعّل على هذا الجهاز."},
    {L"password", L"Encrypted snapshots need the restore password.", L"تحتاج اللقطات المشفّرة إلى كلمة مرور الاستعادة."},
    {L"drive", L"The drive or the snapshot store could not be used.", L"تعذّر استخدام القرص أو مساحة تخزين اللقطات."},
    {L"error", L"The snapshot stopped with an error.", L"توقفت اللقطة بسبب خطأ."},
};
static std::wstring snapWhyText(const std::wstring& kind) {
    const GuiWhy* m = &GUI_WHY[sizeof(GUI_WHY) / sizeof(GUI_WHY[0]) - 1];
    for (auto& w : GUI_WHY) if (kind == w.kind) m = &w;
    return g_lang ? m->ar : m->en;
}
// "snapshot-why --tsv": result  kind  code  drive  time  detail  ->  text for the question (empty = nothing to ask)
static std::wstring snapAskText(const std::wstring& tsv, bool noRows, bool& noWritersNote) {
    noWritersNote = false;
    std::vector<std::wstring> f; { std::wstring cur; for (wchar_t c : tsv) { if (c == L'\t') { f.push_back(cur); cur.clear(); } else if (c != L'\r' && c != L'\n') cur += c; } f.push_back(cur); }
    if (f.size() >= 2 && f[0] == L"fail") {
        std::wstring when = f.size() >= 5 ? f[4] + (f[3].empty() ? L"" : L", " + f[3]) : L"";
        std::wstring why = snapWhyText(f[1]); if (f.size() >= 6 && !f[5].empty()) why += L"\n" + std::wstring(T(S_WHY_DETAILS)) + L": " + f[5] + (f.size() >= 3 ? L" [" + f[2] + L"]" : L"");
        return F(S_SNAP_FAIL_ASK, when.c_str(), why.c_str());
    }
    if (f.size() >= 2 && f[0] == L"ok" && f[1] == L"ok-nowriters") noWritersNote = true;
    if (noRows && (f.empty() || f[0] == L"none" || f[0].empty())) return T(S_SNAP_NONE_ASK);
    return L"";
}
static void showStartNotices(HWND h) {
    if (!g_lic.state.empty() && g_lic.state != L"trial" && g_lic.state != L"licensed") {   // says WHY a key is asked for
        if (msg(h, F(S_LIC_START_ASK, licStatusText(g_lic).c_str()), MB_YESNO | MB_ICONWARNING) == IDYES) actLicense();
        return;
    }
    std::wstring o; runEngine(L"snapshot-why --tsv", o);
    bool nw = false; std::wstring q = snapAskText(o, g_rows.empty(), nw);
    if (nw) appendLog(T(S_SNAP_NOWRITERS));
    if (!q.empty() && msg(h, q, MB_YESNO | MB_ICONQUESTION) == IDYES) startJob(L"create auto --desc " + quoteArg(L"Snapshot now"), {}, false);
}
static void setStatus(const std::wstring& s) { if (g_status) SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)s.c_str()); }
static void appendLog(const std::wstring& s) {
    if (!g_log) return;
    int len = GetWindowTextLengthW(g_log);
    if (len > 200000) { SetWindowTextW(g_log, L""); len = 0; }
    SendMessageW(g_log, EM_SETSEL, len, len);
    std::wstring t = s + L"\r\n";
    SendMessageW(g_log, EM_REPLACESEL, FALSE, (LPARAM)t.c_str());
}
static std::wstring sizeText(unsigned long long b) {
    wchar_t buf[32];
    if (b >= 1073741824ull) swprintf(buf, 32, L"%.2f GB", b / 1073741824.0); else swprintf(buf, 32, L"%.1f MB", b / 1048576.0);
    return buf;
}

// Type column: Full / Incremental (on #n) / Full (older format)
static std::wstring typeText(const Row& r) {
    if (r.kind == L"inc") return F(S_TYPE_INC, r.parent.empty() || r.parent == L"0" ? L"?" : r.parent.c_str());
    if (r.kind == L"full*") return T(S_TYPE_OLD);
    return T(S_TYPE_FULL);
}
static void fillList() {
    if (!g_list) return;
    ListView_DeleteAllItems(g_list);
    for (size_t i = 0; i < g_rows.size(); ++i) {
        const Row& r = g_rows[i];
        LVITEMW it{}; it.mask = LVIF_TEXT | LVIF_PARAM; it.iItem = (int)i; it.pszText = (LPWSTR)r.num.c_str(); it.lParam = (LPARAM)i;
        int idx = (int)SendMessageW(g_list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        std::wstring st;
        if (r.locked) st += T(S_LOCKED);
        if (r.enc) { if (!st.empty()) st += L", "; st += T(S_ENCRYPTED); }
        if (!r.complete) { if (!st.empty()) st += L", "; st += T(S_INCOMPLETE); }
        if (r.seal == L"old" || r.seal == L"other" || r.seal == L"bad") {     // sec fix 5
            if (!st.empty()) st += L", ";
            st += T(r.seal == L"old" ? S_SEAL_OLD : r.seal == L"other" ? S_SEAL_OTHER : S_SEAL_BAD);
        }
        std::wstring sz = sizeText(r.size), ty = typeText(r);
        const std::wstring* cols[] = { &r.date, &r.drive, &sz, &ty, &r.label, &st };
        for (int c = 0; c < 6; ++c) {
            LVITEMW s{}; s.iSubItem = c + 1; s.pszText = (LPWSTR)cols[c]->c_str();
            SendMessageW(g_list, LVM_SETITEMTEXTW, idx, (LPARAM)&s);
        }
    }
}
static void refresh() {
    if (g_selftest) return;
    licRefresh();
    std::wstring out;
    int rc = runEngine(L"list --tsv", out);
    g_rows.clear();
    if (rc != 0) { appendLog(out); fillList(); setStatus(T(S_READY)); return; }
    for (auto& l : splitLines(out)) {
        auto f = splitTab(l);
        if (f.size() < 9) continue;
        Row r; r.num = f[0]; r.date = f[1]; r.drive = f[2]; r.size = _wcstoui64(f[3].c_str(), nullptr, 10); r.label = f[4];
        r.locked = f[5] == L"1"; r.enc = f[6] == L"1"; r.complete = f[7] == L"1"; r.path = f[8];
        if (f.size() >= 11) { r.kind = f[9]; r.parent = f[10]; }
        if (f.size() >= 15) r.seal = f[14];        // sec fix 5: ok | old | other | bad | pw
        g_rows.push_back(r);
    }
    fillList();
    setStatus(T(S_READY));
}
static int selectedRow() {
    if (!g_list) return -1;
    int i = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (i < 0) return -1;
    LVITEMW it{}; it.mask = LVIF_PARAM; it.iItem = i;
    SendMessageW(g_list, LVM_GETITEMW, 0, (LPARAM)&it);
    return (int)it.lParam;
}

// ---------------------------------------------------------------- 0.7 licence text
static LicInfo licParse(const std::wstring& tsv) {
    LicInfo li;
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 12) continue;
        li.state = f[0]; li.daysLeft = _wtoi(f[1].c_str()); li.trialDays = _wtoi(f[2].c_str()); li.snaps = _wtoi(f[3].c_str()); li.snapsMax = _wtoi(f[4].c_str());
        li.edition = f[5]; li.serial = f[6]; li.expiry = f[8]; li.request = f[9]; li.boardSrc = f[10]; li.diskChanged = f[11] == L"1";
        if (f.size() >= 13) li.online = f[12];
        if (f.size() >= 14) li.onlineDate = f[13];
        if (f.size() >= 19) { li.reason = f[14]; li.trialStart = f[15]; li.trialEnd = f[16]; li.lastSeen = f[17]; li.why = f[18]; }   // 2026-12-23: reason + dates
        break;
    }
    return li;
}
static std::wstring licStatusText(const LicInfo& li) {
    std::wstring t;
    if (li.state == L"licensed") { t = F(S_LIC_ST_LICENSED, li.edition.c_str(), li.serial.c_str(), li.expiry == L"never" ? (g_lang ? L"دائم" : L"no end date") : li.expiry.c_str()); if (li.diskChanged) t += std::wstring(L"\n") + T(S_LIC_DISK);
                                   if (li.online == L"ok") t += L"\n" + F(S_LIC_ON_OK, li.onlineDate.c_str()); else if (li.online == L"pending" || li.online == L"invalid") t += std::wstring(L"\n") + T(S_LIC_ON_PENDING); }
    else if (li.state == L"trial") { t = F(S_LIC_ST_TRIAL, li.daysLeft, li.trialDays); if (li.snapsMax > 0) t += L"\n" + F(S_LIC_ST_SNAPS, li.snaps >= li.snapsMax ? 0 : li.snapsMax - li.snaps, li.snapsMax);
                                     if (!li.trialStart.empty()) t += L"\n" + F(S_LIC_WHY_TRIAL, li.trialStart.c_str(), li.trialEnd.c_str()); }
    else if (li.state == L"ended") { t = T(S_LIC_ST_ENDED); if (!li.trialStart.empty()) t += L"\n" + F(S_LIC_WHY_ENDED, li.trialStart.c_str(), li.trialEnd.c_str()); }
    else if (li.state == L"clock") { t = T(S_LIC_ST_CLOCK); if (!li.lastSeen.empty()) t += L"\n" + F(S_LIC_WHY_CLOCK, li.lastSeen.c_str()); }
    else if (li.state == L"pcchanged") t = li.reason == L"trial-data-damaged" ? std::wstring(T(S_LIC_WHY_DAMAGED)) : li.reason == L"key-other-pc" ? std::wstring(T(S_LIC_ST_PC)) + L"\n" + T(S_LIC_WHY_KEYPC) : std::wstring(T(S_LIC_ST_PC));
    else if (li.state == L"changed") { t = T(S_LIC_ST_CHANGED); if (!li.why.empty()) t += L"\n(" + li.why + L")"; }   // fix selfcheck: the exact file + hashes
    else if (li.state == L"duplicate") t = T(S_LIC_ST_DUP);
    else if (li.state == L"blocked") t = T(S_LIC_ST_BLOCKED);
    return t;
}
static std::wstring titleText() {
    std::wstring t = T(S_TITLE);
#if SK_BUILD_IS_TEST
    t += L"  -" SK_BUILD_TAG_W;   // sec fix 4: "SnapKit 0.7 - ... -  TEST BUILD"
#endif
    if (g_lic.state == L"trial") t += L"  -  " + F(S_LIC_T_TRIAL, g_lic.daysLeft);
    else if (g_lic.state == L"licensed") t += std::wstring(L"  -  ") + T(S_LIC_T_ACT);
    else if (g_lic.state == L"duplicate" || g_lic.state == L"blocked" || g_lic.state == L"changed") t += std::wstring(L"  -  ") + T(S_LIC_T_STOP);
    else if (g_lic.state == L"clock") t += std::wstring(L"  -  ") + T(S_LIC_T_CLOCK);       // was "Trial ended - activate" for every other state
    else if (g_lic.state == L"pcchanged") t += std::wstring(L"  -  ") + T(S_LIC_T_PC);
    else if (!g_lic.state.empty()) t += std::wstring(L"  -  ") + T(S_LIC_T_ENDED);
    return t;
}
// engine exit codes 80-87 (licence / trial) -> plain words; empty for any other code
static std::wstring licCodeText(int rc) {
    switch (rc) {
    case 80: return std::wstring(T(S_LIC_ST_ENDED));
    case 81: return T(S_LIC_ST_CLOCK);
    case 82: return T(S_LIC_E82);
    case 83: return T(S_LIC_E83);
    case 84: return T(S_LIC_E84);
    case 85: return T(S_LIC_E85);
    case 86: return T(S_LIC_E86);
    case 87: return T(S_LIC_ST_CHANGED);
    case 88: return T(S_LIC_ST_DUP);
    case 89: return T(S_LIC_ST_BLOCKED);
    }
    return L"";
}
static void licRefresh() {
    if (g_selftest) return;
    std::wstring o; runEngine(L"license status --tsv", o);
    g_lic = licParse(o);
    if (g_main) SetWindowTextW(g_main, titleText().c_str());
}

// ---------------------------------------------------------------- layout + live language switch
static const int BTN_PAD = 24;   // fix toolbar: room for the button's 3D edge + focus rectangle around the text
static int g_btnRows = 2;
static void layout() {
    if (!g_main || !g_status || !g_list || !g_log) return;
    RECT rc; GetClientRect(g_main, &rc);
    int W = rc.right, H = rc.bottom, m = 8;
    // fix toolbar (2026-12-24, real Win10 32-bit PC at 100%): the buttons used to get one equal width (window / 11), so long
    // labels were cut on both sides ("eate snapsho", "ock / Unlocl", "tores & disk"). Now every button is as wide as its own
    // text in the window font (+ padding), they flow into as many rows as the window width needs, and each full row is
    // stretched evenly to the window edge. Works the same for English and Arabic (RTL mirrors the positions).
    int widths[NBUTTONS]; int bh = 30;
    {   HDC dc = GetDC(g_main); HGDIOBJ old = SelectObject(dc, g_font ? (HGDIOBJ)g_font : GetStockObject(DEFAULT_GUI_FONT));
        for (int i = 0; i < NBUTTONS; ++i) {
            wchar_t b[256] = {0}; int n = GetWindowTextW(g_btn[i], b, 256); SIZE sz{0, 0};
            GetTextExtentPoint32W(dc, b, n, &sz);
            widths[i] = sz.cx + BTN_PAD; if (widths[i] < 64) widths[i] = 64; if (widths[i] > W - 2 * m) widths[i] = W - 2 * m;
            if (sz.cy + 14 > bh) bh = sz.cy + 14;
        }
        SelectObject(dc, old); ReleaseDC(g_main, dc); }
    int rowOf[NBUTTONS], rows = 1, x = m;
    for (int i = 0; i < NBUTTONS; ++i) { if (x > m && x + widths[i] > W - m) { ++rows; x = m; } rowOf[i] = rows - 1; x += widths[i] + m; }
    for (int r = 0, i = 0; r < rows; ++r) {
        int first = i, used = 0; while (i < NBUTTONS && rowOf[i] == r) { used += widths[i] + m; ++i; }
        int cnt = i - first, extra = (W - m) - (m + used) + m; if (extra < 0) extra = 0;
        bool stretch = r < rows - 1 || used > (W - m) * 2 / 3;      // last row: stretched only when it is nearly full
        int xx = m;
        for (int k = first; k < i; ++k) {
            int w = widths[k] + (stretch && cnt ? extra / cnt + (k - first < extra % cnt ? 1 : 0) : 0);
            MoveWindow(g_btn[k], xx, m + r * (bh + 6), w, bh, TRUE); xx += w + m;
        }
    }
    g_btnRows = rows;
    int top = m + rows * (bh + 6) + 4;
    SendMessageW(g_status, WM_SIZE, 0, 0);
    RECT sr{0, 0, 0, 0}; GetWindowRect(g_status, &sr); int sh = sr.bottom - sr.top;
    int logH = 150;
    int listH = H - top - logH - sh - 3 * m; if (listH < 80) listH = 80;
    MoveWindow(g_list, m, top, W - 2 * m, listH, TRUE);
    MoveWindow(g_log, m, top + listH + m, W - 2 * m, logH, TRUE);
    int parts[2] = { W / 3, -1 };
    SendMessageW(g_status, SB_SETPARTS, 2, (LPARAM)parts);
}
static void buildControls() {
    HINSTANCE hi = GetModuleHandleW(nullptr);
    for (int i = 0; i < NBUTTONS; ++i) {
        g_btn[i] = CreateWindowExW(rtlEx(), L"BUTTON", T(BUTTONS[i]), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                   0, 0, 10, 10, g_main, (HMENU)(INT_PTR)(ID_BTN0 + i), hi, nullptr);
        SendMessageW(g_btn[i], WM_SETFONT, (WPARAM)g_font, TRUE);
    }
    g_list = CreateWindowExW(WS_EX_CLIENTEDGE | rtlEx(), WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                             0, 0, 10, 10, g_main, (HMENU)ID_LIST, hi, nullptr);
    SendMessageW(g_list, WM_SETFONT, (WPARAM)g_font, TRUE);
    ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    const Str cols[] = { S_COL_NUM, S_COL_DATE, S_COL_DRIVE, S_COL_SIZE, S_TYPE, S_COL_LABEL, S_COL_STATUS };
    const int widths[] = { 40, 140, 55, 85, 150, 220, 150 };
    for (int c = 0; c < 7; ++c) {
        LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM; col.pszText = (LPWSTR)T(cols[c]); col.cx = widths[c]; col.iSubItem = c;
        SendMessageW(g_list, LVM_INSERTCOLUMNW, c, (LPARAM)&col);
    }
    g_log = CreateWindowExW(WS_EX_CLIENTEDGE | rtlEx(), L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                            0, 0, 10, 10, g_main, (HMENU)ID_LOG, hi, nullptr);
    SendMessageW(g_log, WM_SETFONT, (WPARAM)g_mono, TRUE);
    g_status = CreateWindowExW(rtlEx(), STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, g_main, (HMENU)ID_STATUS, hi, nullptr);
    SendMessageW(g_status, WM_SETFONT, (WPARAM)g_font, TRUE);
    layout();
    setStatus(g_busy ? T(S_WORKING) : T(S_READY));
    SendMessageW(g_status, SB_SETTEXTW, 1, (LPARAM)T(S_FOOTER));
    SetWindowTextW(g_main, titleText().c_str());
    for (int i = 0; i < NBUTTONS; ++i) EnableWindow(g_btn[i], !g_busy || BUTTONS[i] == S_LANG || BUTTONS[i] == S_ABOUT);
}
static void setLanguage(int lang) {
    std::wstring logText;
    if (g_log) { int n = GetWindowTextLengthW(g_log); logText.resize(n + 1); GetWindowTextW(g_log, &logText[0], n + 1); logText.resize(n); }
    int sel = selectedRow();
    g_lang = lang;
    for (int i = 0; i < NBUTTONS; ++i) { if (g_btn[i]) DestroyWindow(g_btn[i]); g_btn[i] = nullptr; }
    if (g_list) DestroyWindow(g_list);
    if (g_log) DestroyWindow(g_log);
    if (g_status) DestroyWindow(g_status);
    g_list = g_log = g_status = nullptr;
    LONG_PTR ex = GetWindowLongPtrW(g_main, GWL_EXSTYLE);
    ex = lang ? (ex | WS_EX_LAYOUTRTL) : (ex & ~(LONG_PTR)WS_EX_LAYOUTRTL);
    SetWindowLongPtrW(g_main, GWL_EXSTYLE, ex);
    buildControls();
    SetWindowTextW(g_log, logText.c_str());
    fillList();
    if (sel >= 0) ListView_SetItemState(g_list, sel, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    InvalidateRect(g_main, nullptr, TRUE);
    HKEY k;
    if (!g_selftest && RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\SnapKit", 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) == ERROR_SUCCESS) {
        DWORD v = (DWORD)lang; RegSetValueExW(k, L"Language", 0, REG_DWORD, (const BYTE*)&v, sizeof(v)); RegCloseKey(k);
    }
}

// ---------------------------------------------------------------- modal dialogs (built in code, so they mirror for Arabic)
struct DlgState {
    std::vector<HWND> edits; std::vector<std::wstring> values;
    HWND list = nullptr, check = nullptr; bool checked = false; std::vector<bool> listChecks;
    int result = 0; bool done = false;
    std::function<bool(HWND, int)> onCommand;    // return true to close with that id
};
static LRESULT CALLBACK DlgProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    DlgState* st = (DlgState*)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (m) {
    case WM_COMMAND:
        if (st && HIWORD(w) == BN_CLICKED) {
            int id = LOWORD(w);
            if (id == IDOK || id == IDCANCEL || id >= 300) {
                st->values.clear();
                for (HWND e : st->edits) { int n = GetWindowTextLengthW(e); std::wstring s(n + 1, 0); GetWindowTextW(e, &s[0], n + 1); s.resize(n); st->values.push_back(s); }
                if (st->check) st->checked = SendMessageW(st->check, BM_GETCHECK, 0, 0) == BST_CHECKED;
                if (st->list) { st->listChecks.clear(); int n = ListView_GetItemCount(st->list); for (int i = 0; i < n; ++i) st->listChecks.push_back(ListView_GetCheckState(st->list, i) != 0); }
                if (st->onCommand && !st->onCommand(h, id)) return 0;
                st->result = id; st->done = true;
            }
        }
        return 0;
    case WM_NOTIFY:
        if (st && st->onCommand && ((NMHDR*)l)->code == NM_DBLCLK) { st->onCommand(h, 299); }
        return 0;
    case WM_CLOSE:
        if (st) { st->result = IDCANCEL; st->done = true; }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND newDialog(HWND owner, const std::wstring& title, int w, int h, DlgState* st) {
    RECT r{0, 0, w, h}; AdjustWindowRectEx(&r, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME);
    RECT o; GetWindowRect(owner, &o);
    int W = r.right - r.left, H = r.bottom - r.top;
    HWND d = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT | rtlEx(), DLG_CLASS, title.c_str(), WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             o.left + ((o.right - o.left) - W) / 2, o.top + ((o.bottom - o.top) - H) / 2, W, H, owner, nullptr, GetModuleHandleW(nullptr), nullptr);
    SetWindowLongPtrW(d, GWLP_USERDATA, (LONG_PTR)st);
    return d;
}
static HWND addCtl(HWND d, const wchar_t* cls, const std::wstring& text, DWORD style, int x, int y, int w, int h, int id, DWORD ex = 0) {
    HWND c = CreateWindowExW(ex | rtlEx(), cls, text.c_str(), WS_CHILD | WS_VISIBLE | style, x, y, w, h, d, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}
static int runModal(HWND owner, HWND d, DlgState& st) {
    EnableWindow(owner, FALSE);
    ShowWindow(d, SW_SHOW);
    if (!st.edits.empty()) SetFocus(st.edits[0]);
    MSG mm;
    while (!st.done) {
        BOOL r = GetMessageW(&mm, nullptr, 0, 0);
        if (r <= 0) { PostQuitMessage((int)mm.wParam); st.result = IDCANCEL; break; }
        if (mm.message == WM_KEYDOWN && mm.wParam == VK_ESCAPE) { st.result = IDCANCEL; st.done = true; break; }
        if (!IsDialogMessageW(d, &mm)) { TranslateMessage(&mm); DispatchMessageW(&mm); }
    }
    EnableWindow(owner, TRUE);
    DestroyWindow(d);
    SetForegroundWindow(owner);
    return st.result;
}
struct FieldSpec { std::wstring label; bool password; std::wstring initial; };
// text + edit fields + buttons; returns pressed id (IDOK, IDCANCEL or an extra id >= 300); values in st.values
static int formDialog(HWND owner, const std::wstring& title, const std::wstring& text, const std::vector<FieldSpec>& fields,
                      std::vector<std::wstring>& values, const std::vector<std::pair<int, std::wstring>>& extra = {}, const std::wstring& readonlyText = L"",
                      bool showOkCancel = true) {
    DlgState st;
    int W = (std::max)(460, (int)(extra.size() + (showOkCancel ? 2 : 1)) * 128 + 16), y = 12, textH = text.empty() ? 0 : (text.size() > 200 ? 120 : text.size() > 90 ? 60 : 36);
    int H = 12 + textH + (readonlyText.empty() ? 0 : 34) + (int)fields.size() * 52 + 56;
    HWND d = newDialog(owner, title, W, H, &st);
    if (textH) { addCtl(d, L"STATIC", text, 0, 12, y, W - 24, textH, -1); y += textH; }
    if (!readonlyText.empty()) { HWND e = addCtl(d, L"EDIT", readonlyText, ES_READONLY | ES_AUTOHSCROLL | WS_TABSTOP, 12, y + 4, W - 24, 24, -1, WS_EX_CLIENTEDGE); SendMessageW(e, WM_SETFONT, (WPARAM)g_mono, TRUE); y += 34; }
    for (auto& f : fields) {
        addCtl(d, L"STATIC", f.label, 0, 12, y + 4, W - 24, 20, -1);
        HWND e = addCtl(d, L"EDIT", f.initial, WS_TABSTOP | ES_AUTOHSCROLL | (f.password ? ES_PASSWORD : 0), 12, y + 24, W - 24, 24, -1, WS_EX_CLIENTEDGE);
        st.edits.push_back(e); y += 52;
    }
    std::vector<std::pair<int, std::wstring>> btns;
    if (showOkCancel) { btns.push_back({IDOK, T(S_OKBTN)}); }
    for (auto& b : extra) btns.push_back(b);
    btns.push_back({IDCANCEL, showOkCancel ? T(S_CANCEL) : T(S_CLOSE)});
    int bw = 120, x = W - 12 - (int)btns.size() * (bw + 8) + 8;
    for (auto& b : btns) { addCtl(d, L"BUTTON", b.second, WS_TABSTOP | (b.first == IDOK ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON), x, H - 44, bw, 30, b.first); x += bw + 8; }
    int r = runModal(owner, d, st);
    values = st.values;
    return r;
}
static void textDialog(HWND owner, const std::wstring& title, const std::wstring& text) {
    DlgState st; int W = 760, H = 460;
    HWND d = newDialog(owner, title, W, H, &st);
    std::wstring t; for (wchar_t c : text) { if (c == L'\n') t += L"\r\n"; else if (c != L'\r') t += c; }
    HWND e = addCtl(d, L"EDIT", t, ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP, 12, 12, W - 24, H - 70, -1, WS_EX_CLIENTEDGE);
    SendMessageW(e, WM_SETFONT, (WPARAM)g_mono, TRUE);
    addCtl(d, L"BUTTON", T(S_CLOSE), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 132, H - 44, 120, 30, IDCANCEL);
    runModal(owner, d, st);
}
static bool askPassword(HWND owner, std::wstring& pw) {
    std::vector<std::wstring> v;
    if (formDialog(owner, T(S_PASSWORD), L"", {{T(S_ENTER_PW), true, L""}}, v) != IDOK || v.empty()) return false;
    pw = v[0]; return true;
}
static bool passwordIsSet() { std::wstring o; return runEngine(L"password status", o) == 0; }
// password gate for restore / delete: empty env when none is set
static bool passwordEnv(HWND owner, EnvList& env) {
    if (!passwordIsSet()) return true;
    for (int i = 0; i < 3; ++i) {
        std::wstring pw;
        if (!askPassword(owner, pw)) return false;
        std::wstring o;
        if (runEngine(L"password check", o, {{L"SK_PASSWORD", hexPw(pw)}}) == 0) { env.push_back({L"SK_PASSWORD", hexPw(pw)}); return true; }
        msg(owner, T(S_WRONG_PW), MB_ICONWARNING);
    }
    return false;
}

// sec fix 5 (H2): a snapshot without this PC's seal (older format / other PC) is used only after the user trusts it here;
// trusting runs "snapkit trust <#> --yes" (checks every chunk again, then seals it and its parents for this PC).
// A changed snapshot ("bad") is refused. env: the restore password env when the caller already asked for it.
static bool ensureTrusted(int r, EnvList& env) {
    if (r < 0 || r >= (int)g_rows.size()) return false;
    std::wstring num = g_rows[r].num, seal = g_rows[r].seal;
    if (seal == L"bad") { msg(g_main, F(S_SEAL_BAD_MSG, num.c_str()), MB_ICONERROR); return false; }
    if (seal != L"old" && seal != L"other") return true;             // ok, pw (encrypted: checked with its key), or an older engine
    std::wstring q = F(S_SEAL_ASK, num.c_str(), T(seal == L"old" ? S_SEAL_WHY_OLD : S_SEAL_WHY_OTHER)) + L"\n\n" + T(S_FOOTER);
    if (msg(g_main, q, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
    if (env.empty() && !passwordEnv(g_main, env)) return false;
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runEngine(L"trust " + num + L" --yes", o, env); SetCursor(old);
    appendLog(L"> snapkit trust " + num + L" --yes"); appendLog(o);
    if (rc == 47) { msg(g_main, F(S_SEAL_BAD_MSG, num.c_str()), MB_ICONERROR); refresh(); return false; }
    if (rc != 0) { msg(g_main, F(S_SEAL_FAIL, rc), MB_ICONERROR); return false; }
    refresh();
    return true;
}

// ---------------------------------------------------------------- background jobs
struct Job { std::wstring args; EnvList env; bool raw = false; };   // raw (gui pass 1): args is a whole command line (a SnapKit .cmd script)
static std::wstring g_jobArgs;
static DWORD WINAPI jobThread(LPVOID p) {
    Job* j = (Job*)p; std::wstring out, url = L"google.com/device";
    auto onl = [&url](const std::wstring& l) {
        size_t a = l.find(L" open  "), b = l.find(L"  and enter the code");
        if (a != std::wstring::npos && b != std::wstring::npos && b > a + 7) url = l.substr(a + 7, b - a - 7);
        if (l.compare(0, 13, L"DEVICE-CODE: ") == 0) PostMessageW(g_main, WM_APP_CODE, 0, (LPARAM)new std::wstring(F(S_CL_CODE_SHOW, url.c_str(), l.substr(13).c_str())));
        bool progress = l.size() > 3 && l[0] == L' ' && l[1] == L' ' && l.find(L'%') != std::wstring::npos;
        PostMessageW(g_main, progress ? WM_APP_STATUS : WM_APP_LOG, 0, (LPARAM)new std::wstring(l));
    };
    int rc = j->raw ? runCmdLine(j->args, out, j->env, onl, L"cmd.exe") : runEngine(j->args, out, j->env, onl);
    for (auto& e : j->env) SecureZeroMemory(&e.second[0], e.second.size() * sizeof(wchar_t));
    delete j;
    PostMessageW(g_main, WM_APP_DONE, (WPARAM)rc, 0);
    return 0;
}
static void startJob(const std::wstring& args, const EnvList& env = {}, bool raw = false) {
    g_busy = true;
    for (int i = 0; i < NBUTTONS; ++i) EnableWindow(g_btn[i], BUTTONS[i] == S_LANG || BUTTONS[i] == S_ABOUT);
    setStatus(T(S_WORKING));
    appendLog(L"> snapkit " + args);
    g_jobArgs = args;
    Job* j = new Job{args, env, raw};
    HANDLE t = CreateThread(nullptr, 0, jobThread, j, 0, nullptr);
    if (t) CloseHandle(t); else { delete j; g_busy = false; }
}

// ---------------------------------------------------------------- actions
static bool needSel(int& r) {
    r = selectedRow();
    if (r < 0 || r >= (int)g_rows.size()) { msg(g_main, T(S_SELECT_FIRST), MB_ICONINFORMATION); return false; }
    return true;
}
static void actCreate() {
    std::wstring out;
    runEngine(L"volumes --tsv", out);
    std::vector<std::wstring> letters;
    for (auto& l : splitLines(out)) { auto f = splitTab(l); if (f.size() >= 4 && !f[0].empty() && _wcsicmp(f[2].c_str(), L"NTFS") == 0 && _wcsicmp(f[1].c_str(), L"SNAPSTORE") != 0) letters.push_back(f[0] + L"  " + f[1]); }
    DlgState st; int W = 460, H = 480;
    HWND d = newDialog(g_main, T(S_CREATE), W, H, &st);
    addCtl(d, L"STATIC", T(S_CHOOSE_DRIVES), 0, 12, 12, W - 24, 20, -1);
    st.list = addCtl(d, WC_LISTVIEWW, L"", LVS_REPORT | LVS_NOCOLUMNHEADER | LVS_SINGLESEL | WS_TABSTOP, 12, 34, W - 24, 160, -1, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(st.list, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT);
    LVCOLUMNW col{}; col.mask = LVCF_WIDTH; col.cx = W - 50; SendMessageW(st.list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    for (size_t i = 0; i < letters.size(); ++i) { LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = (int)i; it.pszText = (LPWSTR)letters[i].c_str(); SendMessageW(st.list, LVM_INSERTITEMW, 0, (LPARAM)&it); }
    addCtl(d, L"STATIC", T(S_LABEL_PROMPT), 0, 12, 204, W - 24, 20, -1);
    st.edits.push_back(addCtl(d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 12, 226, W - 24, 24, -1, WS_EX_CLIENTEDGE));
    st.check = addCtl(d, L"BUTTON", T(S_ENCRYPT), WS_TABSTOP | BS_AUTOCHECKBOX, 12, 262, W - 24, 24, -1);
    addCtl(d, L"STATIC", T(S_LEVEL), 0, 12, 296, 150, 20, -1);
    HWND combo = addCtl(d, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 170, 292, W - 182, 120, -1);
    for (Str lv : {S_LV_FAST, S_LV_BAL, S_LV_MAX}) SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)T(lv));
    SendMessageW(combo, CB_SETCURSEL, 1, 0);
    HWND chkFull = addCtl(d, L"BUTTON", T(S_FULL), WS_TABSTOP | BS_AUTOCHECKBOX, 12, 326, W - 24, 24, -1);
    HWND chkBg = addCtl(d, L"BUTTON", T(S_BACKGROUND), WS_TABSTOP | BS_AUTOCHECKBOX, 12, 356, W - 24, 24, -1);
    int level = 1; bool full = false, bg = false;
    addCtl(d, L"BUTTON", T(S_OKBTN), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 264, H - 44, 120, 30, IDOK);
    addCtl(d, L"BUTTON", T(S_CANCEL), WS_TABSTOP, W - 136, H - 44, 120, 30, IDCANCEL);
    st.onCommand = [&](HWND h, int id) {
        if (id != IDOK) return true;
        level = (int)SendMessageW(combo, CB_GETCURSEL, 0, 0);
        full = SendMessageW(chkFull, BM_GETCHECK, 0, 0) == BST_CHECKED; bg = SendMessageW(chkBg, BM_GETCHECK, 0, 0) == BST_CHECKED;
        for (bool b : st.listChecks) if (b) return true;
        msg(h, T(S_NO_DRIVES), MB_ICONINFORMATION); st.done = false; return false;
    };
    if (runModal(g_main, d, st) != IDOK) return;
    std::wstring args = L"create";
    for (size_t i = 0; i < letters.size() && i < st.listChecks.size(); ++i) if (st.listChecks[i]) args += L" " + letters[i].substr(0, 2);
    // no --keep: the retention setting (smart GFS by default) decides what is kept
    if (!st.values.empty() && !st.values[0].empty()) args += L" --desc " + quoteArg(st.values[0]);
    if (st.checked) args += L" --encrypt";
    static const wchar_t* LV[] = { L"fast", L"balanced", L"max" };
    if (level >= 0 && level <= 2) args += std::wstring(L" --level ") + LV[level];
    if (full) args += L" --full";
    if (bg) args += L" --background";
    startJob(args);
}
static void actVerify() { int r; if (!needSel(r)) return; std::wstring num = g_rows[r].num; EnvList env; if (!ensureTrusted(r, env)) return; startJob(L"verify " + num, env); }
// 0.5c restore dialog: (A) full restore (delta engine; "write every part" = --full) or (B) restore deleted files only
struct RestoreUi { HWND d = nullptr, full = nullptr, all = nullptr, del = nullptr, chg = nullptr, chgPath = nullptr; bool allChunks = false, deletedOnly = false; std::wstring changedTo; };
static HWND buildRestoreDialog(DlgState& st, RestoreUi& ui, const std::wstring& confirm) {
    int W = 600, H = 380;
    ui.d = newDialog(g_main, T(S_RESTORE_TITLE), W, H, &st);
    addCtl(ui.d, L"STATIC", confirm, 0, 12, 12, W - 24, 60, -1);
    ui.full = addCtl(ui.d, L"BUTTON", T(S_RM_FULL), WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON | BS_MULTILINE, 12, 78, W - 24, 40, 310);
    ui.all = addCtl(ui.d, L"BUTTON", T(S_RM_FULLALL), WS_TABSTOP | BS_AUTOCHECKBOX, 36, 122, W - 48, 24, 312);
    ui.del = addCtl(ui.d, L"BUTTON", T(S_RM_DELETED), WS_TABSTOP | BS_AUTORADIOBUTTON | BS_MULTILINE, 12, 156, W - 24, 40, 311);
    ui.chg = addCtl(ui.d, L"BUTTON", T(S_RM_CHANGED), WS_TABSTOP | BS_AUTOCHECKBOX, 36, 200, W - 48, 24, 314);
    wchar_t docs[MAX_PATH] = {0}; SHGetFolderPathW(nullptr, CSIDL_PERSONAL, nullptr, 0, docs);
    ui.chgPath = addCtl(ui.d, L"EDIT", std::wstring(docs) + L"\\SnapKit-changed-files", WS_TABSTOP | ES_AUTOHSCROLL, 36, 228, W - 48, 24, 315, WS_EX_CLIENTEDGE);
    SendMessageW(ui.full, BM_SETCHECK, BST_CHECKED, 0);
    addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 76, W - 24, 20, -1);
    addCtl(ui.d, L"BUTTON", T(S_OKBTN), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 264, H - 44, 120, 30, IDOK);
    addCtl(ui.d, L"BUTTON", T(S_CANCEL), WS_TABSTOP, W - 136, H - 44, 120, 30, IDCANCEL);
    st.onCommand = [&ui](HWND, int id) {
        if (id >= 300 && id != IDOK && id != IDCANCEL) return false;
        ui.allChunks = SendMessageW(ui.all, BM_GETCHECK, 0, 0) == BST_CHECKED;
        ui.deletedOnly = SendMessageW(ui.del, BM_GETCHECK, 0, 0) == BST_CHECKED;
        ui.changedTo.clear();
        if (ui.deletedOnly && SendMessageW(ui.chg, BM_GETCHECK, 0, 0) == BST_CHECKED) { int n = GetWindowTextLengthW(ui.chgPath); std::wstring t(n + 1, 0); GetWindowTextW(ui.chgPath, &t[0], n + 1); t.resize(n); ui.changedTo = t; }
        return true;
    };
    return ui.d;
}
static void restoreDeletedFlow(const std::wstring& num, const EnvList& env, const std::wstring& extra);
static void actRestore() {
    int r; if (!needSel(r)) return;
    const Row row = g_rows[r];                     // a copy: trusting (sec fix 5) refreshes the list
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    bool windowsDrive = !row.drive.empty() && towupper(row.drive[0]) == towupper(win[0]);
    DlgState st0; RestoreUi ui;
    buildRestoreDialog(st0, ui, windowsDrive ? F(S_CONFIRM_WINRESTORE, row.drive.c_str()) : F(S_CONFIRM_RESTORE, row.num.c_str(), row.drive.c_str()));
    if (runModal(g_main, ui.d, st0) != IDOK) return;
    EnvList env;
    if (!passwordEnv(g_main, env)) return;
    if (!ensureTrusted(r, env)) return;            // sec fix 5
    if (ui.deletedOnly) {          // (B) works from running Windows on every drive, also the Windows drive
        restoreDeletedFlow(row.num, env, ui.changedTo.empty() ? L"" : L" --changed-to " + quoteArg(ui.changedTo));
        return;
    }
    if (windowsDrive) {
        std::wstring o;
        int rc = runEngine(L"restore-at-boot", o, env);        // the restore menu asks the mode + password again before it writes
        appendLog(o);
        if (rc == 0) { STARTUPINFOW si{sizeof(si)}; PROCESS_INFORMATION pi{}; wchar_t cmd[] = L"shutdown.exe /r /t 5 /c \"SnapKit Restore\"";
                       if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } }
        else msg(g_main, F(S_FAILED, rc), MB_ICONERROR);
        return;
    }
    startJob(L"restore " + row.num + L" --target auto --yes" + (ui.allChunks ? L" --full" : L""), env);
}
static void actDelete() {
    int r; if (!needSel(r)) return;
    if (g_rows[r].locked) { msg(g_main, T(S_LOCKED_NO_DELETE), MB_ICONINFORMATION); return; }
    if (msg(g_main, F(S_CONFIRM_DELETE, g_rows[r].num.c_str()), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    EnvList env; if (!passwordEnv(g_main, env)) return;
    startJob(L"delete " + g_rows[r].num, env);
}
static void actLabel() {
    int r; if (!needSel(r)) return;
    std::vector<std::wstring> v;
    if (formDialog(g_main, T(S_LABEL), L"", {{T(S_LABEL_PROMPT), false, g_rows[r].label}}, v) != IDOK || v.empty()) return;
    std::wstring o; int rc = runEngine(L"label " + g_rows[r].num + L" " + quoteArg(v[0]), o);
    appendLog(o); if (rc) msg(g_main, F(S_FAILED, rc), MB_ICONERROR);
    refresh();
}
static void actLock() {
    int r; if (!needSel(r)) return;
    std::wstring o; int rc = runEngine((g_rows[r].locked ? L"unlock " : L"lock ") + g_rows[r].num, o);
    appendLog(o); if (rc) msg(g_main, F(S_FAILED, rc), MB_ICONERROR);
    refresh();
}
// sec fix 16 (M5): 0 = too short (under 8), 1 = easy to guess, 2 = fine (same rules as the engine's hint)
static int pwStrength(const std::wstring& pw) {
    if (pw.size() < 8) return 0;
    std::wstring l = pw; for (auto& c : l) c = (wchar_t)towlower(c);
    static const wchar_t* common[] = { L"password", L"12345678", L"123456789", L"1234567890", L"qwertyui", L"qwerty123", L"iloveyou", L"admin123", L"11111111", L"00000000", L"abc12345", L"passw0rd" };
    for (auto* c : common) if (l.find(c) != std::wstring::npos && l.size() <= wcslen(c) + 3) return 1;
    bool same = true, run = true;
    for (size_t i = 1; i < l.size(); ++i) { if (l[i] != l[0]) same = false; if (l[i] != l[i - 1] + 1 && l[i] != l[i - 1] - 1) run = false; }
    if (same || run) return 1;
    bool lo = false, up = false, di = false, ot = false;
    for (wchar_t c : pw) { if (iswlower(c)) lo = true; else if (iswupper(c)) up = true; else if (iswdigit(c)) di = true; else ot = true; }
    return (pw.size() < 12 && lo + up + di + ot <= 1) ? 1 : 2;
}
static bool pwAcceptable(HWND h, const std::wstring& pw) {      // ask before a weak password, refuse a short one
    int s = pwStrength(pw);
    if (s == 0) { msg(h, T(S_PW_SHORT), MB_ICONWARNING); return false; }
    return s == 2 || msg(h, T(S_PW_WEAK), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}
// sec fix 27: same rule as "snapkit telegram set --chat" (sec fix 22): a private chat id is a positive number
static bool chatAcceptable(const std::wstring& c) {
    if (c.empty() || c.size() > 15) return false;
    for (wchar_t ch : c) if (ch < L'0' || ch > L'9') return false;
    return c != std::wstring(c.size(), L'0');
}
// sec fix 27: the engine refused a SYSTEM task (sec fix 18, exit 9 "task ... not created") -> plain EN / AR reason first
static std::wstring schedNote(const std::wstring& engineOut) { return engineOut.find(L"not created") != std::wstring::npos ? std::wstring(T(S_SCHED_ADMIN)) + L"\n\n" : L""; }
static bool pinAcceptable(const std::wstring& pin) { if (pin.size() < 6) return false; for (wchar_t c : pin) if (c < L'0' || c > L'9') return false; return true; }
static void actPassword() {
    bool set = passwordIsSet();
    std::vector<std::wstring> v;
    int b = formDialog(g_main, T(S_PASSWORD), set ? T(S_PW_IS_SET) : T(S_PW_NOT_SET), {},
                       v, set ? std::vector<std::pair<int, std::wstring>>{{300, T(S_PW_SET_BTN)}, {301, T(S_PW_CLEAR_BTN)}, {302, T(S_PW_RESET_BTN)}}
                              : std::vector<std::pair<int, std::wstring>>{{300, T(S_PW_SET_BTN)}}, L"", false);
    std::wstring o; int rc = 0;
    if (b == 300) {
        std::vector<FieldSpec> f; if (set) f.push_back({T(S_CUR_PW), true, L""});
        f.push_back({T(S_NEW_PW), true, L""}); f.push_back({T(S_CONFIRM_PW), true, L""});
        if (formDialog(g_main, T(S_PW_SET_BTN), T(S_PW_HINT), f, v) != IDOK) return;
        size_t k = set ? 1 : 0;
        if (v.size() < k + 2 || v[k] != v[k + 1]) { msg(g_main, T(S_PW_MISMATCH), MB_ICONWARNING); return; }
        if (!pwAcceptable(g_main, v[k])) return;
        EnvList env{{L"SK_NEW_PASSWORD", hexPw(v[k])}}; if (set) env.push_back({L"SK_PASSWORD", hexPw(v[0])});
        rc = runEngine(L"password set", o, env);
    } else if (b == 301) {
        std::wstring pw; if (!askPassword(g_main, pw)) return;
        rc = runEngine(L"password clear", o, {{L"SK_PASSWORD", hexPw(pw)}});
    } else if (b == 302) {
        rc = runEngine(L"reset-request", o);
        appendLog(o);
        std::wstring code;
        for (auto& l : splitLines(o)) if (l.rfind(L"Request code:", 0) == 0) code = l.substr(13);
        while (!code.empty() && code[0] == L' ') code.erase(0, 1);
        if (rc || code.empty()) { msg(g_main, F(S_FAILED, rc), MB_ICONERROR); return; }
        if (formDialog(g_main, T(S_PW_RESET_BTN), T(S_RESET_INFO), {{T(S_RESET_CODE), false, L""}, {T(S_NEW_PW), true, L""}, {T(S_CONFIRM_PW), true, L""}}, v, {}, code) != IDOK) return;
        if (v.size() < 3 || v[1] != v[2]) { msg(g_main, T(S_PW_MISMATCH), MB_ICONWARNING); return; }
        if (!v[1].empty() && !pwAcceptable(g_main, v[1])) return;
        EnvList env; if (!v[1].empty()) env.push_back({L"SK_NEW_PASSWORD", hexPw(v[1])});
        rc = runEngine(L"reset-apply " + quoteArg(v[0]), o, env);
        if (rc == 22) { appendLog(o); msg(g_main, F(S_FAILED, rc) + L"\n" + T(S_RESET_REFUSED) + L"\n\n" + o, MB_ICONERROR); return; }   // sec fix 27
    } else return;
    appendLog(o);
    msg(g_main, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)), rc ? MB_ICONERROR : MB_ICONINFORMATION);
}
// ---- 0.5b dialogs. Each one is built by its own function so --selftest can build it headless in both languages.
static HWND addList(HWND d, int x, int y, int w, int h, const std::vector<std::pair<Str, int>>& cols) {
    HWND l = addCtl(d, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, x, y, w, h, -1, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(l, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    for (size_t c = 0; c < cols.size(); ++c) { LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH; col.pszText = (LPWSTR)T(cols[c].first); col.cx = cols[c].second; SendMessageW(l, LVM_INSERTCOLUMNW, (int)c, (LPARAM)&col); }
    return l;
}
static void listSet(HWND l, const std::vector<std::vector<std::wstring>>& rows) {
    ListView_DeleteAllItems(l);
    for (size_t i = 0; i < rows.size(); ++i) {
        LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = (int)i; it.pszText = (LPWSTR)rows[i][0].c_str();
        int idx = (int)SendMessageW(l, LVM_INSERTITEMW, 0, (LPARAM)&it);
        for (size_t c = 1; c < rows[i].size(); ++c) { LVITEMW s{}; s.iSubItem = (int)c; s.pszText = (LPWSTR)rows[i][c].c_str(); SendMessageW(l, LVM_SETITEMTEXTW, idx, (LPARAM)&s); }
    }
}
static std::wstring healthText(const std::wstring& st) {
    if (st == L"OK") return T(S_H_OK);
    if (st == L"WARNING") return T(S_H_WARN);
    if (st == L"FAILING") return T(S_H_FAIL);
    return T(S_H_UNKNOWN);
}

// Stores: list (with NAS + per-drive map), move store (copy + verify), add NAS, cross-store plan, space check, disks
struct StoresUi { HWND d = nullptr, list = nullptr; std::vector<std::wstring> paths; };
static int pickDialog(HWND owner, const std::wstring& title, const std::vector<std::pair<Str, int>>& cols, const std::vector<std::vector<std::wstring>>& rows, Str action);
// gui pass 1 helpers (CLI: store-init, store-encrypt, make-rescue-usb.cmd)
static std::wstring storeEncArgs(const std::wstring& where, bool on) { return std::wstring(L"store-encrypt ") + (on ? L"on" : L"off") + L" --store " + quoteArg(where); }
static std::wstring storeInitArgs(const std::wstring& letter, bool makeDefault) { return L"store-init " + letter + (makeDefault ? L" --default" : L""); }
static std::vector<std::vector<std::wstring>> addStoreRows(const std::wstring& volTsv) {   // other NTFS / exFAT drives, not Windows, not a store
    wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH);
    std::vector<std::vector<std::wstring>> rows;
    for (auto& l : splitLines(volTsv)) {
        auto f = splitTab(l); if (f.size() < 3 || f[0].size() < 2) continue;
        if (towupper(f[0][0]) == towupper(win[0]) || _wcsicmp(f[1].c_str(), L"SNAPSTORE") == 0) continue;
        if (_wcsicmp(f[2].c_str(), L"NTFS") != 0 && _wcsicmp(f[2].c_str(), L"exFAT") != 0) continue;
        rows.push_back({f[0].substr(0, 2), f[1], f[2]});
    }
    return rows;
}
static std::vector<std::vector<std::wstring>> usbDiskRows(const std::wstring& disksTsv) {   // disk# size bus parts letters notes model
    std::vector<std::vector<std::wstring>> rows;
    for (auto& l : splitLines(disksTsv)) {
        auto f = splitTab(l); if (f.size() < 7) continue;
        bool usb = f[5].find(L"removable") != std::wstring::npos || _wcsicmp(f[2].c_str(), L"USB") == 0;
        if (!usb || f[5].find(L"WINDOWS") != std::wstring::npos || f[5].find(L"HAS-SNAPSHOTS") != std::wstring::npos) continue;
        rows.push_back({f[0], f[6], sizeText(_wcstoui64(f[1].c_str(), nullptr, 10)), f[4]});
    }
    return rows;
}
static std::wstring rescueUsbCmd(const std::wstring& disk) {
    wchar_t sys[MAX_PATH] = {0}; GetSystemDirectoryW(sys, MAX_PATH);
    return quoteArg(std::wstring(sys) + L"\\cmd.exe") + L" /c \"" + quoteArg(exeDir() + L"\\make-rescue-usb.cmd") + L" " + disk + L" --yes\"";
}
static bool actAddStore(HWND h) {
    std::wstring o; runEngine(L"volumes --tsv", o);
    auto rows = addStoreRows(o);
    if (rows.empty()) { msg(h, T(S_ADD_STORE_NONE), MB_ICONINFORMATION); return false; }
    int i = pickDialog(h, T(S_ADD_STORE_PICK), {{S_COL_DRIVE, 120}, {S_COL_LABEL, 300}, {S_COL_FS, 120}}, rows, S_ADD_STORE);
    if (i < 0 || i >= (int)rows.size()) return false;
    const std::wstring letter = rows[(size_t)i][0];
    int a = msg(h, F(S_ADD_STORE_DEF, letter.c_str(), letter.c_str()), MB_YESNOCANCEL | MB_ICONQUESTION);
    if (a == IDCANCEL) return false;
    HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runEngine(storeInitArgs(letter, a == IDYES), o); SetCursor(old);
    appendLog(o);
    msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)) + L"\n" + o, rc ? MB_ICONERROR : MB_ICONINFORMATION);
    return true;
}
static bool actRescueUsb(HWND h) {   // true = the job started (the caller closes its dialog)
    std::wstring o; runEngine(L"disks --tsv", o);
    auto rows = usbDiskRows(o);
    if (rows.empty()) { msg(h, T(S_RUSB_NONE), MB_ICONINFORMATION); return false; }
    int i = pickDialog(h, T(S_RUSB_PICK), {{S_COL_DISK, 70}, {S_COL_MODEL, 360}, {S_COL_SIZE, 120}, {S_COL_DRIVE, 120}}, rows, S_RESCUE_USB);
    if (i < 0 || i >= (int)rows.size()) return false;
    const auto& r = rows[(size_t)i];
    if (msg(h, F(S_RUSB_CONFIRM, r[0].c_str(), r[1].c_str()), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
    startJob(rescueUsbCmd(r[0]), {}, true);
    return true;
}
static HWND buildStoresDialog(DlgState& st, StoresUi& ui) {
    int W = 1080, H = 510;
    ui.d = newDialog(g_main, T(S_STORES_TITLE), W, H, &st);
    ui.list = addList(ui.d, 12, 12, W - 24, H - 150, {{S_COL_STORE, 300}, {S_COL_FREE, 90}, {S_COL_SNAPS, 80}, {S_COL_KIND, 70}, {S_COL_FOR, 90}, {S_DEFAULT_MARK, 80}});
    addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 132, W - 24, 20, -1);
    {   // gui pass 1: add a backup drive, store encryption, remove a network store, make a Rescue USB
        const std::pair<int, Str> row2[] = { {308, S_ADD_STORE}, {309, S_STORE_ENC}, {310, S_NAS_REMOVE}, {311, S_RESCUE_USB}, {312, S_SP_BTN} };
        int x2 = 12, bw2 = (W - 24 - 4 * 8) / 5;
        for (auto& b : row2) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x2, H - 92, bw2, 32, b.first); x2 += bw2 + 8; }
    }
    const std::pair<int, Str> btns[] = { {300, S_MOVE_STORE}, {301, S_ADD_NAS}, {302, S_PLAN}, {303, S_SPACE}, {304, S_DISKS}, {305, S_CLONE}, {306, S_HWFIX}, {307, S_TRUST_STORE}, {IDCANCEL, S_CLOSE} };
    int x = 12, bw = (W - 24 - 8 * 8) / 9;
    for (auto& b : btns) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x, H - 50, bw, 32, b.first); x += bw + 8; }
    return ui.d;
}
static void loadStores(StoresUi& ui) {
    std::wstring o; runEngine(L"stores --tsv", o);
    std::vector<std::vector<std::wstring>> rows; ui.paths.clear();
    for (auto& l : splitLines(o)) {
        auto f = splitTab(l); if (f.size() < 7) continue;
        ui.paths.push_back(f[0]);
        rows.push_back({f[0], sizeText(_wcstoui64(f[1].c_str(), nullptr, 10)), f[3], f[5], f[6], f[4] == L"1" ? T(S_DEFAULT_MARK) : L""});
    }
    // extra stores fix: SnapKit partitions that are not the one in use and still hold snapshots are listed (never deleted)
    std::wstring sp; runEngine(L"store-part list --tsv", sp);
    for (auto& l : splitLines(sp)) {
        auto f = splitTab(l); if (f.size() < 8 || f[0] != L"store" || f[7] != L"extra") continue;
        ui.paths.push_back(f[1] + L"snapkit");
        rows.push_back({f[1] + L"snapkit", sizeText(_wcstoui64(f[4].c_str(), nullptr, 10) << 20), f[5], F(S_SP_EXTRA, f[2].c_str(), f[3].c_str()), L"", L""});
    }
    listSet(ui.list, rows);
}
// extra stores fix: list every SnapKit partition; when one is unused (no snapshots, not the one in use) ask - default No
static int spUnusedCount(const std::wstring& tsv, unsigned long long& mb) {
    int n = 0; mb = 0;
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() >= 8 && f[0] == L"store" && f[7] == L"unused") { ++n; mb += _wcstoui64(f[4].c_str(), nullptr, 10); } }
    return n;
}
static void actStoreParts(HWND h) {
    std::wstring tsv, text; runEngine(L"store-part list --tsv", tsv); runEngine(L"store-part list", text);
    unsigned long long mb = 0; int n = spUnusedCount(tsv, mb);
    if (!n) { textDialog(h, T(S_SP_BTN), text + L"\n" + T(S_SP_NONE)); return; }
    if (msg(h, F(S_SP_ASK, text.c_str(), n, sizeText(mb << 20).c_str()), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return;
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runEngine(L"store-part remove-unused --yes", o); SetCursor(old);
    appendLog(L"> snapkit store-part remove-unused --yes"); appendLog(o);
    msg(h, rc == 0 ? std::wstring(T(S_SP_DONE)) + L"\n\n" + o : F(S_FAILED, rc) + L"\n" + o, rc ? MB_ICONERROR : MB_ICONINFORMATION);
}
// sec fix 10: "Trust this backup drive" = snapkit store-register <X:|folder> (signs the store with this PC's key so the
// restore system uses it). The engine does all the work; this only asks, runs it and turns the exit code into words.
static std::wstring storeRegText(int rc, const std::wstring& where) {
    if (rc == 0) return F(S_TRUST_OK, where.c_str());
    if (rc == 4) return F(S_TRUST_NOT_STORE, where.c_str());
    if (rc == 5) return T(S_TRUST_ADMIN);
    if (rc == 20) return T(S_TRUST_PW);
    return F(S_TRUST_FAIL, rc);
}
static int runStoreRegister(const std::wstring& where, const EnvList& env, std::wstring& out) {
    int rc = runEngine(L"store-register " + quoteArg(where), out, env);
    appendLog(L"> snapkit store-register " + where); appendLog(out);
    return rc;
}
static void actTrustStore(HWND h, const std::wstring& selected) {
    std::vector<std::wstring> v;
    if (formDialog(h, T(S_TRUST_STORE), T(S_TRUST_WHERE), {{T(S_PATH), false, selected}}, v) != IDOK || v.empty() || v[0].empty()) return;
    std::wstring where = v[0];
    if (msg(h, F(S_TRUST_CONFIRM, where.c_str()), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return;
    EnvList env;
    if (!passwordEnv(h, env)) return;
    SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)T(S_TRUST_WORKING));
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runStoreRegister(where, env, o); SetCursor(old);
    SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)(rc ? F(S_FAILED, rc) : std::wstring(T(S_READY))).c_str());
    msg(h, storeRegText(rc, where) + L"\n\n" + T(S_FOOTER), rc ? MB_ICONERROR : MB_ICONINFORMATION);
}
static void actStores() {
    DlgState st; StoresUi ui;
    buildStoresDialog(st, ui);
    loadStores(ui);
    {   // extra stores fix: an unused SnapKit partition is offered for removal once per session (default No)
        static bool asked = false;
        if (!asked && !g_selftest) { std::wstring tsv; runEngine(L"store-part list --tsv", tsv); unsigned long long mb = 0;
            if (spUnusedCount(tsv, mb) > 0) { asked = true; actStoreParts(ui.d); loadStores(ui); } }
    }
    st.onCommand = [&](HWND h, int id) {
        if (id < 300) return true;
        int sel = ListView_GetNextItem(ui.list, -1, LVNI_SELECTED);
        std::wstring o; int rc = 0;
        if (id == 307) { actTrustStore(h, sel >= 0 && sel < (int)ui.paths.size() ? ui.paths[(size_t)sel] : L""); loadStores(ui); return false; }
        if (id == 311) return actRescueUsb(h);
        if (id == 312) { actStoreParts(h); loadStores(ui); return false; }   // gui pass 1: a started job closes this dialog (progress in the main window)
        if (id == 308) { if (actAddStore(h)) loadStores(ui); return false; }
        if (id == 309 || id == 310) {
            if (sel < 0 || sel >= (int)ui.paths.size()) { msg(h, T(id == 310 ? S_NAS_NOT : S_SELECT_STORE), MB_ICONINFORMATION); return false; }
            const std::wstring where = ui.paths[(size_t)sel];
            if (id == 310) {
                if (where.compare(0, 2, L"\\\\") != 0) { msg(h, T(S_NAS_NOT), MB_ICONINFORMATION); return false; }
                if (msg(h, F(S_NAS_REMOVE_ASK, where.c_str()), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return false;
                rc = runEngine(L"nas-remove " + quoteArg(where), o);
                if (rc == 1 && where.size() > 10 && _wcsicmp(where.c_str() + where.size() - 8, L"\\snapkit") == 0)   // saved as the share, listed as share\snapkit
                    rc = runEngine(L"nas-remove " + quoteArg(where.substr(0, where.size() - 8)), o);
            } else {
                int a = msg(h, F(S_STORE_ENC_ASK, where.c_str()), MB_YESNOCANCEL | MB_ICONQUESTION);
                if (a == IDCANCEL) return false;
                rc = runEngine(storeEncArgs(where, a == IDYES), o);
                if (rc == 20) { appendLog(o); msg(h, T(S_STORE_ENC_PW), MB_ICONWARNING); return false; }
            }
        }
        if (id == 300) {
            if (sel < 0 || sel >= (int)ui.paths.size()) { msg(h, T(S_SELECT_STORE), MB_ICONINFORMATION); return false; }
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_MOVE_STORE), T(S_MOVE_DEST), {{T(S_PATH), false, L""}}, v) != IDOK || v.empty() || v[0].empty()) return false;
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            rc = runEngine(L"store-move " + quoteArg(ui.paths[(size_t)sel]) + L" " + quoteArg(v[0]), o);
            SetCursor(old);
        } else if (id == 301) {
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_ADD_NAS), L"", {{T(S_NAS_UNC), false, L"\\\\"}, {T(S_NAS_USER), false, L""}, {T(S_NAS_PASS), true, L""}}, v) != IDOK || v.size() < 3) return false;
            std::wstring args = L"nas-add " + quoteArg(v[0]);
            EnvList env;
            if (!v[1].empty()) { args += L" --user " + quoteArg(v[1]); env.push_back({L"SK_NAS_PASSWORD", hexPw(v[2])}); }
            rc = runEngine(args, o, env);
        } else if (id == 302) {
            std::wstring plan; runEngine(L"store-plan", plan);
            if (msg(h, plan + L"\n\n" + T(S_PLAN_APPLY), MB_YESNO | MB_ICONQUESTION) != IDYES) return false;
            rc = runEngine(L"store-plan --apply", o);
        } else if (id == 303) {
            rc = runEngine(L"space", o);
            textDialog(h, T(S_SPACE), o + (rc == 31 ? std::wstring(L"\n") + T(S_SPACE_LOW) : L""));
            return false;
        } else if (id == 304) {
            std::wstring a; runEngine(L"disks", a); textDialog(h, T(S_DISKS), a + L"\n" + T(S_FOOTER)); return false;
        } else if (id == 305) {   // 0.6: disk clone - plan (dry run) first, then the real clone after a yes
            std::wstring dk, win; runEngine(L"disks", dk); runEngine(L"diskof C:", win);
            while (!win.empty() && (win.back() == L'\n' || win.back() == L'\r' || win.back() == L' ')) win.pop_back();
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_CLONE), T(S_CLONE_INFO), {{T(S_CLONE_SRC), false, win}, {T(S_CLONE_DST), false, L""}}, v) != IDOK || v.size() < 2 || v[0].empty() || v[1].empty()) return false;
            std::wstring args = L"clone " + quoteArg(v[0]) + L" " + quoteArg(v[1]), plan;
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            rc = runEngine(args + L" --dryrun", plan); SetCursor(old);
            if (rc) { textDialog(h, T(S_CLONE), F(S_FAILED, rc) + L"\n" + plan); return false; }
            if (msg(h, plan + L"\n\n" + T(S_CLONE_CONFIRM), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            rc = runEngine(args + L" --yes", o); SetCursor(old);
        } else if (id == 306) {   // 0.6: restored Windows onto different hardware - plan (dry run) first, then apply after a yes
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_HWFIX), T(S_HWFIX_INFO), {{T(S_HWFIX_DRIVE), false, L""}, {T(S_HWFIX_DRIVERS), false, L""}}, v) != IDOK || v.size() < 2 || v[0].empty()) return false;
            std::wstring args = L"hwfix " + quoteArg(v[0]) + (v[1].empty() ? L"" : L" --drivers " + quoteArg(v[1])), plan;
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            rc = runEngine(args + L" --dryrun", plan); SetCursor(old);
            if (rc) { textDialog(h, T(S_HWFIX), F(S_FAILED, rc) + L"\n" + plan); return false; }
            if (msg(h, plan + L"\n\n" + T(S_HWFIX_CONFIRM), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            rc = runEngine(args + L" --yes", o); SetCursor(old);
        }
        appendLog(o);
        msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)) + L"\n" + o, rc ? MB_ICONERROR : MB_ICONINFORMATION);
        loadStores(ui);
        return false;
    };
    runModal(g_main, ui.d, st);
    refresh();
}

// Disk Health Guard
struct HealthUi { HWND d = nullptr, list = nullptr; };
static HWND buildHealthDialog(DlgState& st, HealthUi& ui) {
    int W = 820, H = 380;
    ui.d = newDialog(g_main, T(S_HEALTH_TITLE), W, H, &st);
    ui.list = addList(ui.d, 12, 12, W - 24, H - 80, {{S_COL_DISK, 50}, {S_COL_MODEL, 200}, {S_COL_HEALTH, 150}, {S_COL_TEMP, 60}, {S_COL_HOURS, 100}, {S_COL_NOTE, 230}});
    addCtl(ui.d, L"BUTTON", T(S_REFRESH), WS_TABSTOP, 12, H - 50, 120, 32, 300);
    addCtl(ui.d, L"BUTTON", T(S_VERIFY_ALL), WS_TABSTOP, 140, H - 50, 240, 32, 301);   // gui pass 1: verify-all
    addCtl(ui.d, L"BUTTON", T(S_VERIFY_LOG), WS_TABSTOP, 388, H - 50, 180, 32, 302);   // gui pass 1: verify-log
    addCtl(ui.d, L"BUTTON", T(S_TIMING_LOG), WS_TABSTOP, 576, H - 50, 104, 32, 303);   // feature timing: timing-log
    addCtl(ui.d, L"BUTTON", T(S_CLOSE), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 132, H - 50, 120, 32, IDCANCEL);
    return ui.d;
}
static void loadHealth(HealthUi& ui) {
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    runEngine(L"health --tsv", o); SetCursor(old);
    std::vector<std::vector<std::wstring>> rows;
    for (auto& l : splitLines(o)) {
        auto f = splitTab(l); if (f.size() < 7) continue;
        rows.push_back({f[0], f[3], healthText(f[1]), f[4] == L"-1" ? L"" : f[4], f[5] == L"0" ? L"" : f[5], f[6]});
    }
    listSet(ui.list, rows);
}
static void actHealth() {
    DlgState st; HealthUi ui;
    buildHealthDialog(st, ui);
    loadHealth(ui);
    bool verifyAll = false;
    st.onCommand = [&](HWND h, int id) {
        if (id == 300) { loadHealth(ui); return false; }
        if (id == 302) { std::wstring o; int rc = runEngine(L"verify-log 50", o); textDialog(h, T(S_VERIFY_LOG), rc > 1 || rc < 0 ? F(S_FAILED, rc) + L"\n" + o : o); return false; }   // 1 = nothing checked yet (the text says so)
        if (id == 303) { std::wstring o; int rc = runEngine(L"timing-log 50", o); textDialog(h, T(S_TIMING_LOG), rc > 1 || rc < 0 ? F(S_FAILED, rc) + L"\n" + o : o); return false; }   // 1 = nothing timed yet
        if (id == 301) { verifyAll = true; return true; }
        return true;
    };
    runModal(g_main, ui.d, st);
    if (verifyAll) startJob(L"verify-all --log");
}

// Settings: exclude list (Skip / Keep), retention, compression, incremental, schedules
struct SettingsUi { HWND d = nullptr, excl = nullptr, path = nullptr, skip = nullptr; std::vector<HWND> fields; std::vector<std::wstring> initial; bool skipInit = true; };
static const Str SETTING_FIELDS[] = { S_RETENTION_MODE, S_GFS, S_KEEPN, S_DEF_LEVEL, S_INCREMENTAL, S_SCH_SNAP, S_SCH_VERIFY, S_SCH_HEALTH };
static HWND buildSettingsDialog(DlgState& st, SettingsUi& ui) {
    int W = 720, H = 700;
    ui.d = newDialog(g_main, T(S_SETTINGS), W, H, &st);
    addCtl(ui.d, L"STATIC", std::wstring(T(S_EXCLUDE)) + L":  " + T(S_EXCL_INFO), 0, 12, 10, W - 24, 36, -1);
    ui.excl = addList(ui.d, 12, 50, W - 24, 170, {{S_COL_KIND, 80}, {S_PATH, W - 130}});
    ui.path = addCtl(ui.d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 12, 228, W - 24 - 4 * 108, 26, -1, WS_EX_CLIENTEDGE);
    const std::pair<int, Str> eb[] = { {300, S_ADD_SKIP}, {301, S_ADD_KEEP}, {302, S_REMOVE}, {303, S_DEFAULTS} };
    int x = W - 12 - 4 * 108 + 8;
    for (auto& b : eb) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x, 226, 100, 30, b.first); x += 108; }
    int y = 270;
    ui.fields.clear();
    for (Str f : SETTING_FIELDS) {
        addCtl(ui.d, L"STATIC", T(f), 0, 12, y + 4, 430, 22, -1);
        ui.fields.push_back(addCtl(ui.d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 450, y, W - 462, 26, -1, WS_EX_CLIENTEDGE));
        y += 36;
    }
    ui.skip = addCtl(ui.d, L"BUTTON", T(S_SKIP_UNCHANGED), WS_TABSTOP | BS_AUTOCHECKBOX, 12, y + 2, W - 24, 24, 320);   // default ON
    SendMessageW(ui.skip, BM_SETCHECK, BST_CHECKED, 0);
    addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 80, W - 24, 20, -1);
    addCtl(ui.d, L"BUTTON", T(S_APPLY), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 264, H - 50, 120, 32, 310);
    addCtl(ui.d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 136, H - 50, 120, 32, IDCANCEL);
    return ui.d;
}
static std::wstring afterEq(const std::wstring& text, const std::wstring& key) {      // "retention = gfs, gfs = 7,4,12" -> value of key
    size_t p = text.find(key + L" = "); if (p == std::wstring::npos) return L"";
    p += key.size() + 3; size_t e = p;
    while (e < text.size() && text[e] != L'\r' && text[e] != L'\n' && !(text[e] == L',' && e + 1 < text.size() && text[e + 1] == L' ')) ++e;
    return text.substr(p, e - p);
}
static void loadSettings(SettingsUi& ui) {
    std::wstring o; runEngine(L"exclude list --tsv", o);
    std::vector<std::vector<std::wstring>> rows;
    for (auto& l : splitLines(o)) { auto f = splitTab(l); if (f.size() >= 2) rows.push_back({f[0] == L"keep" ? T(S_MODE_KEEP) : T(S_MODE_SKIP), f[1]}); }
    listSet(ui.excl, rows);
    std::wstring ret; runEngine(L"retention", ret);
    std::wstring lv, inc; runEngine(L"config level", lv); runEngine(L"config incremental", inc);
    std::wstring sch; runEngine(L"schedule list --tsv", sch);
    auto schOf = [&](const wchar_t* kind) { for (auto& l : splitLines(sch)) { auto f = splitTab(l); if (f.size() >= 3 && f[0] == kind) return f[2].rfind(L"off", 0) == 0 ? std::wstring(L"off") : f[2]; } return std::wstring(L"off"); };
    auto first = [](const std::wstring& s) { auto v = splitLines(s); return v.empty() ? std::wstring() : v[0]; };
    ui.initial = { afterEq(ret, L"retention"), afterEq(ret, L"gfs"), afterEq(ret, L"keep"), first(lv), first(inc), schOf(L"snapshot"), schOf(L"verify"), schOf(L"health") };
    for (size_t i = 0; i < ui.fields.size() && i < ui.initial.size(); ++i) SetWindowTextW(ui.fields[i], ui.initial[i].c_str());
    std::wstring sk; runEngine(L"config skipunchanged", sk);
    ui.skipInit = first(sk) != L"off";
    SendMessageW(ui.skip, BM_SETCHECK, ui.skipInit ? BST_CHECKED : BST_UNCHECKED, 0);
}
static void actSettings() {
    DlgState st; SettingsUi ui;
    buildSettingsDialog(st, ui);
    loadSettings(ui);
    auto text = [](HWND h) { int n = GetWindowTextLengthW(h); std::wstring s(n + 1, 0); GetWindowTextW(h, &s[0], n + 1); s.resize(n); return s; };
    st.onCommand = [&](HWND h, int id) {
        if (id == 320) return false;     // checkbox click: saved with Apply
        if (id < 300) return true;
        std::wstring o, all; int rc = 0;
        auto run = [&](const std::wstring& a) { std::wstring x; int r = runEngine(a, x); all += L"> snapkit " + a + L"\r\n" + x; if (r) rc = r; };
        if (id >= 300 && id <= 303) {
            std::wstring p = text(ui.path);
            int sel = ListView_GetNextItem(ui.excl, -1, LVNI_SELECTED);
            if (id == 302 && p.empty() && sel >= 0) { wchar_t b[1024] = {0}; ListView_GetItemText(ui.excl, sel, 1, b, 1024); p = b; }
            if (id == 300 || id == 301) { if (p.empty()) return false; run(L"exclude add " + quoteArg(p) + (id == 301 ? L" --keep" : L"")); }
            else if (id == 302) { if (p.empty()) return false; run(L"exclude remove " + quoteArg(p)); }
            else run(L"exclude defaults");
            if (rc) msg(h, F(S_FAILED, rc) + L"\n" + all, MB_ICONWARNING);
            SetWindowTextW(ui.path, L"");
            loadSettings(ui); return false;
        }
        // Apply: only what changed
        std::vector<std::wstring> v; for (HWND f : ui.fields) v.push_back(text(f));
        auto changed = [&](size_t i) { return i < ui.initial.size() && v[i] != ui.initial[i]; };
        if (changed(1)) run(L"config gfs " + quoteArg(v[1]));
        if (changed(2)) run(L"config keep " + quoteArg(v[2]));
        if (changed(0)) run(L"config retention " + quoteArg(v[0]));
        if (changed(3)) run(L"config level " + quoteArg(v[3]));
        if (changed(4)) run(L"config incremental " + quoteArg(v[4]));
        bool skipNow = SendMessageW(ui.skip, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (skipNow != ui.skipInit) run(std::wstring(L"config skipunchanged ") + (skipNow ? L"on" : L"off"));
        const wchar_t* kinds[] = { L"snapshot", L"verify", L"health" };
        for (int k = 0; k < 3; ++k) {
            size_t i = 5 + (size_t)k; if (!changed(i)) continue;
            std::wstring val = v[i]; for (auto& c : val) c = towlower(c);
            if (val.empty() || val == L"off") run(std::wstring(L"schedule remove ") + kinds[k]);
            else if (k == 1) run(L"schedule verify weekly " + v[i]);
            else run(std::wstring(L"schedule ") + kinds[k] + L" daily " + v[i]);
        }
        appendLog(all);
        msg(h, rc ? F(S_FAILED, rc) + L"\n" + schedNote(all) + all : std::wstring(T(S_SAVED)), rc ? MB_ICONERROR : MB_ICONINFORMATION);   // sec fix 27
        loadSettings(ui);
        return false;
    };
    runModal(g_main, ui.d, st);
}
static std::wstring tgStatusText(const std::wstring& tsv) {   // gui pass 1: 'telegram status --tsv' = set|not set, chat, pin|nopin, on|off
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() >= 4 && f[0] == L"set") return F(S_TG_ST_SET, f[1].c_str(), T(f[3] == L"on" ? S_W_ON : S_W_OFF)); }
    return T(S_TG_ST_NONE);
}
static void actTelegram(HWND owner) {
    std::vector<std::wstring> v;
    std::wstring st; runEngine(L"telegram status --tsv", st);
    int r = formDialog(owner, T(S_TELEGRAM), std::wstring(T(S_TG_INFO)) + L"\n" + tgStatusText(st), {{T(S_TG_TOKEN), true, L""}, {T(S_TG_CHAT), false, L""}, {T(S_TG_PIN), true, L""}}, v, {{350, T(S_TG_TEST)}, {351, T(S_TG_OFF)}});
    if (r == 351) {   // gui pass 1: telegram off + clear
        if (msg(owner, T(S_TG_OFF_ASK), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return;
        std::wstring o, o2; runEngine(L"telegram off", o); int rc = runEngine(L"telegram clear", o2); o += o2; appendLog(o);
        msg(owner, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)), rc ? MB_ICONERROR : MB_ICONINFORMATION);
        return;
    }
    if (v.size() < 3) return;
    if ((r == IDOK || r == 350) && !v[2].empty() && !pinAcceptable(v[2])) { msg(owner, T(S_TG_PIN_SHORT), MB_ICONWARNING); return; }   // sec fix 16
    if ((r == IDOK || (r == 350 && !v[0].empty())) && !chatAcceptable(v[1])) { msg(owner, T(S_TG_CHAT_BAD), MB_ICONWARNING); return; }   // sec fix 27 (engine rule of sec fix 22)
    std::wstring o; int rc = 0;
    if (r == IDOK || (r == 350 && !v[0].empty())) {
        EnvList env{{L"SK_TG_TOKEN", hexPw(v[0])}}; if (!v[2].empty()) env.push_back({L"SK_TG_PIN", hexPw(v[2])});
        rc = runEngine(L"telegram set --chat " + quoteArg(v[1]), o, env);
        if (rc == 0 && !v[2].empty()) { std::wstring o2; runEngine(L"telegram on", o2); o += o2; }
    }
    if (r == 350 && rc == 0) { std::wstring o2; rc = runEngine(L"telegram test", o2); o += o2; }
    if (r == IDOK || r == 350) msg(owner, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)) + L"\n" + o, rc ? MB_ICONERROR : MB_ICONINFORMATION);
}
// ---- 0.6: encrypted copy to the customer's own Google Drive (engine: cloud ...)
static EnvList cloudEnv(const std::wstring& id, const std::wstring& secret, const std::wstring& pw) {
    EnvList env;
    if (!id.empty()) env.push_back({L"SK_CLOUD_CLIENT_ID", hexPw(id)});
    if (!secret.empty()) env.push_back({L"SK_CLOUD_SECRET", hexPw(secret)});
    if (!pw.empty()) env.push_back({L"SK_CLOUD_PASSWORD", hexPw(pw)});
    return env;
}
// one row per cloud copy (engine: cloud list --tsv = # id created pc drive size full|inc local|cloud-only snapid label)
static std::vector<std::vector<std::wstring>> cloudRows(const std::wstring& tsv, std::vector<std::wstring>* ids = nullptr) {
    std::vector<std::vector<std::wstring>> rows; if (ids) ids->clear();
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 10 || f[0].empty() || !iswdigit(f[0][0])) continue;
        rows.push_back({f[2], f[3], f[4], f[6] == L"inc" ? T(S_CL_INC) : T(S_TYPE_FULL), sizeText(_wcstoui64(f[5].c_str(), nullptr, 10)), f[7] == L"local" ? T(S_CL_YES) : T(S_CL_NO), f[9]});
        if (ids) ids->push_back(f[1]);
    }
    return rows;
}
// plain status line from 'cloud status --tsv' (state keep auto pwslot clientid pending metered)
struct CloudState { bool connected = false; std::wstring keep = L"3", aut = L"off", pw = L"nopw", cid, metered = L"pause"; };
static CloudState cloudParse(const std::wstring& tsv) {
    CloudState c;
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() >= 5) { c.connected = f[0] == L"connected"; c.keep = f[1]; c.aut = f[2]; c.pw = f[3]; c.cid = f[4]; if (f.size() >= 7) c.metered = f[6]; } }
    return c;
}
static std::wstring cloudStatusText(const CloudState& c) {
    return std::wstring(T(c.connected ? S_CL_ST_ON : S_CL_ST_OFF)) + L"  " + T(c.pw == L"cloudpw" ? S_CL_ST_PW_CLOUD : c.pw == L"restorepw" ? S_CL_ST_PW_RESTORE : S_CL_ST_PW_NONE);
}
// engine commands for the Save button (only what changed)
static std::vector<std::wstring> cloudSaveCmds(const CloudState& old, const std::wstring& keep, bool aut, bool metered) {
    std::vector<std::wstring> v;
    if (!keep.empty() && _wtoi(keep.c_str()) >= 1 && keep != old.keep) v.push_back(L"cloud keep " + std::to_wstring(_wtoi(keep.c_str())));
    if (aut != (old.aut == L"on") && (old.connected || !aut)) v.push_back(aut ? L"cloud auto on" : L"cloud auto off");
    if (metered != (old.metered == L"allow")) v.push_back(metered ? L"cloud metered allow" : L"cloud metered pause");
    return v;
}
static std::wstring cloudConnectArgs(bool device) { return device ? L"cloud connect --device" : L"cloud connect"; }
struct CloudUi { HWND d = nullptr, status = nullptr, list = nullptr, aut = nullptr, metered = nullptr, credit = nullptr; std::vector<std::wstring> ids; CloudState cs; };
static HWND buildCloudDialog(DlgState& st, CloudUi& ui) {
    int W = 860, H = 640, y = 10;
    ui.d = newDialog(g_main, T(S_CL_TITLE), W, H, &st);
    addCtl(ui.d, L"STATIC", T(S_CL_SIMPLE), 0, 12, y, W - 24, 36, -1); y += 40;
    ui.status = addCtl(ui.d, L"STATIC", L"", 0, 12, y, W - 24, 20, 380); y += 28;
    addCtl(ui.d, L"STATIC", T(S_CL_STEP1), 0, 12, y, W - 220, 20, -1);
    addCtl(ui.d, L"BUTTON", T(S_CL_HELP_BTN), WS_TABSTOP, W - 212, y - 4, 200, 26, 370); y += 24;
    addCtl(ui.d, L"STATIC", L"Client ID:", 0, 12, y + 4, 100, 20, -1);
    st.edits.push_back(addCtl(ui.d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 116, y, W - 128, 24, 390, WS_EX_CLIENTEDGE)); y += 30;
    addCtl(ui.d, L"STATIC", L"Client secret:", 0, 12, y + 4, 100, 20, -1);
    st.edits.push_back(addCtl(ui.d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 116, y, W - 128, 24, 391, WS_EX_CLIENTEDGE)); y += 32;
    addCtl(ui.d, L"BUTTON", T(S_CL_BROWSER_BTN), WS_TABSTOP, 12, y, 230, 30, 371);
    addCtl(ui.d, L"BUTTON", T(S_CL_DEVICE_BTN), WS_TABSTOP, 250, y, 250, 30, 372);
    addCtl(ui.d, L"BUTTON", T(S_CL_DISCONNECT), WS_TABSTOP, W - 172, y, 160, 30, 373); y += 42;
    addCtl(ui.d, L"STATIC", T(S_CL_STEP2), 0, 12, y, W - 24, 20, -1); y += 22;
    st.edits.push_back(addCtl(ui.d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 12, y, 300, 24, 392, WS_EX_CLIENTEDGE));
    addCtl(ui.d, L"STATIC", T(S_CL_KEEPN), 0, 330, y + 4, 300, 20, -1);
    st.edits.push_back(addCtl(ui.d, L"EDIT", L"3", WS_TABSTOP | ES_NUMBER, 640, y, 60, 24, 393, WS_EX_CLIENTEDGE)); y += 32;
    ui.aut = addCtl(ui.d, L"BUTTON", T(S_CL_AUTO_CHK), WS_TABSTOP | BS_AUTOCHECKBOX, 12, y, W - 200, 22, 376); y += 26;
    ui.metered = addCtl(ui.d, L"BUTTON", T(S_CL_METERED_CHK), WS_TABSTOP | BS_AUTOCHECKBOX, 12, y, W - 200, 22, 377);
    addCtl(ui.d, L"BUTTON", T(S_CL_SAVE), WS_TABSTOP, W - 172, y - 16, 160, 30, 374); y += 32;
    addCtl(ui.d, L"STATIC", T(S_CL_COPIES), 0, 12, y, W - 24, 20, -1); y += 22;
    ui.list = addList(ui.d, 12, y, W - 24, H - y - 96, {{S_COL_DATE, 130}, {S_CL_COL_PC, 140}, {S_COL_DRIVE, 55}, {S_TYPE, 100}, {S_COL_SIZE, 90}, {S_CL_COL_HERE, 90}, {S_COL_LABEL, 210}});
    ui.credit = addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 80, W - 24, 20, -1);
    const std::pair<int, Str> btns[] = { {379, S_CL_REFRESH_LIST}, {381, S_CL_UPLOAD}, {382, S_CL_DOWNLOAD}, {383, S_DELETE}, {IDCANCEL, S_CLOSE} };
    int x = 12, bw = (W - 24 - 4 * 8) / 5;
    for (auto& b : btns) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x, H - 50, bw, 32, b.first); x += bw + 8; }
    return ui.d;
}
static void loadCloud(CloudUi& ui, DlgState& st, bool withList) {
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    runEngine(L"cloud status --tsv", o); ui.cs = cloudParse(o);
    SetWindowTextW(ui.status, cloudStatusText(ui.cs).c_str());
    if (st.edits.size() >= 4) { if (!ui.cs.cid.empty()) SetWindowTextW(st.edits[0], ui.cs.cid.c_str()); SetWindowTextW(st.edits[3], ui.cs.keep.c_str()); }
    SendMessageW(ui.aut, BM_SETCHECK, ui.cs.aut == L"on" ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(ui.metered, BM_SETCHECK, ui.cs.metered == L"allow" ? BST_CHECKED : BST_UNCHECKED, 0);
    if (withList) { std::wstring t; if (ui.cs.connected) runEngine(L"cloud list --tsv", t); listSet(ui.list, cloudRows(t, &ui.ids)); }
    SetCursor(old);
}
static bool actCloud(HWND owner) {   // true = a background job was started (the caller closes its dialog)
    DlgState st; CloudUi ui;
    buildCloudDialog(st, ui);
    loadCloud(ui, st, true);
    std::wstring job; EnvList jobEnv;
    st.onCommand = [&](HWND h, int id) {
        if (id == IDCANCEL) return true;
        if (id == 376 || id == 377 || id < 300) return false;
        std::wstring o; int rc = 0;
        auto v = [&](size_t i) { return i < st.values.size() ? st.values[i] : std::wstring(); };
        int sel = ListView_GetNextItem(ui.list, -1, LVNI_SELECTED);
        if (id == 370) {
            if (msg(h, std::wstring(T(S_CL_HELP)) + L"\n\n" + T(S_CL_HELP_OPEN), MB_YESNO | MB_ICONINFORMATION) == IDYES)
                ShellExecuteW(h, L"open", L"https://console.cloud.google.com/apis/credentials", nullptr, nullptr, SW_SHOWNORMAL);
            return false;
        }
        if (id == 371 || id == 372) {
            if (v(0).empty() || (v(1).empty() && ui.cs.cid != v(0))) { msg(h, T(S_CL_NEED_ID), MB_ICONINFORMATION); return false; }
            msg(h, T(id == 371 ? S_CL_BROWSER : S_CL_DEVICE_INFO), MB_ICONINFORMATION);
            job = cloudConnectArgs(id == 372); jobEnv = cloudEnv(v(0), v(1), v(2)); return true;
        }
        if (id == 373) { rc = runEngine(L"cloud disconnect", o); }
        else if (id == 374) {
            if (!v(2).empty()) { std::wstring o2; rc |= runEngine(L"cloud password", o2, cloudEnv(L"", L"", v(2))); o += o2; SetWindowTextW(st.edits[2], L""); }
            for (auto& c : cloudSaveCmds(ui.cs, v(3), SendMessageW(ui.aut, BM_GETCHECK, 0, 0) == BST_CHECKED, SendMessageW(ui.metered, BM_GETCHECK, 0, 0) == BST_CHECKED)) {
                std::wstring o2; rc |= runEngine(c, o2); o += o2;
            }
        }
        else if (id == 379) { loadCloud(ui, st, true); return false; }
        else if (id == 381) { job = L"cloud upload latest"; return true; }
        else if (id == 382 || id == 383) {
            if (sel < 0 || sel >= (int)ui.ids.size()) { msg(h, T(S_CL_SELECT), MB_ICONINFORMATION); return false; }
            if (id == 382) { job = L"cloud download " + quoteArg(ui.ids[(size_t)sel]); return true; }
            if (msg(h, T(S_CL_DEL_CONFIRM), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(L"cloud delete " + quoteArg(ui.ids[(size_t)sel]), o); SetCursor(old);
        } else return false;
        appendLog(o);
        msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)) + (o.empty() ? L"" : L"\n" + o), rc ? MB_ICONERROR : MB_ICONINFORMATION);
        loadCloud(ui, st, id != 374);
        return false;
    };
    runModal(owner, ui.d, st);
    if (job.empty()) return false;
    startJob(job, jobEnv);
    return true;
}
// ---- 0.5c: Protection dialog (install watcher; later features add their rows here)
struct ProtUi { HWND d = nullptr, watch = nullptr, gap = nullptr, bootkey = nullptr, bootmenu = nullptr, rescue = nullptr, shield = nullptr, tg = nullptr, report = nullptr, cloud = nullptr, resume = nullptr; int y = 0; };
static HWND buildProtectDialog(DlgState& st, ProtUi& ui) {
    int W = 620, H = 470;
    ui.d = newDialog(g_main, T(S_PROTECT_TITLE), W, H, &st);
    ui.watch = addCtl(ui.d, L"BUTTON", T(S_WATCH_ON), WS_TABSTOP | BS_AUTOCHECKBOX, 12, 12, W - 24, 24, 330);
    addCtl(ui.d, L"STATIC", T(S_WATCH_GAP), 0, 36, 42, 380, 20, -1);
    ui.gap = addCtl(ui.d, L"EDIT", L"60", WS_TABSTOP | ES_NUMBER, 430, 40, 80, 24, 331, WS_EX_CLIENTEDGE);
    ui.y = 76;
    ui.bootkey = addCtl(ui.d, L"BUTTON", T(S_BOOTKEY_ON), WS_TABSTOP | BS_AUTOCHECKBOX, 12, ui.y, W - 24, 24, 332);
    ui.bootmenu = addCtl(ui.d, L"BUTTON", T(S_BOOTMENU_ON), WS_TABSTOP | BS_AUTOCHECKBOX, 36, ui.y + 28, W - 48, 24, 333);
    ui.y += 62;
    ui.rescue = addCtl(ui.d, L"BUTTON", T(S_RESCUE_ON), WS_TABSTOP | BS_AUTOCHECKBOX | BS_MULTILINE, 12, ui.y, W - 24, 34, 334);
    ui.y += 40;
    ui.shield = addCtl(ui.d, L"BUTTON", T(S_SHIELD_ON), WS_TABSTOP | BS_AUTOCHECKBOX | BS_MULTILINE, 12, ui.y, W - 24, 34, 335);
    ui.y += 40;
    ui.tg = addCtl(ui.d, L"BUTTON", T(S_TELEGRAM), WS_TABSTOP, 12, ui.y, 200, 30, 340);
    ui.report = addCtl(ui.d, L"BUTTON", T(S_REPORT), WS_TABSTOP, 224, ui.y, 220, 30, 341);
    ui.cloud = addCtl(ui.d, L"BUTTON", T(S_CLOUD), WS_TABSTOP, 12, ui.y + 38, 260, 30, 342);
    ui.resume = addCtl(ui.d, L"BUTTON", T(S_SHIELD_RESUME), WS_TABSTOP, 284, ui.y + 38, 260, 30, 343);   // gui pass 1: shield resume
    addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 76, W - 24, 20, -1);
    addCtl(ui.d, L"BUTTON", T(S_APPLY), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 264, H - 44, 120, 30, IDOK);
    addCtl(ui.d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 136, H - 44, 120, 30, IDCANCEL);
    return ui.d;
}
static void loadProtect(ProtUi& ui) {
    { std::wstring o; if (runEngine(L"shield status", o) == 0) SendMessageW(ui.shield, BM_SETCHECK, BST_CHECKED, 0); }
    { std::wstring o; if (runEngine(L"rescue status", o) == 0) SendMessageW(ui.rescue, BM_SETCHECK, BST_CHECKED, 0); }
    { std::wstring o; if (runEngine(L"boot-key status --tsv", o) == 0) SendMessageW(ui.bootkey, BM_SETCHECK, BST_CHECKED, 0);
      for (auto& l : splitLines(o)) { auto f = splitTab(l); if (f.size() >= 4 && _wcsicmp(f[3].c_str(), L"yes") == 0) SendMessageW(ui.bootmenu, BM_SETCHECK, BST_CHECKED, 0); } }
    std::wstring o; runEngine(L"watch status --tsv", o);
    for (auto& l : splitLines(o)) { auto f = splitTab(l); if (f.size() >= 4) { SendMessageW(ui.watch, BM_SETCHECK, f[0] == L"on" ? BST_CHECKED : BST_UNCHECKED, 0); SetWindowTextW(ui.gap, f[3].c_str()); } }
}
static void actProtect() {
    DlgState st; ProtUi ui; buildProtectDialog(st, ui); loadProtect(ui);
    bool wasOn = SendMessageW(ui.watch, BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool wasShield = SendMessageW(ui.shield, BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool wasRescue = SendMessageW(ui.rescue, BM_GETCHECK, 0, 0) == BST_CHECKED;
    bool wasKey = SendMessageW(ui.bootkey, BM_GETCHECK, 0, 0) == BST_CHECKED, wasMenu = SendMessageW(ui.bootmenu, BM_GETCHECK, 0, 0) == BST_CHECKED;
    st.onCommand = [&](HWND h, int id) {
        if (id == 340) { actTelegram(h); return false; }
        if (id == 343) {   // gui pass 1: resume the program the shield paused (shield resume)
            if (msg(h, T(S_SHIELD_RESUME_ASK), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
            std::wstring o; int rc = runEngine(L"shield resume", o); appendLog(o);
            msg(h, rc ? std::wstring(T(S_SHIELD_NONE)) : std::wstring(T(S_DONE)) + L"\n" + o, rc ? MB_ICONINFORMATION : MB_ICONINFORMATION);
            return false;
        }
        if (id == 342) return actCloud(h);   // a started job closes this dialog (progress in the main window)
        if (id == 341) {
            wchar_t docs[MAX_PATH] = {0}; SHGetFolderPathW(nullptr, CSIDL_PERSONAL, nullptr, 0, docs);
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_REPORT), L"", {{T(S_REPORT_SAVE), false, std::wstring(docs) + (g_lang ? L"\\snapkit-report-ar.pdf" : L"\\snapkit-report.pdf")}}, v) != IDOK || v.empty() || v[0].empty()) return false;
            std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            int rc = runEngine(L"report " + quoteArg(v[0]) + (g_lang ? L" --lang ar" : L" --lang en"), o); SetCursor(old);
            if (rc == 0) ShellExecuteW(h, L"open", v[0].c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            else msg(h, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR);
            return false;
        }
        if (id != IDOK) return id == IDCANCEL;
        std::wstring o, all; int rc = 0;
        int n = GetWindowTextLengthW(ui.gap); std::wstring g(n + 1, 0); GetWindowTextW(ui.gap, &g[0], n + 1); g.resize(n);
        if (!g.empty()) { rc |= runEngine(L"watch gap " + g, o); all += o; }
        bool on = SendMessageW(ui.watch, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (on != wasOn) { rc |= runEngine(on ? L"watch on" : L"watch off", o); all += o; wasOn = on; }
        bool key = SendMessageW(ui.bootkey, BM_GETCHECK, 0, 0) == BST_CHECKED, menu = SendMessageW(ui.bootmenu, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (key != wasKey || (key && menu != wasMenu)) { if (key && wasKey) { runEngine(L"boot-key off", o); } rc |= runEngine(key ? (menu ? L"boot-key on --menu 5" : L"boot-key on") : L"boot-key off", o); all += o; wasKey = key; wasMenu = menu; }
        bool rs = SendMessageW(ui.rescue, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (rs != wasRescue) { rc |= runEngine(rs ? L"rescue on" : L"rescue off", o); all += o; wasRescue = rs; }
        bool sh = SendMessageW(ui.shield, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (sh != wasShield) { rc |= runEngine(sh ? L"shield on" : L"shield off", o); all += o; wasShield = sh; }
        appendLog(all);   // protect-apply
        msg(h, rc ? F(S_FAILED, rc) + L"\n" + schedNote(all) + all : std::wstring(T(S_SAVED)), rc ? MB_ICONERROR : MB_ICONINFORMATION);   // sec fix 27
        return false;
    };
    runModal(g_main, ui.d, st);
}
// ---- 0.5c: snapshot diff viewer (engine: diff <old> <new> --tsv / --out)
struct DiffUi { HWND d = nullptr, list = nullptr, sum = nullptr; };
static std::wstring changeText(const std::wstring& k) { return k == L"A" ? T(S_CH_ADDED) : k == L"M" ? T(S_CH_CHANGED) : T(S_CH_DELETED); }
static std::vector<std::vector<std::wstring>> diffRows(const std::wstring& tsv, int counts[3]) {
    std::vector<std::vector<std::wstring>> rows; counts[0] = counts[1] = counts[2] = 0;
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 5 || f[0].size() != 1) continue;
        if (f[0] == L"A") ++counts[0]; else if (f[0] == L"M") ++counts[1]; else if (f[0] == L"D") ++counts[2]; else continue;
        rows.push_back({changeText(f[0]), f[2] + (f[1] == L"D" ? L"\\" : L""), f[3], f[4]});
    }
    return rows;
}
static HWND buildDiffDialog(DlgState& st, DiffUi& ui, const std::wstring& title, bool restoreButton) {
    int W = 900, H = 500;
    ui.d = newDialog(g_main, title, W, H, &st);
    ui.list = addList(ui.d, 12, 12, W - 24, H - 130, {{S_COL_CHANGE, 90}, {S_COL_PATH, 520}, {S_COL_OLDSIZE, 110}, {S_COL_NEWSIZE, 110}});
    ui.sum = addCtl(ui.d, L"STATIC", L"", 0, 12, H - 112, W - 24, 20, -1);
    addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 88, W - 24, 20, -1);
    std::vector<std::pair<int, Str>> btns;
    if (restoreButton) btns.push_back({IDOK, S_RD_GO});
    else { btns.push_back({301, S_EXPORT_CSV}); btns.push_back({302, S_EXPORT_TXT}); }
    btns.push_back({IDCANCEL, restoreButton ? S_CANCEL : S_CLOSE});
    int bw = 160, x = W - 12 - (int)btns.size() * (bw + 8) + 8;
    for (auto& b : btns) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP | (b.first == IDOK ? BS_DEFPUSHBUTTON : 0), x, H - 50, bw, 32, b.first); x += bw + 8; }
    return ui.d;
}
static void showDiff(DiffUi& ui, const std::wstring& tsv) {
    int c[3]; listSet(ui.list, diffRows(tsv, c));
    SetWindowTextW(ui.sum, F(S_DIFF_SUMMARY, c[0], c[1], c[2]).c_str());
}
static void actDiff() {
    int r; if (!needSel(r)) return;
    { EnvList e0; if (!ensureTrusted(r, e0)) return; }   // sec fix 5
    std::wstring older;
    for (int i = r - 1; i >= 0; --i) if (g_rows[i].drive == g_rows[r].drive) { older = g_rows[i].num; break; }
    std::vector<std::wstring> v;
    if (formDialog(g_main, T(S_DIFF_TITLE), T(S_DIFF_WITH), {{T(S_COL_NUM), false, older.empty() ? L"live" : older}}, v) != IDOK || v.empty() || v[0].empty()) return;
    std::wstring a = v[0], b = g_rows[r].num;
    if (_wcsicmp(a.c_str(), L"live") == 0) std::swap(a, b);             // snapshot -> drive now
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runEngine(L"diff " + quoteArg(a) + L" " + quoteArg(b) + L" --tsv", o); SetCursor(old);
    if (rc != 0) { msg(g_main, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return; }
    DlgState st; DiffUi ui; buildDiffDialog(st, ui, T(S_DIFF_TITLE) + std::wstring(L"  #") + a + L" -> " + b, false); showDiff(ui, o);
    st.onCommand = [&](HWND h, int id) {
        if (id != 301 && id != 302) return true;
        wchar_t docs[MAX_PATH] = {0}; SHGetFolderPathW(nullptr, CSIDL_PERSONAL, nullptr, 0, docs);
        std::wstring def = std::wstring(docs) + (id == 301 ? L"\\snapkit-diff.csv" : L"\\snapkit-diff.txt");
        std::vector<std::wstring> vv;
        if (formDialog(h, T(id == 301 ? S_EXPORT_CSV : S_EXPORT_TXT), L"", {{T(S_EXPORT_TO), false, def}}, vv) != IDOK || vv.empty() || vv[0].empty()) return false;
        std::wstring oo; int rr = runEngine(L"diff " + quoteArg(a) + L" " + quoteArg(b) + L" --out " + quoteArg(vv[0]) + (id == 301 ? L" --csv" : L""), oo);
        msg(h, rr ? F(S_FAILED, rr) + L"\n" + oo : std::wstring(T(S_DONE)) + L"\n" + oo, rr ? MB_ICONERROR : MB_ICONINFORMATION);
        return false;
    };
    runModal(g_main, ui.d, st);
}
// (B) restore deleted files only: preview list from the engine, then copy back
static void restoreDeletedFlow(const std::wstring& num, const EnvList& env, const std::wstring& extra) {
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runEngine(L"restore-deleted " + num + L" --preview --tsv" + extra, o, env); SetCursor(old);
    if (rc != 0) { msg(g_main, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return; }
    int c[3]; if (diffRows(o, c).empty()) { msg(g_main, T(S_RD_NOTHING), MB_ICONINFORMATION); return; }
    DlgState st; DiffUi du; buildDiffDialog(st, du, T(S_RD_TITLE), true); showDiff(du, o);
    if (runModal(g_main, du.d, st) != IDOK) return;
    startJob(L"restore-deleted " + num + L" --yes" + extra, env);
}
// ---- 0.5c: audit log viewer (engine: audit --tsv / verify / export)
struct AuditUi { HWND d = nullptr, list = nullptr; };
static HWND buildAuditDialog(DlgState& st, AuditUi& ui) {
    int W = 900, H = 480;
    ui.d = newDialog(g_main, T(S_AUDIT_TITLE), W, H, &st);
    ui.list = addList(ui.d, 12, 12, W - 24, H - 110, {{S_COL_NUM, 50}, {S_COL_TIME, 150}, {S_COL_USER, 170}, {S_COL_ACTION, 110}, {S_COL_RESULT, 70}, {S_COL_DETAIL, 320}});
    addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 92, W - 24, 20, -1);
    const std::pair<int, Str> btns[] = { {300, S_AUDIT_VERIFY}, {301, S_EXPORT_CSV}, {302, S_EXPORT_TXT}, {303, S_REFRESH}, {IDCANCEL, S_CLOSE} };
    int x = 12, bw = (W - 24 - 4 * 8) / 5;
    for (auto& b : btns) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x, H - 50, bw, 32, b.first); x += bw + 8; }
    return ui.d;
}
static std::vector<std::vector<std::wstring>> auditRows(const std::wstring& tsv) {
    std::vector<std::vector<std::wstring>> rows;
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() >= 7) rows.push_back({f[0], f[1], f[2], f[4], f[5], f[6]}); }
    std::reverse(rows.begin(), rows.end());   // newest first
    return rows;
}
static void loadAudit(AuditUi& ui) { std::wstring o; runEngine(L"audit 500 --tsv", o); listSet(ui.list, auditRows(o)); }
static void actAudit() {
    DlgState st; AuditUi ui;
    buildAuditDialog(st, ui);
    loadAudit(ui);
    st.onCommand = [&](HWND h, int id) {
        if (id < 300) return true;
        std::wstring o;
        if (id == 300) { int rc = runEngine(L"audit verify", o); msg(h, (rc == 0 ? std::wstring(T(S_AUDIT_OK)) : std::wstring(T(S_AUDIT_BAD))) + L"\n\n" + o, rc == 0 ? MB_ICONINFORMATION : MB_ICONERROR); return false; }
        if (id == 303) { loadAudit(ui); return false; }
        wchar_t docs[MAX_PATH] = {0}; SHGetFolderPathW(nullptr, CSIDL_PERSONAL, nullptr, 0, docs);
        std::wstring def = std::wstring(docs) + (id == 301 ? L"\\snapkit-audit.csv" : L"\\snapkit-audit.txt");
        std::vector<std::wstring> v;
        if (formDialog(h, T(id == 301 ? S_EXPORT_CSV : S_EXPORT_TXT), L"", {{T(S_EXPORT_TO), false, def}}, v) != IDOK || v.empty() || v[0].empty()) return false;
        int rc = runEngine(L"audit export " + quoteArg(v[0]) + (id == 301 ? L" --csv" : L""), o);
        msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)) + L"\n" + o, rc ? MB_ICONERROR : MB_ICONINFORMATION);
        return false;
    };
    runModal(g_main, ui.d, st);
}
// ---- 0.6: Data shift wizard (old snapshot / old Windows drive -> this Windows; programs do not move)
struct DsUi { HWND d = nullptr, appdata = nullptr, replace = nullptr, credit = nullptr; };
static std::wstring dsArgs(const std::vector<std::wstring>& v, bool appdata, bool replace) {
    auto tr = [](std::wstring s) { while (!s.empty() && (s.back() == L' ' || s.back() == L'\t')) s.pop_back(); size_t i = 0; while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) ++i; return s.substr(i); };
    std::wstring a = L"datashift " + quoteArg(tr(v.size() > 0 ? v[0] : L""));
    std::wstring u = v.size() > 1 ? v[1] : L"", cur;
    for (size_t i = 0; i <= u.size(); ++i) {
        if (i == u.size() || u[i] == L' ' || u[i] == L',' || u[i] == L';' || u[i] == L'\t') { if (!cur.empty()) a += L" --user " + quoteArg(cur); cur.clear(); }
        else cur += u[i];
    }
    if (v.size() > 2 && !tr(v[2]).empty()) a += L" --to " + quoteArg(tr(v[2]));
    if (!appdata) a += L" --no-appdata";
    if (replace) a += L" --replace-appdata";
    return a;
}
static HWND buildDatashiftDialog(DlgState& st, DsUi& ui) {
    int W = 760, H = 470, y = 12;
    ui.d = newDialog(g_main, T(S_DS_TITLE), W, H, &st);
    addCtl(ui.d, L"STATIC", T(S_DS_INFO), 0, 12, y, W - 24, 92, -1); y += 98;
    const Str labels[] = { S_DS_STEP1, S_DS_STEP2, S_DS_TO };
    for (auto l : labels) {
        addCtl(ui.d, L"STATIC", T(l), 0, 12, y, W - 24, 20, -1);
        st.edits.push_back(addCtl(ui.d, L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, 12, y + 20, W - 24, 24, -1, WS_EX_CLIENTEDGE)); y += 52;
    }
    ui.appdata = addCtl(ui.d, L"BUTTON", T(S_DS_APPDATA), WS_TABSTOP | BS_AUTOCHECKBOX, 12, y, W - 24, 22, 320); y += 26;
    SendMessageW(ui.appdata, BM_SETCHECK, BST_CHECKED, 0);
    ui.replace = addCtl(ui.d, L"BUTTON", T(S_DS_REPLACE), WS_TABSTOP | BS_AUTOCHECKBOX, 12, y, W - 24, 22, 321); y += 30;
    ui.credit = addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 80, W - 24, 20, -1);
    const std::pair<int, Str> btns[] = { {300, S_DS_PREVIEW}, {301, S_DS_COPY}, {302, S_DS_APPS}, {303, S_DS_WINGET}, {IDCANCEL, S_CLOSE} };
    int x = 12, bw = (W - 24 - 4 * 8) / 5;
    for (auto& b : btns) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP | (b.first == 300 ? BS_DEFPUSHBUTTON : 0), x, H - 50, bw, 32, b.first); x += bw + 8; }
    return ui.d;
}
static void actDatashift() {
    DlgState st; DsUi ui;
    buildDatashiftDialog(st, ui);
    st.onCommand = [&](HWND h, int id) {
        if (id == IDCANCEL) return true;
        if (id < 300 || id > 303) return false;          // check boxes
        if (st.values.empty() || st.values[0].find_first_not_of(L" \t") == std::wstring::npos) { msg(h, T(S_DS_NEED_SRC), MB_ICONINFORMATION); return false; }
        bool appdata = SendMessageW(ui.appdata, BM_GETCHECK, 0, 0) == BST_CHECKED, replace = SendMessageW(ui.replace, BM_GETCHECK, 0, 0) == BST_CHECKED;
        std::wstring args = dsArgs(st.values, appdata, replace), src = L"datashift " + quoteArg(st.values[0]), o, plan; int rc = 0;
        HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
        if (id == 300) { rc = runEngine(args + L" --dryrun", o); SetCursor(old); textDialog(h, T(S_DS_PREVIEW), rc ? F(S_FAILED, rc) + L"\n" + o : o); return false; }
        if (id == 302) { rc = runEngine(src + L" --list-apps", o); SetCursor(old); textDialog(h, T(S_DS_APPS), rc ? F(S_FAILED, rc) + L"\n" + o : o); return false; }
        if (id == 301) {
            rc = runEngine(args + L" --dryrun", plan); SetCursor(old);
            if (rc) { textDialog(h, T(S_DS_TITLE), F(S_FAILED, rc) + L"\n" + plan); return false; }
            if (msg(h, plan.substr(plan.size() > 1500 ? plan.size() - 1500 : 0) + L"\n\n" + T(S_DS_CONFIRM), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return false;
            EnvList env;
            if (iswdigit(st.values[0][0]) || st.values[0][0] == L'#') { if (!passwordEnv(h, env)) return false; }
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(args + L" --yes", o, env); SetCursor(old);
        } else {
            rc = runEngine(src + L" --winget --dryrun", plan); SetCursor(old);
            if (rc || plan.find(L"winget install --id") == std::wstring::npos) { textDialog(h, T(S_DS_WINGET), rc ? F(S_FAILED, rc) + L"\n" + plan : plan); return false; }
            if (msg(h, plan.substr(plan.size() > 1500 ? plan.size() - 1500 : 0) + L"\n\n" + T(S_DS_WINGET_CONFIRM), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return false;
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(src + L" --winget --yes", o); SetCursor(old);
        }
        appendLog(o);
        textDialog(h, T(S_DS_TITLE), (rc ? F(S_FAILED, rc) : std::wstring(T(S_DONE))) + L"\n" + o);
        return false;
    };
    runModal(g_main, ui.d, st);
}
// ---- 0.6 F6: Office console (engine: console ... / agent ...) - every SnapKit PC on the office LAN
struct LcPc { std::wstring name, addr, state; };
// rows from 'console status --tsv': # name ip port state snapshots last shield rescue watch health alerts lastalert password job ver os
static std::vector<std::vector<std::wstring>> consoleRows(const std::wstring& tsv, std::vector<LcPc>* pcs = nullptr) {
    std::vector<std::vector<std::wstring>> rows; if (pcs) pcs->clear();
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 15 || f[0].empty() || !iswdigit(f[0][0])) continue;
        std::wstring st = f[4] == L"online" ? T(S_LC_ONLINE) : f[4] == L"offline" ? T(S_LC_OFFLINE) : f[4] == L"unpaired" ? T(S_LC_UNPAIRED) : T(S_LC_REFUSED);
        bool on = f[4] == L"online";
        rows.push_back({f[1], f[2], st, on ? f[6] : L"", on ? f[5] : L"", on ? std::wstring(T(f[7] == L"on" ? S_LC_PROT_ON : S_LC_PROT_OFF)) : L"", on ? healthText(f[10]) : L"", on ? f[11] : L"", on ? f[14] : L""});
        if (pcs) pcs->push_back({f[1], f[2] + L":" + f[3], f[4]});
    }
    return rows;
}
static std::wstring consoleArgs(const std::wstring& what, const std::wstring& pc, const std::wstring& extra = L"") { return L"console " + what + L" " + quoteArg(pc) + (extra.empty() ? L"" : L" " + extra); }
struct LcUi { HWND d = nullptr, list = nullptr, credit = nullptr; std::vector<LcPc> pcs; };
static HWND buildConsoleDialog(DlgState& st, LcUi& ui) {
    int W = 1000, H = 560;
    ui.d = newDialog(g_main, T(S_LC_TITLE), W, H, &st);
    addCtl(ui.d, L"STATIC", T(S_LC_INFO), 0, 12, 10, W - 24, 36, -1);
    ui.list = addList(ui.d, 12, 50, W - 24, H - 190, {{S_CL_COL_PC, 140}, {S_LC_COL_ADDR, 110}, {S_LC_COL_STATE, 90}, {S_LC_COL_LAST, 190}, {S_COL_SNAPS, 75}, {S_LC_COL_PROT, 95}, {S_COL_HEALTH, 110}, {S_LC_COL_ALERTS, 60}, {S_LC_COL_JOB, 100}});
    const std::pair<int, Str> row1[] = { {400, S_LC_FIND}, {401, S_LC_ADD}, {402, S_REFRESH}, {409, S_LC_ALLOW}, {410, S_LC_AGENT_OFF} };
    const std::pair<int, Str> row2[] = { {403, S_LC_SNAP}, {404, S_LC_VIEW}, {405, S_LC_RESTORE}, {406, S_LC_ALERTS}, {407, S_LC_REPORT}, {408, S_LC_REMOVE}, {IDCANCEL, S_CLOSE} };
    int x = 12, bw = (W - 24 - 4 * 8) / 5;
    for (auto& b : row1) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x, H - 132, bw, 32, b.first); x += bw + 8; }
    x = 12; bw = (W - 24 - 6 * 8) / 7;
    for (auto& b : row2) { addCtl(ui.d, L"BUTTON", T(b.second), WS_TABSTOP, x, H - 92, bw, 32, b.first); x += bw + 8; }
    ui.credit = addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 48, W - 24, 20, -1);
    return ui.d;
}
// sec fix 13: rows of 'console scan --tsv' (# name ip port paired|new ver id); a new PC has no name before pairing
static std::vector<std::vector<std::wstring>> scanRows(const std::wstring& tsv, std::vector<std::wstring>* addr) {
    std::vector<std::vector<std::wstring>> rows; if (addr) addr->clear();
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 5 || f[0].empty() || !iswdigit(f[0][0])) continue;
        rows.push_back({f[1].empty() ? std::wstring(T(S_LC_NEWPC)) : f[1], f[2] + L":" + f[3], f[4] == L"paired" ? T(S_LC_YES) : T(S_LC_NEW)});
        if (addr) addr->push_back(f[2] + L":" + f[3]);
    }
    return rows;
}
static void loadConsole(LcUi& ui) {
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    runEngine(L"console status --tsv", o); SetCursor(old);
    listSet(ui.list, consoleRows(o, &ui.pcs));
}
// small list window: rows + one action button (id 300); returns the selected row or -1
static int pickDialog(HWND owner, const std::wstring& title, const std::vector<std::pair<Str, int>>& cols, const std::vector<std::vector<std::wstring>>& rows, Str action) {
    DlgState st; int W = 760, H = 420, picked = -1;
    HWND d = newDialog(owner, title, W, H, &st);
    HWND l = addList(d, 12, 12, W - 24, H - 70, cols); listSet(l, rows);
    addCtl(d, L"BUTTON", T(action), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 392, H - 46, 250, 32, 300);
    addCtl(d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 134, H - 46, 122, 32, IDCANCEL);
    st.onCommand = [&](HWND h, int id) {
        if (id == 300 || id == 299) { picked = ListView_GetNextItem(l, -1, LVNI_SELECTED); if (picked < 0) { msg(h, T(S_LC_PICK_SNAP), MB_ICONINFORMATION); return false; } return true; }
        return id == IDCANCEL;
    };
    int r = runModal(owner, d, st);
    return r == IDCANCEL ? -1 : picked;
}
static bool consolePair(HWND h, const std::wstring& where) {
    std::vector<std::wstring> v;
    if (formDialog(h, T(S_LC_ADD), T(S_LC_ADD_HELP), {{T(S_LC_ADD_WHERE), false, where}, {T(S_LC_ADD_CODE), false, L""}}, v) != IDOK || v.size() < 2 || v[0].empty() || v[1].empty()) return false;
    std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
    int rc = runEngine(L"console pair " + quoteArg(v[0]) + L" " + quoteArg(v[1]), o); SetCursor(old);
    appendLog(o);
    msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : std::wstring(T(S_DONE)) + L"\n" + o, rc ? MB_ICONERROR : MB_ICONINFORMATION);
    return rc == 0;
}
static void actConsole() {
    DlgState st; LcUi ui;
    buildConsoleDialog(st, ui);
    loadConsole(ui);
    st.onCommand = [&](HWND h, int id) {
        if (id == IDCANCEL) return true;
        if (id < 400 || id > 410) return false;
        if (id == 410) {   // sec fix 13: this PC: turn the office agent off (it stays off until "allow a console")
            if (msg(h, T(S_LC_AGENT_OFF_CONFIRM), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return false;
            std::wstring o; HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); int r2 = runEngine(L"agent off", o); SetCursor(old);
            appendLog(o);
            msg(h, r2 ? F(S_FAILED, r2) + L"\n" + o : std::wstring(T(S_LC_AGENT_OFF_DONE)), r2 ? MB_ICONERROR : MB_ICONINFORMATION);
            return false;
        }
        std::wstring o; int rc = 0;
        if (id == 402) { loadConsole(ui); return false; }
        if (id == 400) {
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); runEngine(L"console scan --tsv", o); SetCursor(old);
            std::vector<std::wstring> addr; auto rows = scanRows(o, &addr);
            if (rows.empty()) { msg(h, T(S_LC_NONE_FOUND), MB_ICONINFORMATION); return false; }
            int i = pickDialog(h, T(S_LC_FOUND), {{S_CL_COL_PC, 260}, {S_LC_COL_ADDR, 220}, {S_LC_PAIRED_COL, 120}}, rows, S_LC_PAIR_SEL);
            if (i >= 0 && consolePair(h, addr[(size_t)i])) loadConsole(ui);
            return false;
        }
        if (id == 401) { if (consolePair(h, L"")) loadConsole(ui); return false; }
        if (id == 409) {   // this PC: make a pairing code (turn the agent on first when it is off)
            std::wstring s2; if (runEngine(L"agent status --tsv", s2) != 0) {
                if (msg(h, T(S_LC_ALLOW_ON), MB_YESNO | MB_ICONQUESTION) != IDYES) return false;
                rc = runEngine(L"agent on", o); if (rc) { msg(h, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return false; }
            }
            rc = runEngine(L"agent pair --tsv", o);
            auto f = splitTab(splitLines(o).empty() ? L"" : splitLines(o)[0]);
            if (rc || f.empty() || f[0].size() < 8) { msg(h, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return false; }
            msg(h, F(S_LC_CODE, f[0].c_str()), MB_ICONINFORMATION);
            return false;
        }
        int sel = ListView_GetNextItem(ui.list, -1, LVNI_SELECTED);
        if (sel < 0 || sel >= (int)ui.pcs.size()) { msg(h, T(S_LC_SELECT), MB_ICONINFORMATION); return false; }
        const LcPc pc = ui.pcs[(size_t)sel];
        HCURSOR old;
        if (id == 403) {
            if (msg(h, F(S_LC_SNAP_CONFIRM, pc.name.c_str()), MB_YESNO | MB_ICONQUESTION) != IDYES) return false;
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(consoleArgs(L"snapshot", pc.addr), o); SetCursor(old);
            appendLog(o);
            msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : F(S_LC_STARTED, pc.name.c_str()), rc ? MB_ICONERROR : MB_ICONINFORMATION);
            loadConsole(ui); return false;
        }
        if (id == 404 || id == 405) {   // snapshots of that PC -> pick one -> restore (confirm + that PC's restore password)
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(consoleArgs(L"snapshots", pc.addr, L"--tsv"), o); SetCursor(old);
            if (rc) { msg(h, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return false; }
            std::vector<std::vector<std::wstring>> rows;
            for (auto& l : splitLines(o)) { auto f = splitTab(l); if (f.size() >= 5 && !f[0].empty() && iswdigit(f[0][0])) rows.push_back({f[0], f[1], f[2], sizeText(_wcstoui64(f[3].c_str(), nullptr, 10)), f[4]}); }
            int i = pickDialog(h, F(S_LC_SNAPS_TITLE, pc.name.c_str()), {{S_COL_NUM, 50}, {S_COL_DATE, 150}, {S_COL_DRIVE, 60}, {S_COL_SIZE, 100}, {S_COL_LABEL, 300}}, rows, S_LC_RESTORE_SEL);
            if (i < 0) return false;
            std::wstring num = rows[(size_t)i][0];
            if (msg(h, F(S_LC_RESTORE_CONFIRM, num.c_str(), pc.name.c_str()), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_LC_RESTORE), L"", {{F(S_LC_RESTORE_PW, pc.name.c_str()), true, L""}}, v) != IDOK || v.empty() || v[0].empty()) return false;
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(consoleArgs(L"restore", pc.addr, quoteArg(num) + L" --yes"), o, {{L"SK_PASSWORD", hexPw(v[0])}}); SetCursor(old);
            SecureZeroMemory(&v[0][0], v[0].size() * sizeof(wchar_t));
            appendLog(o);
            if (rc == 20 || rc == 77) msg(h, F(rc == 20 ? S_LC_PW_WRONG : S_LC_PW_LOCKED, pc.name.c_str()), MB_ICONERROR);   // sec fix 15
            else msg(h, rc ? F(S_FAILED, rc) + L"\n" + o : (o.find(L"started on") != std::wstring::npos ? F(S_LC_STARTED, pc.name.c_str()) : o), rc ? MB_ICONERROR : MB_ICONINFORMATION);
            loadConsole(ui); return false;
        }
        if (id == 406) {
            std::wstring a2, h2; old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            int r1 = runEngine(consoleArgs(L"alerts", pc.addr, L"30"), a2); runEngine(consoleArgs(L"health", pc.addr), h2); SetCursor(old);
            textDialog(h, std::wstring(T(S_LC_ALERTS)) + L" - " + pc.name, r1 ? F(S_FAILED, r1) + L"\n" + a2 : std::wstring(T(S_LC_COL_ALERTS)) + L":\n" + a2 + L"\n" + T(S_COL_HEALTH) + L":\n" + h2);
            return false;
        }
        if (id == 407) {
            wchar_t docs[MAX_PATH] = {0}; SHGetFolderPathW(nullptr, CSIDL_PERSONAL, nullptr, 0, docs);
            std::vector<std::wstring> v;
            if (formDialog(h, T(S_LC_REPORT), L"", {{T(S_REPORT_SAVE), false, std::wstring(docs) + L"\\snapkit-report-" + pc.name + (g_lang ? L"-ar.pdf" : L".pdf")}}, v) != IDOK || v.empty() || v[0].empty()) return false;
            old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(consoleArgs(L"report", pc.addr, quoteArg(v[0]) + (g_lang ? L" --lang ar" : L" --lang en")), o); SetCursor(old);
            if (rc == 0) ShellExecuteW(h, L"open", v[0].c_str(), nullptr, nullptr, SW_SHOWNORMAL); else msg(h, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR);
            return false;
        }
        if (id == 408) {
            if (msg(h, F(S_LC_REMOVE_CONFIRM, pc.name.c_str()), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return false;
            rc = runEngine(consoleArgs(L"remove", pc.addr), o); appendLog(o);
            loadConsole(ui); return false;
        }
        return false;
    };
    runModal(g_main, ui.d, st);
}
// ---------------------------------------------------------------- self-repair of the program files (2026-12-24)
// The window app repairs the ENGINE (a component that is not the damaged file): before it runs the engine it checks the
// engine's build stamp; a changed engine is replaced from the sealed copy of the SAME build. Then the engine checks +
// repairs every other program file (this window app too: "progfiles check --repair").
// New 4 real PC fix: the window app knew "the same build" from the hash of its OWN file - on the real PC a virus had changed
// SnapKit.exe too, so every good sealed engine was refused as "another SnapKit build" (code 91). Now the build id is stamped
// into the window app at build time (tools/stamp_filetab.py, the same id as the engines' file table) and read from MEMORY:
// a changed window app file cannot change what it decides.
static const uint8_t PF_SELFMARK[16] = { 'S','K','S','E','L','F','H','A','S','H','-','V','1',0,0,0 };
static const uint8_t PF_TABMARK[16]  = { 'S','K','F','I','L','E','T','A','B','-','V','1',0,0,0,0 };
static volatile uint8_t g_guiBuild[32] __attribute__((used)) = { 'S','K','G','U','I','B','U','I','L','D','-','V','1',0,0,0 };
static bool pfGuiBuildId(uint8_t id[16]) { bool nz = false; for (int i = 0; i < 16; ++i) { id[i] = g_guiBuild[16 + i]; if (id[i]) nz = true; } return nz; }
static std::wstring pfLogDir() { std::wstring pd = skpf::programDataDir(); return pd.empty() ? L"" : pd + L"\\SnapKit"; }
static void pfGuiLog(const std::wstring& line) {
    std::wstring d = pfLogDir(); if (d.empty()) return;
    skpf::appendLine(d + L"\\progfiles.log", skpf::now() + L"  " + line);
    skpf::appendLine(d + L"\\license.log", skpf::now() + L"  program files: " + line);
}
// 0 engine fine (or nothing to do), 1 repaired by the window app, -1 changed and not repaired (info says why)
static int pfGuiCheckEngine(std::wstring& info) {
    std::wstring eng = enginePath(), name = skpf::baseName(eng), dir = skpf::dirName(eng);
    uint8_t myId[16]; bool haveId = pfGuiBuildId(myId);
    wchar_t self[MAX_PATH] = {0}; GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::vector<uint8_t> mef; uint8_t me[32]; bool haveMe = skpf::readFile(self, mef) && skpf::contentHash(L"SnapKit.exe", mef, me);
    if (!haveId && !haveMe) return 0;
    std::vector<uint8_t> f; DWORD err = 0; bool have = skpf::readFile(eng, f, &err);
    if (!have && err != ERROR_FILE_NOT_FOUND) return 0;                 // in use / locked / blocked: the engine itself reports it
    uint8_t st[32], h[32]; int sc = have ? skpf::stampCheck(f, PF_SELFMARK, st, h) : 1;
    if (sc == 0) return 0;
    std::wstring oldSha = have ? (skpf::sha256(f.data(), f.size(), h) ? skpf::hex(h, 32) : L"?") : L"missing";
    std::vector<std::wstring> reasons;
    auto note = [&](const std::wstring& w) { for (auto& x : reasons) if (x == w) return; reasons.push_back(w); };
    for (auto& set : skpf::sealedSets()) {   // every sealed place, the first copy of this build wins
        if (!skpf::sameDir(set.dir, dir)) continue;
        auto it = set.sha.find(skpf::lowerW(name)); if (it == set.sha.end()) continue;
        std::vector<uint8_t> b; std::wstring sp = set.folder + L"\\" + name + skpf::SEALED_EXT;
        uint8_t bh[32], bst[32];
        if (!skpf::readFile(sp, b) || !skpf::sha256(b.data(), b.size(), bh) || skpf::hex(bh, 32) != it->second) { note(L"the sealed copy " + sp + L" does not match its manifest"); continue; }
        if (skpf::stampCheck(b, PF_SELFMARK, bst) != 0) { note(L"the sealed copy " + sp + L" was changed too"); continue; }
        skpf::Table t = skpf::readTable(b, PF_TABMARK);
        bool same;
        if (haveId) same = t.ok && memcmp(t.build, myId, 16) == 0;
        else { const auto* mine = skpf::tableHash(t, L"SnapKit.exe"); same = t.ok && mine && memcmp(mine->data(), me, 32) == 0; }   // older window app without a build id
        if (!same) { note(L"the sealed copy " + sp + L" is of another SnapKit build (left from an earlier install)"); continue; }
        HANDLE mx = CreateMutexW(nullptr, FALSE, L"Global\\SnapKitProgramFiles"); if (mx) WaitForSingleObject(mx, 60000);
        std::vector<uint8_t> again; uint8_t ast[32];
        int rr = 0; std::wstring rwhy;
        if (skpf::readFile(eng, again) && skpf::stampCheck(again, PF_SELFMARK, ast) == 0) rr = 2;   // another SnapKit start repaired it just now
        else { skpf::unlockProgramDir(dir); std::wstring aside; { skpf::Privs pv; rr = skpf::replaceFile(eng, b, aside, rwhy); } std::wstring lw; skpf::lockProgramDirChecked(dir, lw); }
        if (mx) { ReleaseMutex(mx); CloseHandle(mx); }
        if (rr == 2) return 0;
        if (rr < 0) { info = eng + L": repair failed - " + rwhy; pfGuiLog(info); return -1; }
        info = eng + L" was changed (SHA-256 " + oldSha + L"), " + (rr == 1 ? L"replaced at the next restart" : L"repaired") + L" by the window app from the sealed copy in " + set.folder + L" (SHA-256 " + skpf::hex(bh, 32) + L")";
        pfGuiLog(info); skpf::writeNotice(name);
        return 1;
    }
    std::wstring why; for (auto& r : reasons) why += (why.empty() ? L"" : L"; ") + r;
    if (why.empty()) why = L"no sealed copy of " + name + L" for this SnapKit build";
    info = eng + L" is changed (SHA-256 " + oldSha + L") and the window app could not repair it: " + why;
    return -1;
}
// "progfiles status/check --tsv" -> the line for the About window
static std::wstring pfStatusText(const std::wstring& tsv) {
    std::wstring sum, last;
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() >= 2 && f[0] == L"summary") { sum = f[1]; last = f.size() >= 3 ? f[2] : L""; } }
    if (sum == L"ok" || sum == L"repaired") return last.empty() ? std::wstring(T(S_PF_OK)) : F(S_PF_REPAIRED_ON, last.c_str());
    return T(S_PF_CHANGED);
}
static std::wstring pfRepairedNames(const std::wstring& tsv, bool& gui) {
    std::wstring n; gui = false;
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() >= 3 && f[0] == L"file" && (f[2] == L"repaired" || f[2] == L"pending")) { if (!n.empty()) n += L", "; n += f[1]; if (_wcsicmp(f[1].c_str(), L"SnapKit.exe") == 0) gui = true; } }
    return n;
}
// New 4 real PC fix: the result in plain words - the log panel used to get the raw tab-separated engine output, and the
// user saw "repaired" and "could not repair" for the same check. Now one line per file + the lock, and ONE final message.
static bool pfIsAvRow(const std::wstring& state, const std::wstring& detail) {
    return state == L"blocked" || (state == L"unreadable" && (detail.find(L"error 225") != std::wstring::npos || detail.find(L"error 226") != std::wstring::npos));
}
static std::wstring pfLogText(const std::wstring& tsv) {
    std::wstring t;
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 2) continue;
        if (f[0] == L"file" && f.size() >= 3) {
            const std::wstring& s = f[2]; std::wstring d = f.size() >= 4 ? f[3] : L"";
            Str id = s == L"ok" ? S_PF_ROW_OK : s == L"repaired" ? S_PF_ROW_REPAIRED : s == L"pending" ? S_PF_ROW_PENDING : pfIsAvRow(s, d) ? S_PF_ROW_BLOCKED :
                     s == L"unreadable" ? S_PF_ROW_UNREADABLE : s == L"nosealed" ? S_PF_ROW_NOSEALED : s == L"sealedbad" ? S_PF_ROW_SEALEDBAD :
                     s == L"failed" ? S_PF_ROW_FAILED : s == L"missing" ? S_PF_ROW_MISSING : S_PF_ROW_CHANGED;
            t += L"  " + f[1] + L": " + T(id) + L"\r\n";
        } else if (f[0] == L"lock") {
            std::wstring why = f.size() >= 3 ? f[2] : L"";
            if (f[1] == L"yes") t += std::wstring(L"  ") + T(S_PF_LOCK_YES) + L"\r\n";
            else if (f[1] == L"no") t += L"  " + F(S_PF_LOCK_NO, why.empty() ? L"-" : why.c_str()) + L"\r\n";
        } else if (f[0] == L"resealed") t += L"  " + F(S_PF_RESEALED, f[1].c_str()) + L"\r\n";
    }
    while (!t.empty() && (t.back() == L'\n' || t.back() == L'\r')) t.pop_back();
    return t;
}
// kind: 0 all OK, 1 repaired (all OK now), 2 could not repair, 3 only blocked by the antivirus
struct PfResult { int kind = 0; std::wstring repaired, failed, blocked; bool gui = false; };
static PfResult pfResult(const std::wstring& tsv, int ge, const std::wstring& engName) {
    PfResult r; bool engRowOk = false;
    auto add = [](std::wstring& l, const std::wstring& n) { if (l.find(n) == std::wstring::npos) l += (l.empty() ? L"" : L", ") + n; };
    for (auto& l : splitLines(tsv)) {
        auto f = splitTab(l); if (f.size() < 3 || f[0] != L"file") continue;
        const std::wstring& s = f[2]; std::wstring d = f.size() >= 4 ? f[3] : L"";
        if (_wcsicmp(f[1].c_str(), engName.c_str()) == 0 && (s == L"ok" || s == L"repaired" || s == L"pending")) engRowOk = true;
        if (s == L"repaired" || s == L"pending") { add(r.repaired, f[1]); if (_wcsicmp(f[1].c_str(), L"SnapKit.exe") == 0) r.gui = true; }
        else if (pfIsAvRow(s, d)) add(r.blocked, f[1]);
        else if (s == L"nosealed" || s == L"sealedbad" || s == L"failed" || s == L"changed" || s == L"missing") add(r.failed, f[1]);
    }
    if (ge == 1) add(r.repaired, engName);
    if (ge == -1 && !engRowOk) add(r.failed, engName);
    r.kind = !r.failed.empty() ? 2 : !r.blocked.empty() ? 3 : !r.repaired.empty() ? 1 : 0;
    return r;
}
static std::wstring pfFinalText(const PfResult& r) {
    if (r.kind == 2) { std::wstring t = F(S_PF_FAILED, r.failed.c_str()); if (!r.blocked.empty()) t += L"\n\n" + r.blocked + L" - " + T(S_PF_AV); return t; }
    if (r.kind == 3) return r.blocked + L" - " + T(S_PF_AV);
    if (r.kind == 1) return std::wstring(T(S_PF_NOTICE)) + L"\n\n" + F(S_PF_FILES, r.repaired.c_str()) + (r.gui ? std::wstring(L"\n\n") + T(S_PF_RESTART) : L"");
    return T(S_PF_ALL_OK);
}
static void pfRelaunch() {
    std::wstring exe = exeDir() + L"\\SnapKit.exe", cl = quoteArg(exe);
    STARTUPINFOW si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    if (CreateProcessW(exe.c_str(), &cl[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    ExitProcess(0);
}
// window app start (button = false) and About -> "Check & repair program files" (button = true): window app repairs the
// engine, the engine repairs the rest, the log panel gets one line per file, the user gets ONE final message
static std::wstring pfCheckAndTell(HWND h, bool test, bool button, HWND statusLine) {
    std::wstring info, report;
    int ge = pfGuiCheckEngine(info);
    report += L"gui-engine=" + std::to_wstring(ge) + (info.empty() ? L"" : L" " + info) + L"\r\n";
    std::wstring o; int rc = runEngine(L"progfiles check --repair --tsv", o);
    report += L"engine-rc=" + std::to_wstring(rc) + L"\r\n" + o;
    if (statusLine) SetWindowTextW(statusLine, pfStatusText(o).c_str());
    PfResult r = pfResult(o, ge, skpf::baseName(enginePath()));
    std::wstring last, files; bool notice = false; skpf::readNotice(last, files, notice);
    if (r.kind == 0 && notice && !files.empty()) { r.kind = 1; r.repaired = files; }   // repaired earlier (daily check, another start)
    std::wstring logText = pfLogText(o);
    report += L"log=" + logText + L"\r\n";
    std::wstring fin = pfFinalText(r);
    if (button || r.kind != 0) { appendLog(logText); appendLog(fin); }
    if (r.kind == 1) report += L"notice=" + fin + L"\r\n";
    else if (r.kind >= 2) report += L"failed=" + fin + L"\r\n";
    report += L"final=" + fin + L"\r\n";
    if (notice) skpf::clearNotice();
    if (!test && (button || r.kind != 0)) msg(h, fin, r.kind >= 2 ? MB_ICONERROR : r.kind == 1 ? MB_ICONWARNING : MB_ICONINFORMATION);
    if (r.gui && r.kind == 1 && !test) pfRelaunch();
    (void)rc;
    return report;
}
static std::wstring pfGuiStart(HWND h, bool test) { return pfCheckAndTell(h, test, false, nullptr); }
static void actAbout() {
    std::wstring t = T(S_ABOUT_TEXT);
#if SK_BUILD_IS_TEST
    t += L"\n\nTEST BUILD - test keys, never ship";   // sec fix 4 (H4)
#endif
    DlgState st; int W = 560, H = 330;
    HWND d = newDialog(g_main, T(S_ABOUT), W, H, &st);
    addCtl(d, L"STATIC", t, SS_NOPREFIX, 12, 12, W - 24, 190, -1);
    std::wstring o; runEngine(L"progfiles status --tsv", o);
    HWND line = addCtl(d, L"STATIC", pfStatusText(o), SS_NOPREFIX, 12, 210, W - 24, 44, -1);
    addCtl(d, L"BUTTON", T(S_PF_BTN), WS_TABSTOP, 12, H - 44, 300, 30, 330);
    addCtl(d, L"BUTTON", T(S_CLOSE), WS_TABSTOP | BS_DEFPUSHBUTTON, W - 132, H - 44, 120, 30, IDCANCEL);
    st.onCommand = [&](HWND hh, int id) {
        if (id != 330) return true;
        pfCheckAndTell(hh, false, true, line);
        return false;
    };
    runModal(g_main, d, st);
}

// browse files inside a snapshot + extract
static void actBrowse() {
    int r; if (!needSel(r)) return;
    std::wstring num = g_rows[r].num, path;
    EnvList env;
    if (g_rows[r].enc && !passwordEnv(g_main, env)) return;
    if (!ensureTrusted(r, env) || r >= (int)g_rows.size()) return;            // sec fix 5
    struct Item { bool dir; std::wstring name; unsigned long long size; bool unsafe; };
    std::vector<Item> items;
    DlgState st; int W = 640, H = 480;
    HWND d = newDialog(g_main, std::wstring(T(S_BROWSE)) + L" - " + T(S_SNAPSHOT) + L" " + num, W, H, &st);
    HWND lblPath = addCtl(d, L"STATIC", L"\\", 0, 12, 12, W - 24, 20, -1);
    st.list = addCtl(d, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, 12, 36, W - 24, H - 100, -1, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(st.list, LVS_EX_FULLROWSELECT);
    const Str cols[] = { S_NAME, S_TYPE, S_SIZE_COL }; const int widths[] = { 360, 100, 120 };
    for (int c = 0; c < 3; ++c) { LVCOLUMNW col{}; col.mask = LVCF_TEXT | LVCF_WIDTH; col.pszText = (LPWSTR)T(cols[c]); col.cx = widths[c]; SendMessageW(st.list, LVM_INSERTCOLUMNW, c, (LPARAM)&col); }
    addCtl(d, L"BUTTON", T(S_UP), WS_TABSTOP, 12, H - 44, 100, 30, 300);
    addCtl(d, L"BUTTON", T(S_OPEN), WS_TABSTOP, 120, H - 44, 100, 30, 301);
    addCtl(d, L"BUTTON", T(S_EXTRACT), WS_TABSTOP, W - 240, H - 44, 110, 30, 302);
    addCtl(d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 122, H - 44, 110, 30, IDCANCEL);
    auto load = [&]() {
        std::wstring o;
        HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
        int rc = runEngine(L"files " + num + L" " + quoteArg(path.empty() ? L"\\" : path) + L" --tsv", o, env);
        SetCursor(old);
        items.clear(); ListView_DeleteAllItems(st.list);
        if (rc) { msg(d, F(S_FAILED, rc) + L"\n" + o, MB_ICONERROR); return; }
        for (auto& l : splitLines(o)) { auto f = splitTab(l); if (f.size() >= 3) items.push_back({f[0] == L"D", f[2], _wcstoui64(f[1].c_str(), nullptr, 10), f.size() >= 4 && f[3] == L"unsafe"}); }
        for (size_t i = 0; i < items.size(); ++i) {
            LVITEMW it{}; it.mask = LVIF_TEXT; it.iItem = (int)i; it.pszText = (LPWSTR)items[i].name.c_str();
            int idx = (int)SendMessageW(st.list, LVM_INSERTITEMW, 0, (LPARAM)&it);
            std::wstring t = items[i].unsafe ? T(S_UNSAFE_ITEM) : items[i].dir ? T(S_FOLDER) : T(S_FILE), s = items[i].dir ? L"" : sizeText(items[i].size);
            LVITEMW s1{}; s1.iSubItem = 1; s1.pszText = (LPWSTR)t.c_str(); SendMessageW(st.list, LVM_SETITEMTEXTW, idx, (LPARAM)&s1);
            LVITEMW s2{}; s2.iSubItem = 2; s2.pszText = (LPWSTR)s.c_str(); SendMessageW(st.list, LVM_SETITEMTEXTW, idx, (LPARAM)&s2);
        }
        SetWindowTextW(lblPath, (g_rows[r].drive + L"\\" + path).c_str());
    };
    st.onCommand = [&](HWND h, int id) {
        int sel = ListView_GetNextItem(st.list, -1, LVNI_SELECTED);
        if (id == 300) { size_t p = path.find_last_of(L'\\'); path = p == std::wstring::npos ? L"" : path.substr(0, p); load(); return false; }
        if ((id == 301 || id == 299 || id == 302) && sel >= 0 && items[sel].unsafe) { msg(h, T(S_UNSAFE_MSG), MB_ICONWARNING); return false; }   // sec fix 8
        if (id == 301 || id == 299) { if (sel >= 0 && items[sel].dir) { path = path.empty() ? items[sel].name : path + L"\\" + items[sel].name; load(); } return false; }
        if (id == 302) {
            std::wstring item = sel >= 0 ? (path.empty() ? items[sel].name : path + L"\\" + items[sel].name) : (path.empty() ? L"\\" : path);
            BROWSEINFOW bi{}; bi.hwndOwner = h; bi.lpszTitle = T(S_CHOOSE_DEST); bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
            if (!pidl) return false;
            wchar_t dest[MAX_PATH] = {0}; SHGetPathFromIDListW(pidl, dest); CoTaskMemFree(pidl);
            std::wstring o;
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            int rc = runEngine(L"extract " + num + L" " + quoteArg(item) + L" " + quoteArg(dest), o, env);
            SetCursor(old);
            appendLog(o);
            if (rc == 59) msg(h, std::wstring(T(S_UNSAFE_MSG)) + L"\n\n" + o, MB_ICONWARNING);   // sec fix 8
            else msg(h, (rc ? F(S_FAILED, rc) : std::wstring(T(S_EXTRACTED))) + L"\n\n" + o, rc ? MB_ICONWARNING : MB_ICONINFORMATION);
            return false;
        }
        return true;
    };
    load();
    runModal(g_main, d, st);
}

// ---------------------------------------------------------------- main window
// ---- 0.7: Activate SnapKit screen (trial days left, request code, key box, status, credit)
struct LicUi { HWND d = nullptr, status = nullptr, req = nullptr, key = nullptr, credit = nullptr; LicInfo li; };
static HWND buildLicenseDialog(DlgState& st, LicUi& ui) {
    int W = 620, H = 470, y = 12;
    ui.d = newDialog(g_main, T(S_LIC_TITLE), W, H, &st);
    ui.status = addCtl(ui.d, L"STATIC", L"", 0, 12, y, W - 24, 58, 420); y += 64;
    addCtl(ui.d, L"STATIC", T(S_LIC_INFO), 0, 12, y, W - 24, 52, -1); y += 56;
    addCtl(ui.d, L"STATIC", T(S_LIC_REQ), 0, 12, y + 4, W - 24, 20, -1); y += 26;
    ui.req = addCtl(ui.d, L"EDIT", L"", ES_READONLY | ES_AUTOHSCROLL | WS_TABSTOP, 12, y, W - 172, 26, 421, WS_EX_CLIENTEDGE);
    SendMessageW(ui.req, WM_SETFONT, (WPARAM)g_mono, TRUE);
    addCtl(ui.d, L"BUTTON", T(S_LIC_COPY), WS_TABSTOP, W - 152, y - 1, 140, 28, 422); y += 38;
    addCtl(ui.d, L"STATIC", T(S_LIC_KEY), 0, 12, y, W - 24, 20, -1); y += 22;
    ui.key = addCtl(ui.d, L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL | WS_TABSTOP, 12, y, W - 24, 100, 423, WS_EX_CLIENTEDGE);
    SendMessageW(ui.key, WM_SETFONT, (WPARAM)g_mono, TRUE);
    st.edits.push_back(ui.key); y += 108;
    addCtl(ui.d, L"STATIC", T(S_LIC_SAFE), 0, 12, y, W - 24, 20, -1);
    ui.credit = addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 74, W - 24, 20, -1);
    addCtl(ui.d, L"BUTTON", T(S_LIC_ACT_BTN), WS_TABSTOP | BS_DEFPUSHBUTTON, 12, H - 46, 180, 32, 424);
    addCtl(ui.d, L"BUTTON", T(S_LIC_REMOVE), WS_TABSTOP, 200, H - 46, 180, 32, 425);
    addCtl(ui.d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 152, H - 46, 140, 32, IDCANCEL);
    return ui.d;
}
static void showLicense(LicUi& ui, const LicInfo& li) {
    ui.li = li;
    SetWindowTextW(ui.status, licStatusText(li).c_str());
    SetWindowTextW(ui.req, li.request.c_str());
    EnableWindow(GetDlgItem(ui.d, 425), li.state == L"licensed");
}
static void loadLicense(LicUi& ui) { std::wstring o; runEngine(L"license status --tsv", o); g_lic = licParse(o); showLicense(ui, g_lic); }
static void actLicense() {
    DlgState st; LicUi ui;
    buildLicenseDialog(st, ui);
    loadLicense(ui);
    st.onCommand = [&](HWND h, int id) {
        if (id == IDCANCEL) return true;
        std::wstring o; int rc = 0;
        if (id == 422) {
            if (OpenClipboard(h)) {
                EmptyClipboard(); size_t n = (ui.li.request.size() + 1) * sizeof(wchar_t);
                HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n);
                if (g) { memcpy(GlobalLock(g), ui.li.request.c_str(), n); GlobalUnlock(g); SetClipboardData(CF_UNICODETEXT, g); }
                CloseClipboard();
            }
            msg(h, T(S_LIC_COPIED), MB_ICONINFORMATION); return false;
        }
        if (id == 424) {
            std::wstring key = st.values.empty() ? L"" : st.values[0], k;
            for (wchar_t c : key) if (c > L' ') k += c;
            if (k.empty()) { msg(h, T(S_LIC_NEED_KEY), MB_ICONINFORMATION); return false; }
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); rc = runEngine(L"license activate " + quoteArg(k), o); SetCursor(old);
            appendLog(o);
            if (rc == 0) { msg(h, o.find(L"Activated online") != std::wstring::npos ? T(S_LIC_OK_ONLINE) : T(S_LIC_OK), MB_ICONINFORMATION); SetWindowTextW(ui.key, L""); }
            else { std::wstring why = licCodeText(rc); msg(h, std::wstring(T(S_LIC_BAD)) + L"\n\n" + (why.empty() ? o : why), MB_ICONERROR); }
        } else if (id == 425) {
            if (msg(h, T(S_LIC_REMOVE_CONFIRM), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return false;
            rc = runEngine(L"license remove", o); appendLog(o);
        } else return false;
        loadLicense(ui);
        SetWindowTextW(g_main, titleText().c_str());
        return false;
    };
    runModal(g_main, ui.d, st);
    SetWindowTextW(g_main, titleText().c_str());
}
// ---- 0.7 F2: Updates screen (installed version, check, what is new, download + install, automatic switch, credit)
struct UpdState { std::wstring state, current, latest, notesEn, notesAr, why; unsigned long long size = 0; };
static UpdState updParse(const std::wstring& tsv) {   // 'update check --tsv': state current latest size notes_en notes_ar why
    UpdState u;
    for (auto& l : splitLines(tsv)) { auto f = splitTab(l); if (f.size() < 7) continue;
        u.state = f[0]; u.current = f[1]; u.latest = f[2]; u.size = _wcstoui64(f[3].c_str(), nullptr, 10); u.notesEn = f[4]; u.notesAr = f[5]; u.why = f[6]; break; }
    return u;
}
static std::wstring updStatusText(const UpdState& u) {
    if (u.state == L"available") { wchar_t mb[32]; swprintf(mb, 32, L"%.1f", u.size / 1048576.0); return F(S_UPD_AVAIL, u.latest.c_str(), mb); }
    if (u.state == L"uptodate") return T(S_UPD_UPTODATE);
    if (u.state == L"none") return T(S_UPD_NONE);
    if (u.state == L"refused") return F(S_UPD_REFUSED, u.why.c_str());
    if (u.state.empty()) return T(S_UPD_PRESS);
    return F(S_UPD_ERR, u.why.c_str());
}
struct UpdUi { HWND d = nullptr, status = nullptr, cur = nullptr, notes = nullptr, aut = nullptr, credit = nullptr; UpdState u; };
static HWND buildUpdatesDialog(DlgState& st, UpdUi& ui) {
    int W = 600, H = 430, y = 12;
    ui.d = newDialog(g_main, T(S_UPD_TITLE), W, H, &st);
    ui.cur = addCtl(ui.d, L"STATIC", F(S_UPD_CURRENT, L"?"), 0, 12, y, W - 24, 22, 430); y += 28;
    ui.status = addCtl(ui.d, L"STATIC", T(S_UPD_PRESS), 0, 12, y, W - 24, 44, 431); y += 50;
    addCtl(ui.d, L"STATIC", T(S_UPD_NOTES), 0, 12, y, W - 24, 20, -1); y += 22;
    ui.notes = addCtl(ui.d, L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, 12, y, W - 24, 110, 432, WS_EX_CLIENTEDGE); y += 118;
    ui.aut = addCtl(ui.d, L"BUTTON", T(S_UPD_AUTO), WS_TABSTOP | BS_AUTOCHECKBOX, 12, y, W - 24, 24, 433); y += 30;
    addCtl(ui.d, L"STATIC", T(S_UPD_INFO), 0, 12, y, W - 24, 40, -1);
    ui.credit = addCtl(ui.d, L"STATIC", T(S_FOOTER), 0, 12, H - 74, W - 24, 20, -1);
    addCtl(ui.d, L"BUTTON", T(S_UPD_CHECK), WS_TABSTOP | BS_DEFPUSHBUTTON, 12, H - 46, 200, 32, 434);
    HWND inst = addCtl(ui.d, L"BUTTON", T(S_UPD_INSTALL), WS_TABSTOP, 220, H - 46, 200, 32, 435);
    EnableWindow(inst, FALSE);
    addCtl(ui.d, L"BUTTON", T(S_CLOSE), WS_TABSTOP, W - 152, H - 46, 140, 32, IDCANCEL);
    return ui.d;
}
static void showUpdates(UpdUi& ui, const UpdState& u, const std::wstring& current, bool autoOn) {
    ui.u = u;
    SetWindowTextW(ui.cur, F(S_UPD_CURRENT, current.c_str()).c_str());
    SetWindowTextW(ui.status, updStatusText(u).c_str());
    std::wstring n = g_lang && !u.notesAr.empty() ? u.notesAr : u.notesEn;
    SetWindowTextW(ui.notes, u.state == L"available" ? n.c_str() : L"");
    SendMessageW(ui.aut, BM_SETCHECK, autoOn ? BST_CHECKED : BST_UNCHECKED, 0);
    EnableWindow(GetDlgItem(ui.d, 435), u.state == L"available");
}
static std::wstring engineVersion() { std::wstring o; runEngine(L"about", o); size_t p = o.find(L"SnapKit "); if (p == std::wstring::npos) return L"?"; size_t e = o.find_first_of(L" \r\n", p + 8); return o.substr(p + 8, e == std::wstring::npos ? std::wstring::npos : e - p - 8); }
static bool autoUpdateOn() { std::wstring o; runEngine(L"update auto", o); return o.find(L": off") == std::wstring::npos; }
static void actUpdates() {
    DlgState st; UpdUi ui;
    buildUpdatesDialog(st, ui);
    std::wstring cur = engineVersion();
    showUpdates(ui, UpdState(), cur, autoUpdateOn());
    bool started = false;
    st.onCommand = [&](HWND h, int id) {
        std::wstring o;
        if (id == IDCANCEL) return true;
        if (id == 433) { runEngine(SendMessageW(ui.aut, BM_GETCHECK, 0, 0) == BST_CHECKED ? L"update auto on" : L"update auto off", o); appendLog(o); return false; }
        if (id == 434) {
            HCURSOR old = SetCursor(LoadCursor(nullptr, IDC_WAIT)); runEngine(L"update check --tsv", o); SetCursor(old);
            UpdState u = updParse(o); if (u.state.empty()) { u.state = L"error"; u.why = o; }
            showUpdates(ui, u, cur, SendMessageW(ui.aut, BM_GETCHECK, 0, 0) == BST_CHECKED);
            return false;
        }
        if (id == 435 && ui.u.state == L"available") {
            if (msg(h, F(S_UPD_CONFIRM, ui.u.latest.c_str()), MB_YESNO | MB_ICONQUESTION) != IDYES) return false;
            started = true; return true;
        }
        return false;
    };
    runModal(g_main, ui.d, st);
    if (started) startJob(L"update install --yes");   // download, signature + SHA-256 check, then SnapKitSetup.exe /update (log in the main window)
}
static LRESULT CALLBACK MainProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_SIZE: layout(); return 0;
    case WM_GETMINMAXINFO: ((MINMAXINFO*)l)->ptMinTrackSize.x = 760; ((MINMAXINFO*)l)->ptMinTrackSize.y = 480; return 0;
    case WM_COMMAND:
        if (LOWORD(w) >= ID_BTN0 && LOWORD(w) < ID_BTN0 + NBUTTONS && HIWORD(w) == BN_CLICKED) {
            switch (BUTTONS[LOWORD(w) - ID_BTN0]) {
            case S_REFRESH: refresh(); break;
            case S_CREATE: actCreate(); break;
            case S_VERIFY: actVerify(); break;
            case S_RESTORE: actRestore(); break;
            case S_BROWSE: actBrowse(); break;
            case S_DELETE: actDelete(); break;
            case S_LABEL: actLabel(); break;
            case S_LOCK: actLock(); break;
            case S_PASSWORD: actPassword(); break;
            case S_STORES: actStores(); break;
            case S_SETTINGS: actSettings(); break;
            case S_HEALTH: actHealth(); break;
            case S_DIFF: actDiff(); break;
            case S_AUDIT: actAudit(); break;
            case S_PROTECT: actProtect(); break;
            case S_DATASHIFT: actDatashift(); break;
            case S_CONSOLE: actConsole(); break;
            case S_ACTIVATE: actLicense(); break;
            case S_UPDATES: actUpdates(); break;
            case S_ABOUT: actAbout(); break;
            case S_LANG: setLanguage(g_lang ? 0 : 1); break;
            default: break;
            }
        }
        return 0;
    case WM_NOTIFY:
        if (((NMHDR*)l)->idFrom == ID_LIST && ((NMHDR*)l)->code == NM_DBLCLK && !g_busy) actBrowse();
        return 0;
    case WM_APP_LOG: { std::wstring* s = (std::wstring*)l; appendLog(*s); delete s; return 0; }
    case WM_APP_STATUS: { std::wstring* s = (std::wstring*)l; setStatus(*s); delete s; return 0; }
    case WM_APP_CODE: { std::wstring* s = (std::wstring*)l; appendLog(*s); if (!g_selftest) msg(h, *s, MB_ICONINFORMATION); delete s; return 0; }
    case WM_APP_DONE:
        g_busy = false;
        for (int i = 0; i < NBUTTONS; ++i) EnableWindow(g_btn[i], TRUE);
        appendLog((int)w == 0 ? T(S_DONE) : F(S_FAILED, (int)w));
        refresh();
        setStatus((int)w == 0 ? T(S_DONE) : F(S_FAILED, (int)w));
        if ((int)w == 0 && g_jobArgs.compare(0, 14, L"cloud download") == 0 && !g_selftest) msg(h, T(S_CL_DL_DONE), MB_ICONINFORMATION);
        if ((int)w == 46 && !g_selftest) msg(h, T(S_SEAL_NEED), MB_ICONWARNING);                         // sec fix 5
        if ((int)w == 47 && !g_selftest) msg(h, F(S_SEAL_BAD_MSG, L""), MB_ICONERROR);
        if ((int)w == 59 && !g_selftest) msg(h, T(S_UNSAFE_MSG), MB_ICONWARNING);                        // sec fix 8
        if (!g_selftest && !licCodeText((int)w).empty() && msg(h, licCodeText((int)w) + L"\n\n" + T(S_LIC_OPEN), MB_YESNO | MB_ICONWARNING) == IDYES) actLicense();
        return 0;
    case WM_APP_START: if (!g_selftest) pfGuiStart(h, false); refresh(); if (!g_selftest) { showImageNotice(h); showStartNotices(h); std::wstring o; if (runEngine(L"timing-log last-restore", o) == 0) appendLog(o); } return 0;   // feature timing: "Last restore: took ..." (also after a boot restore)   // sec fix 9: restore system updated / not
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

// ---------------------------------------------------------------- self test
static int selftest(const std::wstring& logPath) {
    int fails = 0;
    HANDLE lf = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
    auto put = [&](const std::wstring& line) {
        trace(line);
        if (lf == INVALID_HANDLE_VALUE) return;
        std::string u = toUtf8(line + L"\r\n"); DWORD wr; WriteFile(lf, u.data(), (DWORD)u.size(), &wr, nullptr); FlushFileBuffers(lf);
    };
    if (lf != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(lf, "\xEF\xBB\xBF", 3, &wr, nullptr); }
#ifdef _WIN64
    put(L"SnapKit GUI selftest (64-bit build)");
#else
    put(L"SnapKit GUI selftest (32-bit build)");
#endif
    auto check = [&](const wchar_t* name, bool ok) { put(std::wstring(ok ? L"PASS  " : L"FAIL  ") + name); if (!ok) ++fails; };
    auto text = [](HWND hw) { int n = GetWindowTextLengthW(hw); std::wstring s(n + 1, 0); GetWindowTextW(hw, &s[0], n + 1); s.resize(n); return s; };
    auto sbText = [](int part) { wchar_t b[512] = {0}; SendMessageW(g_status, SB_GETTEXTW, part, (LPARAM)b); return std::wstring(b); };
    bool complete = sizeof(STRINGS) / sizeof(STRINGS[0]) == S_COUNT;
    for (int i = 0; complete && i < S_COUNT; ++i) if (STRINGS[i].id != i || !*STRINGS[i].en || !*STRINGS[i].ar) complete = false;
    check(L"string table complete (English + Arabic)", complete);
    check(L"window created", g_main != nullptr && IsWindow(g_main));
    check(L"title shows Developed by Anis Ansari", text(g_main).find(CREDIT) != std::wstring::npos);
    check(L"footer shows credit + email (EN)", sbText(1).find(CREDIT) != std::wstring::npos && sbText(1).find(EMAIL) != std::wstring::npos);
    check(L"English: no RTL layout", !(GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL));
    check(L"English: button text", text(g_btn[0]) == L"Refresh");
    // fix toolbar (2026-12-24): every button label fits its button (window font), at the normal and the smallest window width
    auto labelsFit = [&](std::wstring& bad) {
        bad.clear(); HDC dc = GetDC(g_main); HGDIOBJ old = SelectObject(dc, g_font);
        for (int i = 0; i < NBUTTONS; ++i) {
            std::wstring t = text(g_btn[i]); SIZE sz{0, 0}; GetTextExtentPoint32W(dc, t.c_str(), (int)t.size(), &sz);
            RECT br; GetClientRect(g_btn[i], &br);
            if (sz.cx + 12 > br.right) bad += L" [" + t + L" " + std::to_wstring(sz.cx) + L"/" + std::to_wstring(br.right) + L"]";
        }
        SelectObject(dc, old); ReleaseDC(g_main, dc); return bad.empty();
    };
    auto fitAt = [&](int w, const wchar_t* name) {
        RECT wr; GetWindowRect(g_main, &wr); SetWindowPos(g_main, nullptr, 0, 0, w, wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER); layout();
        std::wstring bad; bool ok = labelsFit(bad);
        check((std::wstring(name) + L" (" + std::to_wstring(w) + L" px wide, " + std::to_wstring(g_btnRows) + L" rows)" + bad).c_str(), ok);
        SetWindowPos(g_main, nullptr, 0, 0, wr.right - wr.left, wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER); layout();
    };
    fitAt(900, L"toolbar: every English button label fits its button");
    fitAt(760, L"toolbar: every English button label fits its button, smallest window");
    g_rows.push_back(Row{L"1", L"2026-12-13 10:00", L"T:", L"test", L"x", 1048576, true, true, true});
    fillList();
    setLanguage(1);
    check(L"Arabic: main window WS_EX_LAYOUTRTL", (GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0);
    check(L"Arabic: list view WS_EX_LAYOUTRTL", (GetWindowLongPtrW(g_list, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0);
    check(L"Arabic: buttons WS_EX_LAYOUTRTL", (GetWindowLongPtrW(g_btn[0], GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0);
    check(L"Arabic: button text is Arabic", text(g_btn[0]) == STRINGS[S_REFRESH].ar);
    check(L"Arabic: language button offers English", text(g_btn[NBUTTONS - 1]) == L"English");
    check(L"Arabic: footer still shows credit + email", sbText(1).find(CREDIT) != std::wstring::npos && sbText(1).find(EMAIL) != std::wstring::npos);
    check(L"Arabic: title still shows credit", text(g_main).find(CREDIT) != std::wstring::npos);
    check(L"Arabic: snapshot rows kept", ListView_GetItemCount(g_list) == 1);
    fitAt(900, L"toolbar: every Arabic button label fits its button");
    fitAt(760, L"toolbar: every Arabic button label fits its button, smallest window");
    setLanguage(0);
    check(L"back to English: RTL flag cleared", !(GetWindowLongPtrW(g_main, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) && !(GetWindowLongPtrW(g_list, GWL_EXSTYLE) & WS_EX_LAYOUTRTL));
    check(L"back to English: button text", text(g_btn[0]) == L"Refresh" && text(g_btn[NBUTTONS - 1]) == STRINGS[S_LANG].en);
    check(L"About text has credit + email (EN, AR)", std::wstring(STRINGS[S_ABOUT_TEXT].en).find(EMAIL) != std::wstring::npos &&
          std::wstring(STRINGS[S_ABOUT_TEXT].ar).find(CREDIT) != std::wstring::npos && std::wstring(STRINGS[S_ABOUT_TEXT].ar).find(EMAIL) != std::wstring::npos);
    // ---- 0.5b
    auto colCount = [](HWND l) { return Header_GetItemCount(ListView_GetHeader(l)); };
    auto btnOf = [&](Str id) -> HWND { for (int i = 0; i < NBUTTONS; ++i) if (BUTTONS[i] == id) return g_btn[i]; return nullptr; };
    check(L"0.5b: Settings + Disk health buttons", btnOf(S_SETTINGS) && text(btnOf(S_SETTINGS)) == L"Settings..." && btnOf(S_HEALTH) && text(btnOf(S_HEALTH)) == L"Disk health");
    check(L"0.5b: snapshot list has a Type column (7 columns)", colCount(g_list) == 7);
    {
        Row a; a.kind = L"inc"; a.parent = L"3"; Row b; b.kind = L"full"; Row c; c.kind = L"full*";
        check(L"0.5b: Type text (full / incremental on #n / older format)", typeText(a) == L"Incremental (on #3)" && typeText(b) == L"Full" && typeText(c) == L"Full (older format)");
        check(L"0.5b: health status text", healthText(L"FAILING") == T(S_H_FAIL) && healthText(L"xyz") == T(S_H_UNKNOWN));
        check(L"0.5b: settings parser", afterEq(L"retention = gfs, gfs = 7,4,12, keep = 0", L"gfs") == L"7,4,12" && afterEq(L"retention = gfs, gfs = 7,4,12, keep = 0", L"keep") == L"0");
    }
    for (int lang = 0; lang < 2; ++lang) {
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        bool rtlWant = lang == 1;
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        { DlgState st; SettingsUi ui; HWND d = buildSettingsDialog(st, ui);
          bool ok = d && ui.excl && ui.fields.size() == sizeof(SETTING_FIELDS) / sizeof(SETTING_FIELDS[0]) && isRtl(d) == rtlWant && isRtl(ui.excl) == rtlWant && colCount(ui.excl) == 2;
          check((std::wstring(L"0.5b: Settings dialog (exclude, retention, compression, schedules) - ") + L_).c_str(), ok);
          check((std::wstring(L"0.5b: Settings dialog title translated - ") + L_).c_str(), text(d) == T(S_SETTINGS));
          check((std::wstring(L"0.5b: Settings skip-unchanged checkbox (default on) - ") + L_).c_str(),
                ui.skip && text(ui.skip) == (lang ? STRINGS[S_SKIP_UNCHANGED].ar : STRINGS[S_SKIP_UNCHANGED].en) &&
                SendMessageW(ui.skip, BM_GETCHECK, 0, 0) == BST_CHECKED && GetDlgItem(d, 320) == ui.skip);
          DestroyWindow(d); }
        { DlgState st; HealthUi ui; HWND d = buildHealthDialog(st, ui);
          check((std::wstring(L"0.5b: Disk health dialog - ") + L_).c_str(), d && colCount(ui.list) == 6 && isRtl(d) == rtlWant && text(d) == T(S_HEALTH_TITLE));
          DestroyWindow(d); }
        { DlgState st; StoresUi ui; HWND d = buildStoresDialog(st, ui);
          HWND mv = GetDlgItem(d, 300), nas = GetDlgItem(d, 301), plan = GetDlgItem(d, 302), sp = GetDlgItem(d, 303);
          check((std::wstring(L"0.5b: Stores dialog (move, NAS, cross-store plan, space) - ") + L_).c_str(),
                d && mv && nas && plan && sp && text(mv) == T(S_MOVE_STORE) && text(plan) == T(S_PLAN) && colCount(ui.list) == 6 && isRtl(d) == rtlWant);
          HWND tr = GetDlgItem(d, 307);   // sec fix 10
          check((std::wstring(L"sec10: Stores dialog has \"Trust this backup drive\" button - ") + L_).c_str(),
                tr && text(tr) == (lang ? STRINGS[S_TRUST_STORE].ar : STRINGS[S_TRUST_STORE].en) && isRtl(tr) == rtlWant);
          check((std::wstring(L"sec10: trust messages for exit 0/4/5/20/other - ") + L_).c_str(),
                storeRegText(0, L"E:").find(L"E:") != std::wstring::npos && storeRegText(4, L"E:").find(L"E:") != std::wstring::npos &&
                storeRegText(5, L"E:") == T(S_TRUST_ADMIN) && storeRegText(20, L"E:") == T(S_TRUST_PW) && storeRegText(9, L"E:").find(L"9") != std::wstring::npos &&
                F(S_TRUST_CONFIRM, L"E:").find(L"E:") != std::wstring::npos);
          DestroyWindow(d); }
        {   // gui pass 1: new buttons exist with EN / AR text + RTL; command lines the buttons run
            auto tx = [&](Str id) { return std::wstring(lang ? STRINGS[id].ar : STRINGS[id].en); };
            DlgState st; StoresUi ui; HWND d = buildStoresDialog(st, ui);
            bool ok = d != nullptr;
            for (auto bp : std::vector<std::pair<int, Str>>{{308, S_ADD_STORE}, {309, S_STORE_ENC}, {310, S_NAS_REMOVE}, {311, S_RESCUE_USB}}) { HWND b = GetDlgItem(d, bp.first); ok = ok && b && text(b) == tx(bp.second) && isRtl(b) == rtlWant; }
            check((std::wstring(L"gui1: Stores dialog - Add backup drive, Encryption, Remove network store, Make Rescue USB - ") + L_).c_str(), ok);
            DestroyWindow(d);
            DlgState st2; HealthUi hu; HWND d2 = buildHealthDialog(st2, hu);
            HWND va = GetDlgItem(d2, 301), vl = GetDlgItem(d2, 302);
            check((std::wstring(L"gui1: Disk health dialog - Check all snapshots now + Check history - ") + L_).c_str(), va && vl && text(va) == tx(S_VERIFY_ALL) && text(vl) == tx(S_VERIFY_LOG) && isRtl(va) == rtlWant);
            DestroyWindow(d2);
            DlgState st3; ProtUi pu; HWND d3 = buildProtectDialog(st3, pu);
            check((std::wstring(L"gui1: Protection dialog - Resume paused program - ") + L_).c_str(), pu.resume && GetDlgItem(d3, 343) == pu.resume && text(pu.resume) == tx(S_SHIELD_RESUME) && isRtl(pu.resume) == rtlWant);
            DestroyWindow(d3);
            check((std::wstring(L"gui1: Telegram status text (set / not set, commands on / off) - ") + L_).c_str(),
                  tgStatusText(L"set\t12345\tpin\ton\n").find(L"12345") != std::wstring::npos && tgStatusText(L"set\t12345\tpin\ton\n").find(tx(S_W_ON)) != std::wstring::npos &&
                  tgStatusText(L"not set\t\tnopin\toff\n") == tx(S_TG_ST_NONE));
            check((std::wstring(L"gui1: messages with drive / disk / store names - ") + L_).c_str(),
                  F(S_ADD_STORE_DEF, L"E:", L"E:").find(L"E:") != std::wstring::npos && F(S_RUSB_CONFIRM, L"3", L"Kingston").find(L"Kingston") != std::wstring::npos &&
                  F(S_STORE_ENC_ASK, L"E:\\snapkit").find(L"E:") != std::wstring::npos && F(S_NAS_REMOVE_ASK, L"\\\\nas\\s").find(L"nas") != std::wstring::npos);
            if (lang == 0) {
                check(L"gui1: command lines (store-init, store-encrypt, verify-all, Rescue USB script)",
                      storeInitArgs(L"E:", true) == L"store-init E: --default" && storeInitArgs(L"E:", false) == L"store-init E:" &&
                      storeEncArgs(L"E:\\snapkit", true) == L"store-encrypt on --store \"E:\\snapkit\"" && storeEncArgs(L"E:\\snapkit", false) == L"store-encrypt off --store \"E:\\snapkit\"" &&
                      rescueUsbCmd(L"3").find(L"make-rescue-usb.cmd\" 3 --yes") != std::wstring::npos);
                auto vr = addStoreRows(L"C:\tWin\tNTFS\t1\nE:\tData\tNTFS\t1\nF:\tStick\tFAT32\t1\nG:\tSNAPSTORE\tNTFS\t1\nH:\tUsb\texFAT\t1\n");
                wchar_t win[MAX_PATH] = {0}; GetWindowsDirectoryW(win, MAX_PATH);
                bool cIsWin = towupper(win[0]) == L'C';
                check(L"gui1: add-backup-drive list (no Windows drive, no FAT32, no hidden store)", vr.size() == (cIsWin ? 2u : 3u) && vr.back()[0] == L"H:");
                auto ur = usbDiskRows(L"0\t500000000000\tSATA\t3\tC:\tWINDOWS \tWDC\n1\t16000000000\tUSB\t1\tE:\tremovable \tKingston\n2\t64000000000\tUSB\t1\tF:\tHAS-SNAPSHOTS removable \tSanDisk\n");
                check(L"gui1: Rescue USB disk list (USB only, never Windows or snapshot disks)", ur.size() == 1 && ur[0][0] == L"1" && ur[0][1] == L"Kingston");
            }
        }
        if (lang == 1) check(L"0.5b: Arabic text on new buttons", text(btnOf(S_SETTINGS)) == STRINGS[S_SETTINGS].ar && text(btnOf(S_HEALTH)) == STRINGS[S_HEALTH].ar);
    }
    // ---- 0.5c
    for (int lang = 0; lang < 2; ++lang) {
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        DlgState st; ProtUi ui; HWND d = buildProtectDialog(st, ui);
        check((std::wstring(L"0.5c: Protection dialog - install watcher on/off + gap - ") + L_).c_str(),
              btnOf(S_PROTECT) && text(btnOf(S_PROTECT)) == T(S_PROTECT) && d && text(d) == T(S_PROTECT_TITLE) && text(ui.watch) == T(S_WATCH_ON) &&
              GetDlgItem(d, 330) == ui.watch && GetDlgItem(d, 331) == ui.gap && isRtl(d) == (lang == 1) && isRtl(ui.watch) == (lang == 1));
        check((std::wstring(L"0.5c: Protection dialog - boot hotkey + boot menu - ") + L_).c_str(), ui.bootkey && GetDlgItem(d, 332) == ui.bootkey && GetDlgItem(d, 333) == ui.bootmenu && text(ui.bootkey) == T(S_BOOTKEY_ON));
        check((std::wstring(L"0.5c: Protection dialog - boot-fail rescue - ") + L_).c_str(), ui.rescue && GetDlgItem(d, 334) == ui.rescue && text(ui.rescue) == T(S_RESCUE_ON) && isRtl(ui.rescue) == (lang == 1));
        check((std::wstring(L"0.5c: Protection dialog - ransomware shield - ") + L_).c_str(), ui.shield && GetDlgItem(d, 335) == ui.shield && text(ui.shield) == T(S_SHIELD_ON));
        check((std::wstring(L"0.5c: Protection dialog - Telegram alerts button - ") + L_).c_str(), ui.tg && GetDlgItem(d, 340) == ui.tg && text(ui.tg) == T(S_TELEGRAM) && *STRINGS[S_TG_TOKEN].ar && *STRINGS[S_TG_PIN].ar);
        check((std::wstring(L"0.5c: Protection dialog - health report PDF button - ") + L_).c_str(), ui.report && GetDlgItem(d, 341) == ui.report && text(ui.report) == T(S_REPORT));
        check((std::wstring(L"0.6: Protection dialog - Google Drive copy button + form EN/AR - ") + L_).c_str(), ui.cloud && GetDlgItem(d, 342) == ui.cloud && text(ui.cloud) == T(S_CLOUD) &&
              isRtl(ui.cloud) == (lang == 1) && *STRINGS[S_CL_ID].ar && *STRINGS[S_CL_PW].ar && *STRINGS[S_CL_CONNECT].ar && wcsstr(STRINGS[S_CL_INFO].en, L"AES-256") && wcsstr(STRINGS[S_CL_INFO].ar, L"AES-256"));
        DestroyWindow(d);
        { DlgState st2; StoresUi su; HWND sd = buildStoresDialog(st2, su); HWND cb = GetDlgItem(sd, 305);
          check((std::wstring(L"0.6: Stores dialog - Clone disk button - ") + L_).c_str(),
                cb && text(cb) == T(S_CLONE) && isRtl(sd) == (lang == 1) && *STRINGS[S_CLONE].ar && *STRINGS[S_CLONE_CONFIRM].ar && wcslen(T(S_CLONE_INFO)) > 20);
          HWND hb = GetDlgItem(sd, 306);
          check((std::wstring(L"0.6: Stores dialog - Fix for new PC button - ") + L_).c_str(),
                hb && text(hb) == T(S_HWFIX) && isRtl(sd) == (lang == 1) && *STRINGS[S_HWFIX].ar && *STRINGS[S_HWFIX_CONFIRM].ar && wcslen(T(S_HWFIX_INFO)) > 40 &&
                wcsstr(STRINGS[S_HWFIX_INFO].en, L"NVMe") && wcsstr(STRINGS[S_HWFIX_INFO].en, L"licence"));
          DestroyWindow(sd); }
    }
    for (int lang = 0; lang < 2; ++lang) {
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        HWND db = btnOf(S_DIFF);
        DlgState st; DiffUi ui; HWND d = buildDiffDialog(st, ui, T(S_DIFF_TITLE), false);
        showDiff(ui, L"A\tF\tfiles\\new.txt\t\t12\r\nM\tF\tfiles\\note.txt\t10\t20\r\nD\tD\told\t\t\r\nD\tF\told\\x.bin\t5\t\r\n");
        int c[3]; diffRows(L"A\tF\ta\t\t1\nD\tF\tb\t1\t\n", c);
        check((std::wstring(L"0.5c: Diff dialog (added / changed / deleted list, export CSV + text) - ") + L_).c_str(),
              db && text(db) == T(S_DIFF) && d && colCount(ui.list) == 4 && ListView_GetItemCount(ui.list) == 4 && GetDlgItem(d, 301) && GetDlgItem(d, 302) &&
              isRtl(d) == (lang == 1) && text(ui.sum) == F(S_DIFF_SUMMARY, 1, 1, 2) && c[0] == 1 && c[2] == 1);
        DestroyWindow(d);
    }
    for (int lang = 0; lang < 2; ++lang) {
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        DlgState st; RestoreUi ui; HWND d = buildRestoreDialog(st, ui, L"test");
        bool ok = d && ui.full && ui.all && isRtl(d) == (lang == 1) && text(d) == T(S_RESTORE_TITLE) && text(ui.full) == T(S_RM_FULL) &&
                  SendMessageW(ui.full, BM_GETCHECK, 0, 0) == BST_CHECKED && SendMessageW(ui.all, BM_GETCHECK, 0, 0) == BST_UNCHECKED;
        SendMessageW(ui.all, BM_SETCHECK, BST_CHECKED, 0); st.onCommand(d, IDOK);
        check((std::wstring(L"0.5c: Restore dialog (full restore, fast by default, write-all option -> --full) - ") + L_).c_str(), ok && ui.allChunks && !ui.deletedOnly);
        SendMessageW(ui.full, BM_SETCHECK, BST_UNCHECKED, 0); SendMessageW(ui.del, BM_SETCHECK, BST_CHECKED, 0); SendMessageW(ui.chg, BM_SETCHECK, BST_CHECKED, 0);
        SetWindowTextW(ui.chgPath, L"C:\\chg"); st.onCommand(d, IDOK);
        check((std::wstring(L"0.5c: Restore dialog option B (restore deleted files only + changed files to a folder) - ") + L_).c_str(),
              ui.deletedOnly && ui.changedTo == L"C:\\chg" && text(ui.del) == T(S_RM_DELETED) && GetDlgItem(d, 311) == ui.del);
        DestroyWindow(d);
    }
    for (int lang = 0; lang < 2; ++lang) {
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        HWND ab = btnOf(S_AUDIT);
        check((std::wstring(L"0.5c: Audit log button - ") + L_).c_str(), ab && text(ab) == (lang ? STRINGS[S_AUDIT].ar : STRINGS[S_AUDIT].en) && isRtl(ab) == (lang == 1));
        DlgState st; AuditUi ui; HWND d = buildAuditDialog(st, ui);
        HWND v = GetDlgItem(d, 300), c = GetDlgItem(d, 301), t = GetDlgItem(d, 302);
        auto rows = auditRows(L"1\t2026-12-14T10:00:00Z\tPC\\anis\tS-1-5-21\tcreate\tok\tcreate T:\n2\t2026-12-14T10:01:00Z\tPC\\anis\tS-1-5-21\tdelete\tok\tdelete 1\n");
        listSet(ui.list, rows);
        check((std::wstring(L"0.5c: Audit dialog (list, verify, export CSV + text) - ") + L_).c_str(),
              d && v && c && t && colCount(ui.list) == 6 && isRtl(d) == (lang == 1) && text(d) == T(S_AUDIT_TITLE) && text(v) == T(S_AUDIT_VERIFY) &&
              ListView_GetItemCount(ui.list) == 2 && rows[0][3] == L"delete");
        DestroyWindow(d);
    }
    for (int lang = 0; lang < 2; ++lang) {
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        HWND mb = btnOf(S_DATASHIFT);
        DlgState st; DsUi ui; HWND d = buildDatashiftDialog(st, ui);
        bool ok = mb && text(mb) == T(S_DATASHIFT) && isRtl(mb) == (lang == 1) && d && text(d) == T(S_DS_TITLE) && isRtl(d) == (lang == 1) &&
                  st.edits.size() == 3 && GetDlgItem(d, 300) && GetDlgItem(d, 301) && GetDlgItem(d, 302) && GetDlgItem(d, 303) &&
                  text(GetDlgItem(d, 302)) == T(S_DS_APPS) && ui.appdata == GetDlgItem(d, 320) && ui.replace == GetDlgItem(d, 321) &&
                  SendMessageW(ui.appdata, BM_GETCHECK, 0, 0) == BST_CHECKED && SendMessageW(ui.replace, BM_GETCHECK, 0, 0) == BST_UNCHECKED &&
                  isRtl(ui.appdata) == (lang == 1) && text(ui.credit).find(CREDIT) != std::wstring::npos && text(ui.credit).find(EMAIL) != std::wstring::npos;
        check((std::wstring(L"0.6: Data shift wizard (old snapshot / drive, users, app data, preview, copy, software list, winget) - ") + L_).c_str(), ok);
        check((std::wstring(L"0.6: Data shift wizard says programs do not move + version/bitness unchanged - ") + L_).c_str(),
              wcsstr(STRINGS[S_DS_INFO].en, L"programs do NOT move") && wcsstr(STRINGS[S_DS_INFO].en, L"32/64-bit") && wcsstr(STRINGS[S_DS_INFO].ar, L"32/64") &&
              wcslen(T(S_DS_INFO)) > 150 && *STRINGS[S_DS_CONFIRM].ar && *STRINGS[S_DS_WINGET_CONFIRM].ar);
        DestroyWindow(d);
    }
    for (int lang = 0; lang < 2; ++lang) {   // 0.6 F5 GUI: Google Drive copy screen (copies list, download/restore, delete, phone code, keep, auto, metered, helper)
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        DlgState st; CloudUi ui; HWND d = buildCloudDialog(st, ui);
        bool ok = d && text(d) == T(S_CL_TITLE) && isRtl(d) == (lang == 1) && st.edits.size() == 4 && colCount(ui.list) == 7 && isRtl(ui.list) == (lang == 1) &&
                  GetDlgItem(d, 370) && GetDlgItem(d, 371) && GetDlgItem(d, 372) && GetDlgItem(d, 373) && GetDlgItem(d, 374) && GetDlgItem(d, 379) && GetDlgItem(d, 381) &&
                  GetDlgItem(d, 382) && GetDlgItem(d, 383) && text(GetDlgItem(d, 382)) == T(S_CL_DOWNLOAD) && text(GetDlgItem(d, 383)) == T(S_DELETE) &&
                  text(GetDlgItem(d, 372)) == T(S_CL_DEVICE_BTN) && ui.aut == GetDlgItem(d, 376) && ui.metered == GetDlgItem(d, 377) && text(ui.metered) == T(S_CL_METERED_CHK) &&
                  isRtl(ui.aut) == (lang == 1) && text(ui.credit).find(CREDIT) != std::wstring::npos && text(ui.credit).find(EMAIL) != std::wstring::npos;
        check((std::wstring(L"0.6 F5 GUI: Google Drive copy screen - copies list + Download/Restore + Delete + phone code + keep/auto/metered - ") + L_).c_str(), ok);
        listSet(ui.list, cloudRows(L"1\tfid1\t2026-12-15 10:00\tPC1\tC:\t1048576\tfull\tlocal\tab12\tmonday\n2\tfid2\t2026-12-15 11:00\tPC1\tC:\t2048\tinc\tcloud-only\tcd34\t\n", &ui.ids));
        check((std::wstring(L"0.6 F5 GUI: copies list filled from 'cloud list --tsv' - ") + L_).c_str(), ListView_GetItemCount(ui.list) == 2 && ui.ids.size() == 2 && ui.ids[1] == L"fid2");
        check((std::wstring(L"0.6 F5 GUI: step-by-step helper for the free Google sign-in key - ") + L_).c_str(),
              wcsstr(T(S_CL_HELP), L"console.cloud.google.com") && wcsstr(T(S_CL_HELP), L"Google Drive API") && wcsstr(T(S_CL_HELP), L"Desktop app") &&
              wcsstr(T(S_CL_HELP), L"Publish app") && wcsstr(T(S_CL_HELP), L"TVs and Limited Input devices") && wcsstr(T(S_CL_HELP), L"7"));
        DestroyWindow(d);
    }
    {
        auto r = cloudRows(L"1\tfid1\t2026-12-15 10:00\tPC1\tC:\t1048576\tfull\tlocal\tab12\tmonday\n2\tfid2\t2026-12-15 11:00\tPC1\tD:\t2048\tinc\tcloud-only\tcd34\t\nxx\n");
        check(L"0.6 F5 GUI: copy rows (date, PC, drive, full/incremental, size, on this PC yes/no, label)",
              r.size() == 2 && r[0][0] == L"2026-12-15 10:00" && r[0][1] == L"PC1" && r[0][3] == T(S_TYPE_FULL) && r[0][5] == T(S_CL_YES) && r[0][6] == L"monday" &&
              r[1][2] == L"D:" && r[1][3] == T(S_CL_INC) && r[1][5] == T(S_CL_NO));
        CloudState c = cloudParse(L"connected\t3\toff\tcloudpw\tx.apps.googleusercontent.com\t0\tpause\r\n");
        auto cmds = cloudSaveCmds(c, L"5", true, true);
        auto none = cloudSaveCmds(c, L"3", false, false);
        CloudState off = cloudParse(L"not connected\t3\toff\tnopw\t\t0\tpause\n");
        check(L"0.6 F5 GUI: Save sends only what changed (keep N, auto on/off, metered allow/pause)",
              c.connected && c.pw == L"cloudpw" && c.metered == L"pause" && cmds.size() == 3 && cmds[0] == L"cloud keep 5" && cmds[1] == L"cloud auto on" &&
              cmds[2] == L"cloud metered allow" && none.empty() && cloudSaveCmds(off, L"3", true, false).empty());
        check(L"0.6 F5 GUI: plain status text + sign-in by browser or phone code",
              cloudStatusText(c) == std::wstring(T(S_CL_ST_ON)) + L"  " + T(S_CL_ST_PW_CLOUD) && cloudStatusText(off).find(T(S_CL_ST_PW_NONE)) != std::wstring::npos &&
              cloudConnectArgs(true) == L"cloud connect --device" && cloudConnectArgs(false) == L"cloud connect");
        wchar_t want[16] = {0};
        if (skHookVar(L"SK_SELFTEST_CLOUD", want, 16)) {   // run by t06_cloud while the mock Drive holds copies: the screen loads them from the real engine
            DlgState st; CloudUi ui; HWND d = buildCloudDialog(st, ui); loadCloud(ui, st, true);
            wchar_t b[160]; swprintf(b, 160, L"0.6 F5 GUI: screen loads status + %ls copy(ies) from the engine", want);
            check(b, ui.cs.connected && ListView_GetItemCount(ui.list) == _wtoi(want) && (int)ui.ids.size() == _wtoi(want) && text(ui.status).find(T(S_CL_ST_ON)) != std::wstring::npos);
            DestroyWindow(d);
        }
    }
    for (int lang = 0; lang < 2; ++lang) {   // 0.6 F6: Office console
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        HWND cb = btnOf(S_CONSOLE);
        DlgState st; LcUi ui; HWND d = buildConsoleDialog(st, ui);
        bool ok = cb && text(cb) == T(S_CONSOLE) && isRtl(cb) == (lang == 1) && d && text(d) == T(S_LC_TITLE) && isRtl(d) == (lang == 1) && colCount(ui.list) == 9 && isRtl(ui.list) == (lang == 1);
        for (int b = 400; b <= 409; ++b) ok = ok && GetDlgItem(d, b) != nullptr;
        ok = ok && text(GetDlgItem(d, 403)) == T(S_LC_SNAP) && text(GetDlgItem(d, 405)) == T(S_LC_RESTORE) && text(GetDlgItem(d, 409)) == T(S_LC_ALLOW) &&
             text(ui.credit).find(CREDIT) != std::wstring::npos && text(ui.credit).find(EMAIL) != std::wstring::npos;
        check((std::wstring(L"0.6 F6 GUI: Office PCs button + console screen (PC list, find, add by code, snapshot now, view snapshots, restore, alerts/health, report, remove, allow) - ") + L_).c_str(), ok);
        listSet(ui.list, consoleRows(L"1\tOFFICE-PC1\t10.0.0.5\t47611\tonline\t3\t2026-12-15 10:00  C:  Daily\ton\toff\toff\tWARNING\t2\tdisk hot\tset\tidle\t0.6\tWindows 10 Pro 64-bit\n"
                                     L"2\tOFFICE-PC2\t10.0.0.6\t47611\toffline\t\t\t\t\t\t\t\t\t\t\t\t\n", &ui.pcs));
        check((std::wstring(L"0.6 F6 GUI: PC rows (online with last snapshot, shield, disk health, alerts; offline PC kept) - ") + L_).c_str(),
              ListView_GetItemCount(ui.list) == 2 && ui.pcs.size() == 2 && ui.pcs[0].addr == L"10.0.0.5:47611" && ui.pcs[1].state == L"offline");
        {   // sec fix 13 (M1)
            HWND off = GetDlgItem(d, 410); std::vector<std::wstring> ad;
            auto sr = scanRows(L"1\t\t10.0.0.7\t47611\tnew\t\t\n2\tOFFICE-PC1\t10.0.0.5\t47611\tpaired\t\tabcd\n", &ad);
            check((std::wstring(L"sec13: Office PCs - \"This PC: stop allowing consoles\" button, address-only pairing text, new PC without a name - ") + L_).c_str(),
                  off && text(off) == T(S_LC_AGENT_OFF) && isRtl(off) == (lang == 1) && sr.size() == 2 && sr[0][0] == T(S_LC_NEWPC) && sr[1][0] == L"OFFICE-PC1" &&
                  ad.size() == 2 && ad[0] == L"10.0.0.7:47611" && sr[1][2] == T(S_LC_YES) && std::wstring(T(S_LC_ADD_WHERE)).find(L"192.168.1.20") != std::wstring::npos &&
                  (lang == 0 || (*STRINGS[S_LC_AGENT_OFF].ar && *STRINGS[S_LC_AGENT_OFF_CONFIRM].ar && *STRINGS[S_LC_NEWPC].ar)));
        }
        check((std::wstring(L"sec16: password strength (8+ characters, weak warning) and 6-digit PIN rules + texts - ") + L_).c_str(),
              pwStrength(L"abc1234") == 0 && pwStrength(L"12345678") == 1 && pwStrength(L"aaaaaaaaaa") == 1 && pwStrength(L"password1") == 1 && pwStrength(L"shopkeeper") == 1 &&
              pwStrength(L"Shop-opens-at-9") == 2 && pwStrength(L"my shop opens at nine") == 2 && pinAcceptable(L"246813") && !pinAcceptable(L"2468") && !pinAcceptable(L"24681a") &&
              std::wstring(T(S_PW_HINT)).find(L"8") != std::wstring::npos && std::wstring(T(S_TG_PIN)).find(L"6") != std::wstring::npos &&
              (lang == 0 || (*STRINGS[S_PW_HINT].ar && *STRINGS[S_PW_SHORT].ar && *STRINGS[S_PW_WEAK].ar && *STRINGS[S_TG_PIN_SHORT].ar)));
        check((std::wstring(L"sec27: Arabic + English text for the chat id rule, refused reset code and schedule refusal; chat id check - ") + L_).c_str(),
              chatAcceptable(L"123456789") && !chatAcceptable(L"-1001234567") && !chatAcceptable(L"12a4") && !chatAcceptable(L"") && !chatAcceptable(L"000") &&
              std::wstring(T(S_TG_CHAT_BAD)).find(L"-") != std::wstring::npos && std::wstring(T(S_RESET_REFUSED)).find(L"7") != std::wstring::npos &&
              schedNote(L"ERROR: task \"SnapKit Daily Snapshot\" not created. x").find(L"SnapKitSetup") != std::wstring::npos && schedNote(L"ok").empty() &&
              (lang == 0 || (*STRINGS[S_TG_CHAT_BAD].ar && *STRINGS[S_RESET_REFUSED].ar && *STRINGS[S_SCHED_ADMIN].ar)));
        check((std::wstring(L"sec15: remote restore wrong-password and 15-minute block messages - ") + L_).c_str(),
              F(S_LC_PW_WRONG, L"PC9").find(L"PC9") != std::wstring::npos && F(S_LC_PW_LOCKED, L"PC9").find(L"PC9") != std::wstring::npos &&
              F(S_LC_PW_LOCKED, L"PC9").find(L"15") != std::wstring::npos && (lang == 0 || (*STRINGS[S_LC_PW_WRONG].ar && *STRINGS[S_LC_PW_LOCKED].ar)));
        check((std::wstring(L"sec14: Add PC asks for the 12-character pairing code (ABCD-EFGH-JKLM) - ") + L_).c_str(),
              std::wstring(T(S_LC_ADD_CODE)).find(L"ABCD-EFGH-JKLM") != std::wstring::npos && std::wstring(T(S_LC_ADD_CODE)).find(L"12") != std::wstring::npos);
        DestroyWindow(d);
    }
    {
        auto r = consoleRows(L"1\tPC1\t10.0.0.5\t47611\tonline\t3\t2026-12-15 10:00  C:  Daily\ton\toff\toff\tFAILING\t2\tx\tset\tidle\t0.6\tWin\n2\tPC2\t10.0.0.6\t47621\tunpaired\t\t\t\t\t\t\t\t\t\t\t\t\nnoise\n");
        check(L"0.6 F6 GUI: console rows text (Online, Shield on, disk FAILING, Add it again)",
              r.size() == 2 && r[0][2] == T(S_LC_ONLINE) && r[0][4] == L"3" && r[0][5] == T(S_LC_PROT_ON) && r[0][6] == T(S_H_FAIL) && r[0][7] == L"2" && r[1][2] == T(S_LC_UNPAIRED) && r[1][4].empty());
        check(L"0.6 F6 GUI: console command lines (PC by address, restore password only by environment)",
              consoleArgs(L"snapshot", L"10.0.0.5:47611") == L"console snapshot \"10.0.0.5:47611\"" &&
              consoleArgs(L"restore", L"10.0.0.5:47611", L"\"3\" --yes") == L"console restore \"10.0.0.5:47611\" \"3\" --yes" &&
              consoleArgs(L"snapshots", L"PC1", L"--tsv") == L"console snapshots \"PC1\" --tsv");
        check(L"0.6 F6 GUI: plain words (no internet, encrypted, pairing code) EN + AR",
              wcsstr(STRINGS[S_LC_INFO].en, L"internet") && wcsstr(STRINGS[S_LC_INFO].en, L"encrypted") && *STRINGS[S_LC_INFO].ar && wcsstr(STRINGS[S_LC_CODE].en, L"%ls") && wcsstr(STRINGS[S_LC_CODE].ar, L"%ls") &&
              wcsstr(STRINGS[S_LC_RESTORE_CONFIRM].ar, L"%ls"));
        wchar_t want[16] = {0};
        if (skHookVar(L"SK_SELFTEST_CONSOLE", want, 16)) {   // run by t06_console with paired agents running: the screen loads them through the real engine
            DlgState st; LcUi ui; HWND d = buildConsoleDialog(st, ui); loadConsole(ui);
            int online = 0; for (auto& p : ui.pcs) if (p.state == L"online") ++online;
            wchar_t b[160]; swprintf(b, 160, L"0.6 F6 GUI: console screen loads %ls online PC(s) from the engine", want);
            check(b, ListView_GetItemCount(ui.list) == _wtoi(want) && online == _wtoi(want));
            DestroyWindow(d);
        }
    }
    { EnvList e = cloudEnv(L"id.apps.googleusercontent.com", L"", L"pw12345678");
      check(L"0.6: Google Drive copy - secrets go by environment (hex), never on the command line", e.size() == 2 && e[0].first == L"SK_CLOUD_CLIENT_ID" && e[1].first == L"SK_CLOUD_PASSWORD" &&
            e[1].second == hexPw(L"pw12345678") && e[1].second.compare(0, 4, L"hex:") == 0); }
    check(L"0.6: Data shift wizard command line",
          dsArgs({L" E: ", L"anis=anis2  old", L""}, true, false) == L"datashift \"E:\" --user \"anis=anis2\" --user \"old\"" &&
          dsArgs({L"3", L"", L"T:\\new"}, false, true) == L"datashift \"3\" --to \"T:\\new\" --no-appdata --replace-appdata");
    for (int lang = 0; lang < 2; ++lang) {   // 0.7: Activate SnapKit screen
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        HWND ab = btnOf(S_ACTIVATE);
        DlgState st; LicUi ui; HWND d = buildLicenseDialog(st, ui);
        LicInfo li = licParse(L"trial\t12\t15\t1\t2\t\t0\t0\t\tABCDE-FGHIJ-KLMNO-PQRST-UVWX\tSMBIOS system UUID + board serial\t0\r\n");
        showLicense(ui, li);
        bool ok = ab && text(ab) == T(S_ACTIVATE) && isRtl(ab) == (lang == 1) && d && text(d) == T(S_LIC_TITLE) && isRtl(d) == (lang == 1) &&
                  GetDlgItem(d, 420) == ui.status && GetDlgItem(d, 421) == ui.req && GetDlgItem(d, 422) && GetDlgItem(d, 423) == ui.key && GetDlgItem(d, 424) && GetDlgItem(d, 425) &&
                  text(GetDlgItem(d, 424)) == T(S_LIC_ACT_BTN) && text(ui.req) == L"ABCDE-FGHIJ-KLMNO-PQRST-UVWX" && isRtl(GetDlgItem(d, 424)) == (lang == 1) &&
                  text(ui.credit).find(CREDIT) != std::wstring::npos && text(ui.credit).find(EMAIL) != std::wstring::npos;
        check((std::wstring(L"0.7: Activate SnapKit screen (status, request code + copy, key box, activate, remove, credit) - ") + L_).c_str(), ok);
        check((std::wstring(L"0.7: trial text shows days left and snapshots left (x of 2) - ") + L_).c_str(),
              text(ui.status) == F(S_LIC_ST_TRIAL, 12, 15) + L"\n" + F(S_LIC_ST_SNAPS, 1, 2) && !IsWindowEnabled(GetDlgItem(d, 425)));
        showLicense(ui, licParse(L"ended\t0\t15\t0\t0\t\t0\t0\t\tABCDE\tx\t0\n"));
        check((std::wstring(L"0.7: expiry text 'Trial ended - activate to restore or take snapshots' - ") + L_).c_str(), text(ui.status) == T(S_LIC_ST_ENDED) && licCodeText(80) == T(S_LIC_ST_ENDED));
        showLicense(ui, licParse(L"licensed\t15\t15\t0\t0\tPro\t1001\t7\tnever\tABCDE\tx\t1\n"));
        check((std::wstring(L"0.7: activated text (edition, serial) + disk-change note, Remove enabled - ") + L_).c_str(),
              text(ui.status).find(L"1001") != std::wstring::npos && text(ui.status).find(T(S_LIC_DISK)) != std::wstring::npos && IsWindowEnabled(GetDlgItem(d, 425)));
        showLicense(ui, licParse(L"pcchanged\t0\t15\t0\t0\t\t0\t0\t\tNEWCODE\tx\t0\n"));
        check((std::wstring(L"0.7: motherboard changed -> new request code shown - ") + L_).c_str(), text(ui.status) == T(S_LIC_ST_PC) && text(ui.req) == L"NEWCODE");
        DestroyWindow(d);
    }
    {
        g_lic = licParse(L"trial\t9\t15\t0\t0\t\t0\t0\t\tX\tx\t0\n"); std::wstring t1 = titleText();
        g_lic = licParse(L"ended\t0\t15\t0\t0\t\t0\t0\t\tX\tx\t0\n"); std::wstring t2 = titleText();
        g_lic = LicInfo();
        check(L"0.7: title shows trial days left / trial ended (credit kept)", t1.find(F(S_LIC_T_TRIAL, 9)) != std::wstring::npos && t2.find(T(S_LIC_T_ENDED)) != std::wstring::npos &&
              t1.find(CREDIT) != std::wstring::npos);
        check(L"0.7: engine licence exit codes 80-87 have plain words EN + AR", !licCodeText(82).empty() && !licCodeText(85).empty() && !licCodeText(87).empty() && licCodeText(1).empty() &&
              *STRINGS[S_LIC_ST_ENDED].ar && *STRINGS[S_LIC_E85].ar);
        {   // vss writers fix round (2026-12-23): reasons with dates, specific titles, snapshot question with the real reason
            int keep = g_lang; bool all = true;
            for (int lg = 0; lg < 2; ++lg) {
                g_lang = lg;
                LicInfo e = licParse(L"ended\t0\t15\t0\t0\t\t0\t0\t\tABCDE\tx\t0\toff\t\tended\t2026-12-01\t2026-12-16\t2026-12-20\ttrial started 2026-12-01 and ended 2026-12-16\n");
                LicInfo c = licParse(L"clock\t3\t15\t0\t0\t\t0\t0\t\tABCDE\tx\t0\toff\t\tclock\t2026-12-20\t2027-01-04\t2026-12-24\tx\n");
                LicInfo d = licParse(L"pcchanged\t0\t15\t0\t0\t\t0\t0\t\tABCDE\tx\t0\toff\t\ttrial-data-damaged\t\t\t\tx\n");
                LicInfo t = licParse(L"trial\t15\t15\t0\t0\t\t0\t0\t\tABCDE\tx\t0\toff\t\ttrial\t2026-12-23\t2027-01-07\t2026-12-23\tx\n");
                all = all && licStatusText(e).find(L"2026-12-16") != std::wstring::npos && licStatusText(e).find(L"2026-12-01") != std::wstring::npos
                          && licStatusText(c).find(L"2026-12-24") != std::wstring::npos && licStatusText(d) == T(S_LIC_WHY_DAMAGED)
                          && licStatusText(t).find(L"2027-01-07") != std::wstring::npos;
                LicInfo keepLic = g_lic; g_lic = c; std::wstring tc = titleText(); g_lic = d; std::wstring td = titleText(); g_lic = keepLic;
                all = all && tc.find(T(S_LIC_T_CLOCK)) != std::wstring::npos && td.find(T(S_LIC_T_PC)) != std::wstring::npos && tc.find(T(S_LIC_T_ENDED)) == std::wstring::npos;
                bool nw = false;
                std::wstring q = snapAskText(L"fail\tvss-writers\t0x80042318\tC:\t2026-12-23 12:00\tGatherWriterMetadata, HRESULT 0x80042318\r\n", false, nw);
                std::wstring q2 = snapAskText(L"fail\tstore-full\t0x00000070\tC:\t2026-12-23 12:00\twrite data\n", false, nw);
                std::wstring q3 = snapAskText(L"ok\tok-nowriters\t0x00000000\t\t2026-12-23 12:00\t\n", false, nw);
                bool nw3 = nw;
                std::wstring q4 = snapAskText(L"none\t\t\t\t\t\n", true, nw);
                all = all && q.find(snapWhyText(L"vss-writers")) != std::wstring::npos && q.find(L"0x80042318") != std::wstring::npos && q.find(snapWhyText(L"store-full")) == std::wstring::npos
                          && q2.find(snapWhyText(L"store-full")) != std::wstring::npos && q3.empty() && nw3 && q4 == T(S_SNAP_NONE_ASK);
            }
            g_lang = keep;
            check(L"vss writers fix: licence reason with dates (ended / clock / damaged / trial), specific titles, snapshot question names the real reason - EN + AR", all);
        }
        wchar_t want[32] = {0};
        if (skHookVar(L"SK_SELFTEST_LICENSE", want, 32)) {   // run by t07_license: the screen loads the real engine's state
            DlgState st; LicUi ui; HWND d = buildLicenseDialog(st, ui); loadLicense(ui);
            wchar_t b[160]; swprintf(b, 160, L"0.7: Activate screen loads state '%ls' + request code from the engine", want);
            check(b, ui.li.state == want && ui.li.request.size() >= 24 && text(ui.status) == licStatusText(ui.li) && !text(ui.status).empty());
            DestroyWindow(d);
        }
    }
    for (int lang = 0; lang < 2; ++lang) {   // 0.7 F2: online activation texts + Updates screen
        setLanguage(lang);
        const wchar_t* L_ = lang ? L"Arabic" : L"English";
        auto isRtl = [](HWND h) { return (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_LAYOUTRTL) != 0; };
        HWND ub = btnOf(S_UPDATES);
        DlgState st; UpdUi ui; HWND d = buildUpdatesDialog(st, ui);
        showUpdates(ui, updParse(L"available\t0.7\t0.7.1\t4220928\tFaster restore\tاستعادة أسرع\t\r\n"), L"0.7", true);
        bool ok = ub && text(ub) == T(S_UPDATES) && isRtl(ub) == (lang == 1) && d && text(d) == T(S_UPD_TITLE) && isRtl(d) == (lang == 1) &&
                  GetDlgItem(d, 430) == ui.cur && GetDlgItem(d, 431) == ui.status && GetDlgItem(d, 432) == ui.notes && GetDlgItem(d, 433) == ui.aut && GetDlgItem(d, 434) && GetDlgItem(d, 435) &&
                  text(GetDlgItem(d, 434)) == T(S_UPD_CHECK) && text(GetDlgItem(d, 435)) == T(S_UPD_INSTALL) && isRtl(GetDlgItem(d, 435)) == (lang == 1) &&
                  text(ui.credit).find(CREDIT) != std::wstring::npos && text(ui.credit).find(EMAIL) != std::wstring::npos;
        check((std::wstring(L"0.7 F2 GUI: Updates screen (version, status, what is new, automatic switch, check, download + install, credit) - ") + L_).c_str(), ok);
        check((std::wstring(L"0.7 F2 GUI: update available -> version + size + notes in this language, install enabled, automatic on - ") + L_).c_str(),
              text(ui.status) == F(S_UPD_AVAIL, L"0.7.1", L"4.0") && text(ui.notes) == (lang ? L"استعادة أسرع" : L"Faster restore") && IsWindowEnabled(GetDlgItem(d, 435)) &&
              SendMessageW(ui.aut, BM_GETCHECK, 0, 0) == BST_CHECKED && text(ui.cur) == F(S_UPD_CURRENT, L"0.7"));
        showUpdates(ui, updParse(L"uptodate\t0.7\t0.7\t1\t\t\t\n"), L"0.7", false);
        bool up = text(ui.status) == T(S_UPD_UPTODATE) && !IsWindowEnabled(GetDlgItem(d, 435)) && SendMessageW(ui.aut, BM_GETCHECK, 0, 0) == BST_UNCHECKED && text(ui.notes).empty();
        showUpdates(ui, updParse(L"refused\t0.7\t\t0\t\t\tthis activation key is blocked - no updates\n"), L"0.7", true);
        check((std::wstring(L"0.7 F2 GUI: up to date / refused (blocked or changed copy) texts, install disabled - ") + L_).c_str(),
              up && text(ui.status) == F(S_UPD_REFUSED, L"this activation key is blocked - no updates") && !IsWindowEnabled(GetDlgItem(d, 435)));
        DestroyWindow(d);
        DlgState st2; LicUi lu; HWND ld = buildLicenseDialog(st2, lu);
        showLicense(lu, licParse(L"licensed\t15\t15\t0\t0\tPro\t1001\t7\tnever\tABCDE\tx\t0\tok\t2026-12-15\n"));
        bool onOk = text(lu.status).find(F(S_LIC_ON_OK, L"2026-12-15")) != std::wstring::npos;
        showLicense(lu, licParse(L"licensed\t15\t15\t0\t0\tPro\t1001\t7\tnever\tABCDE\tx\t0\tpending\t\n"));
        bool onPend = text(lu.status).find(T(S_LIC_ON_PENDING)) != std::wstring::npos;
        showLicense(lu, licParse(L"duplicate\t0\t15\t0\t0\tPro\t1001\t7\tnever\tABCDE\tx\t0\tduplicate\t\n"));
        bool dup = text(lu.status) == T(S_LIC_ST_DUP);
        showLicense(lu, licParse(L"blocked\t0\t15\t0\t0\tPro\t1001\t7\tnever\tABCDE\tx\t0\tblocked\t\n"));
        check((std::wstring(L"0.7 F2 GUI: Activate screen shows online confirmed / not yet / duplicate / blocked - ") + L_).c_str(), onOk && onPend && dup && text(lu.status) == T(S_LIC_ST_BLOCKED) && isRtl(ld) == (lang == 1));
        DestroyWindow(ld);
    }
    {
        g_lic = licParse(L"blocked\t0\t15\t0\t0\tPro\t5\t1\tnever\tX\tx\t0\tblocked\t\n"); std::wstring t3 = titleText(); g_lic = LicInfo();
        check(L"0.7 F2 GUI: exit codes 88 (key on another PC) and 89 (key blocked) have plain words EN + AR; title says stopped",
              licCodeText(88) == T(S_LIC_ST_DUP) && licCodeText(89) == T(S_LIC_ST_BLOCKED) && *STRINGS[S_LIC_ST_DUP].ar && *STRINGS[S_LIC_ST_BLOCKED].ar && *STRINGS[S_UPD_INFO].ar &&
              t3.find(T(S_LIC_T_STOP)) != std::wstring::npos && t3.find(CREDIT) != std::wstring::npos);
        wchar_t want[32] = {0};
        if (skHookVar(L"SK_SELFTEST_UPDATE", want, 32)) {   // run by t07_online: the screen asks the real engine (local test server)
            DlgState st; UpdUi ui; HWND d = buildUpdatesDialog(st, ui); std::wstring o; runEngine(L"update check --tsv", o);
            UpdState u = updParse(o); showUpdates(ui, u, engineVersion(), autoUpdateOn());
            wchar_t b[200]; swprintf(b, 200, L"0.7 F2 GUI: Updates screen loads '%ls' from the engine (version %ls)", want, engineVersion().c_str());
            check(b, u.state == want && text(ui.status) == updStatusText(u) && engineVersion() == L"0.7" && IsWindowEnabled(GetDlgItem(d, 435)) == (u.state == L"available"));
            DestroyWindow(d);
        }
    }
    {   // sec fix 9: restore-system notice after SnapKitSetup /update, EN + AR, credit kept
        wchar_t np[MAX_PATH] = {0};
        if (skHookVar(L"SK_SELFTEST_IMGNOTE", np, MAX_PATH)) {   // run by tsec9_update_image: the real note setup wrote
            ImgNote n; bool rd = readImgNote(np, n);
            for (int lang = 0; lang < 2; ++lang) {
                setLanguage(lang); std::wstring t = imgNoteText(n);
                put(std::wstring(L"image notice (") + (lang ? L"AR" : L"EN") + L", state " + n.state + L", notice " + (n.notice ? L"1" : L"0") + L"): " + t);
                bool ok = rd && !t.empty() && t.find(CREDIT) != std::wstring::npos;
                if (n.state == L"updated") ok = ok && t.find(L"USB") != std::wstring::npos && t.find(lang ? L"SnapKit Restore" : L"Rescue USB") != std::wstring::npos;
                if (n.state == L"failed") ok = ok && (lang ? t.find(L"السابق") != std::wstring::npos : t.find(L"previous restore system is kept") != std::wstring::npos);
                check((std::wstring(L"sec fix 9: restore system notice in plain words - ") + (lang ? L"Arabic" : L"English")).c_str(), ok);
            }
        }
        check(L"sec fix 9: restore system notices have English + Arabic text with the credit",
              std::wstring(STRINGS[S_IMG_UPDATED].ar).find(L"USB") != std::wstring::npos && std::wstring(STRINGS[S_IMG_UPDATED].en).find(CREDIT) != std::wstring::npos &&
              std::wstring(STRINGS[S_IMG_FAILED].ar).find(L"Anis Ansari") != std::wstring::npos);
    }
    setLanguage(0);
    check(L"self-repair: notice EN + AR (virus, scan this PC) + About status line + button", std::wstring(STRINGS[S_PF_NOTICE].en) == skpf::NOTICE_EN && std::wstring(STRINGS[S_PF_NOTICE].ar) == skpf::NOTICE_AR &&
          pfStatusText(L"file\tsnapkit64.exe\tok\t\t\t\nsummary\tok\t\t2\n") == L"Program files: OK" &&
          pfStatusText(L"summary\tok\t2026-12-24 12:30\t2\n") == L"Program files: OK - repaired on 2026-12-24 12:30" &&
          pfStatusText(L"summary\tchanged\t\t0\n").find(L"CHANGED") != std::wstring::npos && std::wstring(STRINGS[S_PF_BTN].ar).size() > 5);
    { bool g = false; std::wstring n = pfRepairedNames(L"file\tSnapKit.exe\trepaired\tx\ta\tb\nfile\tuninstall.cmd\tok\t\t\t\n", g);
      check(L"self-repair: repaired file names + window app restart detected", n == L"SnapKit.exe" && g); }
    {   // New 4 real PC fix: the engine output of the real PC (2026-12-24 14:54) -> readable lines + ONE final message
        std::wstring real = L"file\tsnapkit32.exe\tok\t\t\t\nfile\tsnapkit64.exe\tunreadable\tcould not be read now (Windows error 225: Operation did not complete successfully because the file contains a virus or potentially unwanted software) - not a change\t\t\n"
                            L"file\tSnapKit.exe\tnosealed\tits content changed (SHA-256 6b4d56024979d6b6..., this build has a9bde8624e1afc57...); no sealed copy of SnapKit.exe was found (made by setup / update)\t9d80e75b\t\n"
                            L"file\tsnapshot-now.cmd\tok\t\t\t\nlock\tno\n" L"summary\tchanged\t2026-12-24 14:54\t2\n";
        std::wstring lg = pfLogText(real); PfResult r = pfResult(real, -1, L"snapkit32.exe"); std::wstring fin = pfFinalText(r);
        check(L"self-repair: log panel = one plain line per file + lock (no tabs, no raw engine text)", lg.find(L'\t') == std::wstring::npos && lg.find(L"snapkit32.exe: OK") != std::wstring::npos &&
              lg.find(L"snapkit64.exe: could not repair - blocked by your antivirus") != std::wstring::npos && lg.find(L"SnapKit.exe: could not repair - setup saved no clean copy") != std::wstring::npos &&
              lg.find(L"Program folder locked: NO") != std::wstring::npos && lg.find(L"SHA-256") == std::wstring::npos);
        check(L"self-repair: real PC result -> one message: could not repair + antivirus line, never 'repaired' with it", r.kind == 2 && fin.find(L"could not repair: SnapKit.exe") != std::wstring::npos &&
              fin.find(L"snapkit64.exe - Your antivirus blocked this file because it may be infected. Scan the PC, then run SnapKitSetup.exe /update.") != std::wstring::npos &&
              fin.find(L"and repaired it") == std::wstring::npos && fin.find(L"Repaired:") == std::wstring::npos && fin.find(L"snapkit32.exe") == std::wstring::npos);
        PfResult av = pfResult(L"file\tsnapkit64.exe\tblocked\tx\t\t\nfile\tsnapkit32.exe\trepaired\tx\ta\tb\n", 0, L"snapkit64.exe");
        check(L"self-repair: antivirus block (Windows error 225) has its own plain message", av.kind == 3 && pfFinalText(av) == std::wstring(L"snapkit64.exe - ") + skpf::AV_EN);
        PfResult rp = pfResult(L"file\tsnapkit64.exe\tok\t\t\t\nfile\tuninstall.cmd\trepaired\tx\ta\tb\nlock\tyes\tlocked again\n", 1, L"snapkit64.exe");
        check(L"self-repair: repaired only -> notice + names, no failure text", rp.kind == 1 && pfFinalText(rp).find(skpf::NOTICE_EN) == 0 && pfFinalText(rp).find(L"uninstall.cmd, snapkit64.exe") != std::wstring::npos && pfFinalText(rp).find(L"could not") == std::wstring::npos);
        setLanguage(1);
        std::wstring arFin = pfFinalText(r), arLog = pfLogText(real);
        setLanguage(0);
        check(L"self-repair: Arabic final message + log lines", arFin.find(skpf::AV_AR) != std::wstring::npos && arFin.find(L"لم يتمكن SnapKit من إصلاح") != std::wstring::npos && arLog.find(L"مجلد البرنامج مقفل: لا") != std::wstring::npos);
        uint8_t id[16]; check(L"self-repair: this window app carries its build id (decides the build, not its own file)", pfGuiBuildId(id));
    }
    check(L"0.5b: About names zstd licence", std::wstring(STRINGS[S_ABOUT_TEXT].en).find(L"zstd") != std::wstring::npos && std::wstring(STRINGS[S_ABOUT_TEXT].ar).find(L"zstd") != std::wstring::npos);
    wchar_t buf[64]; swprintf(buf, 64, L"%d failure(s)", fails); put(buf);
    if (lf != INVALID_HANDLE_VALUE) CloseHandle(lf);
    return fails ? 1 : 0;
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, LPWSTR, int show) {
    trace(std::wstring(L"start: ") + GetCommandLineW());
    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring selfLog, storeRegWhere, storeRegLog, pfTestLog; int lang = -1;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--selftest") { g_selftest = true; if (i + 1 < argc && argv[i + 1][0] != L'-') selfLog = argv[++i]; }
        else if (a == L"--test-store-register" && i + 1 < argc) { storeRegWhere = argv[++i]; g_selftest = true; }
        else if (a == L"--log" && i + 1 < argc) storeRegLog = argv[++i];
        else if (a == L"--lang" && i + 1 < argc) { std::wstring v = argv[++i]; lang = (v == L"ar") ? 1 : 0; }
        else if (a == L"--test-progfiles" && i + 1 < argc) { pfTestLog = argv[++i]; g_selftest = true; }   // self-repair: the start check without windows
    }
    if (lang < 0) {
        DWORD v = 0, sz = sizeof(v); HKEY k;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\SnapKit", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExW(k, L"Language", nullptr, nullptr, (BYTE*)&v, &sz) == ERROR_SUCCESS) lang = v ? 1 : 0;
            RegCloseKey(k);
        }
        if (lang < 0) lang = 0;
        if (g_selftest) lang = 0;
    }
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    NONCLIENTMETRICSW ncm{}; ncm.cbSize = sizeof(ncm);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
    g_font = CreateFontIndirectW(&ncm.lfMessageFont);
    g_mono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, FIXED_PITCH, L"Consolas");
    WNDCLASSEXW wc{sizeof(wc)}; wc.lpfnWndProc = MainProc; wc.hInstance = hi; wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.lpszClassName = APP_CLASS; wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassExW(&wc);
    WNDCLASSEXW dc{sizeof(dc)}; dc.lpfnWndProc = DlgProc; dc.hInstance = hi; dc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    dc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); dc.lpszClassName = DLG_CLASS;
    RegisterClassExW(&dc);
    g_lang = lang;
    g_main = CreateWindowExW(rtlEx(), APP_CLASS, T(S_TITLE), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 900, 620, nullptr, nullptr, hi, nullptr);
    if (!g_main) { trace(L"CreateWindowEx failed " + std::to_wstring(GetLastError())); return 2; }
    trace(L"main window created");
    buildControls();
    trace(L"controls built");
    if (!pfTestLog.empty()) {   // self-repair test hook: what the window app does at start (repair the engine, engine repairs the rest)
        std::wstring t = pfGuiStart(g_main, true);
        g_lang = 1; t += L"AR: " + std::wstring(T(S_PF_NOTICE)) + L"\r\n"; g_lang = 0; t += L"EN: " + std::wstring(T(S_PF_NOTICE)) + L"\r\n";
        HANDLE lf = CreateFileW(pfTestLog.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (lf != INVALID_HANDLE_VALUE) { std::string u = "\xEF\xBB\xBF" + toUtf8(t); DWORD wr; WriteFile(lf, u.data(), (DWORD)u.size(), &wr, nullptr); CloseHandle(lf); }
        DestroyWindow(g_main);
        return 0;
    }
    if (g_selftest && storeRegWhere.empty()) {
        if (selfLog.empty()) { wchar_t t[MAX_PATH]; GetTempPathW(MAX_PATH, t); selfLog = std::wstring(t) + L"snapkit-gui-selftest.txt"; }
        trace(L"selftest log: " + selfLog);
        int rc = selftest(selfLog);
        trace(L"selftest rc=" + std::to_wstring(rc));
        DestroyWindow(g_main);
        return rc;
    }
    // sec fix 10 test hook: SnapKit.exe --test-store-register <X:|folder> [--log f] runs the same engine call as the
    // "Trust this backup drive" button (password from SK_PASSWORD when one is set), writes the EN + AR message, exits rc.
    if (!storeRegWhere.empty()) {
        std::wstring o; EnvList env;
        int rc = runStoreRegister(storeRegWhere, env, o);
        std::wstring t = L"rc=" + std::to_wstring(rc) + L"\r\nengine: " + o + L"\r\n";
        g_lang = 0; t += L"EN: " + storeRegText(rc, storeRegWhere) + L"\r\n";
        g_lang = 1; t += L"AR: " + storeRegText(rc, storeRegWhere) + L"\r\n";
        t += std::wstring(L"button EN: ") + STRINGS[S_TRUST_STORE].en + L"\r\nbutton AR: " + STRINGS[S_TRUST_STORE].ar + L"\r\n";
        if (!storeRegLog.empty()) {
            HANDLE lf = CreateFileW(storeRegLog.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
            if (lf != INVALID_HANDLE_VALUE) { std::string u = "\xEF\xBB\xBF" + toUtf8(t); DWORD wr; WriteFile(lf, u.data(), (DWORD)u.size(), &wr, nullptr); CloseHandle(lf); }
        }
        DestroyWindow(g_main);
        return rc;
    }
    ShowWindow(g_main, show);
    UpdateWindow(g_main);
    PostMessageW(g_main, WM_APP_START, 0, 0);
    MSG mm;
    while (GetMessageW(&mm, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_main, &mm)) { TranslateMessage(&mm); DispatchMessageW(&mm); }
    }
    return 0;
}
