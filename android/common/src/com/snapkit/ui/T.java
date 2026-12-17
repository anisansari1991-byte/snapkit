// English + Arabic texts of both apps (no other languages). Developed by Anis Ansari (anis.ansari1991@gmail.com).
package com.snapkit.ui;

import java.util.HashMap;

public final class T {
    private T() {}
    private static final HashMap<String, String[]> M = new HashMap<String, String[]>();
    public static boolean ar;
    private static void p(String k, String en, String arabic) { M.put(k, new String[] {en, arabic}); }
    public static String t(String k) { String[] v = M.get(k); return v == null ? k : v[ar ? 1 : 0]; }
    public static String f(String k, Object... a) { return String.format(java.util.Locale.ROOT, t(k), a); }
    public static boolean has(String k) { return M.containsKey(k); }
    static {
        p("app_master", "SnapKit Master", "سناب كيت - الأداة الرئيسية");
        p("app_keygen", "SnapKit Key Maker", "سناب كيت - صانع المفاتيح");
        p("credit", "Developed by Anis Ansari\nanis.ansari1991@gmail.com", "تطوير: أنيس أنصاري\nanis.ansari1991@gmail.com");
        p("lang", "العربية", "English");
        p("test_build", "TEST BUILD - not for real use", "نسخة تجريبية - ليست للاستخدام الفعلي");
        p("create_pin_title", "Choose a PIN (6 to 12 digits). It opens this app.", "اختر رمز PIN (من 6 إلى 12 رقمًا). يُستخدم لفتح هذا التطبيق.");
        p("pin", "PIN", "رمز PIN");
        p("pin_again", "PIN again", "أعد إدخال رمز PIN");
        p("pin_mismatch", "The two PINs are not the same.", "رمزا PIN غير متطابقين.");
        p("pin_rule", "The PIN must be 6 to 12 digits.", "يجب أن يتكون رمز PIN من 6 إلى 12 رقمًا.");
        p("save", "Save", "حفظ");
        p("unlock_title", "Enter your PIN", "أدخل رمز PIN");
        p("unlock", "Unlock", "فتح");
        p("wrong_pin", "Wrong PIN.", "رمز PIN غير صحيح.");
        p("wait_s", "Too many wrong PINs. Wait %d seconds.", "محاولات خاطئة كثيرة. انتظر %d ثانية.");
        p("working", "Please wait...", "يرجى الانتظار...");
        p("copy", "Copy", "نسخ");
        p("share", "Share", "مشاركة");
        p("paste", "Paste", "لصق");
        p("back", "Back", "رجوع");
        p("lock", "Lock", "قفل");
        p("copied", "Copied.", "تم النسخ.");
        p("change_pin", "Change PIN", "تغيير رمز PIN");
        p("old_pin", "Current PIN", "رمز PIN الحالي");
        p("new_pin", "New PIN", "رمز PIN الجديد");
        p("pin_changed", "PIN changed.", "تم تغيير رمز PIN.");
        p("make_key", "Make a licence key", "إنشاء مفتاح ترخيص");
        p("req_label", "Customer's request code (SnapKit > Activate...)", "رمز الطلب الخاص بالعميل (SnapKit > تفعيل...)");
        p("edition", "Edition", "الإصدار");
        p("ed_home", "Home", "منزلي");
        p("ed_pro", "Pro", "احترافي");
        p("ed_business", "Business", "للشركات");
        p("expiry_label", "End date (optional, YYYY-MM-DD; empty = never ends)", "تاريخ الانتهاء (اختياري، YYYY-MM-DD؛ فارغ = بلا انتهاء)");
        p("make", "Make key", "إنشاء المفتاح");
        p("key_ready", "Licence key, serial %d. Send it to the customer; they paste it in SnapKit > Activate...", "مفتاح الترخيص، الرقم التسلسلي %d. أرسله إلى العميل ليلصقه في SnapKit > تفعيل...");
        p("key_reused", "This customer already has this key - it is shown again (no credit used).", "لدى هذا العميل هذا المفتاح بالفعل - يُعرض مرة أخرى (لم يُستخدم أي رصيد).");
        p("bad_request", "This is not a SnapKit request code.", "هذا ليس رمز طلب SnapKit.");
        p("typo_request", "The request code has a typo. Check it with the customer.", "يوجد خطأ في رمز الطلب. تحقق منه مع العميل.");
        p("bad_date", "The end date must look like 2027-12-31.", "يجب أن يكون تاريخ الانتهاء بالشكل 2027-12-31.");
        p("tampered", "The app's saved data was changed or is damaged. No keys can be made. Contact Anis Ansari.", "تم تغيير بيانات التطبيق المحفوظة أو أنها تالفة. لا يمكن إنشاء مفاتيح. تواصل مع أنيس أنصاري.");
        p("rollback", "An older copy of the app's data was put back. No keys can be made. Contact Anis Ansari.", "تمت استعادة نسخة أقدم من بيانات التطبيق. لا يمكن إنشاء مفاتيح. تواصل مع أنيس أنصاري.");
        p("error", "Error: ", "خطأ: ");
        p("weak_note", "This phone (Android 5) has no secure key store. Keep the phone and the PIN private.", "هذا الهاتف (أندرويد 5) لا يحتوي على مخزن مفاتيح آمن. حافظ على خصوصية الهاتف ورمز PIN.");
        p("repaired", "A damaged copy of the saved data was repaired.", "تم إصلاح نسخة تالفة من البيانات المحفوظة.");
        p("none_yet", "Nothing yet.", "لا يوجد شيء بعد.");
        p("bad_number", "Check the numbers.", "تحقق من الأرقام.");
        // master app
        p("master_setup_text", "Create your master key once. Then make a backup: without it, no keys or packs can be made after a phone change.", "أنشئ مفتاحك الرئيسي مرة واحدة. ثم أنشئ نسخة احتياطية: بدونها لا يمكن إنشاء مفاتيح أو حزم بعد تغيير الهاتف.");
        p("master_key", "Master key", "المفتاح الرئيسي");
        p("backup_why", "Make a backup now: without it, no keys or packs can be made after a phone change or a reinstall.", "أنشئ نسخة احتياطية الآن: بدونها لا يمكن إنشاء مفاتيح أو حزم بعد تغيير الهاتف أو إعادة التثبيت.");
        p("create_master", "Create a new master key", "إنشاء مفتاح رئيسي جديد");
        p("restore_master", "Restore from a backup", "الاستعادة من نسخة احتياطية");
        p("import_master", "Import a key file (sklicense)", "استيراد ملف مفتاح (sklicense)");
        p("backup_text_label", "Backup text (SKMBAK1-...)", "نص النسخة الاحتياطية (SKMBAK1-...)");
        p("key_file_label", "Key file text (SKLIC-P256-PRIVATE-V1 ...)", "نص ملف المفتاح (SKLIC-P256-PRIVATE-V1 ...)");
        p("backup_pw", "Backup password (10 or more characters)", "كلمة مرور النسخة الاحتياطية (10 أحرف أو أكثر)");
        p("backup_pw_again", "Backup password again", "أعد إدخال كلمة مرور النسخة الاحتياطية");
        p("pw_mismatch", "The passwords are not the same.", "كلمتا المرور غير متطابقتين.");
        p("pw_short", "The backup password needs 10 or more characters.", "تحتاج كلمة مرور النسخة الاحتياطية إلى 10 أحرف أو أكثر.");
        p("wrong_backup_pw", "Wrong backup password.", "كلمة مرور النسخة الاحتياطية غير صحيحة.");
        p("bad_backup", "This is not a SnapKit master backup or key file.", "هذه ليست نسخة احتياطية أو ملف مفتاح رئيسي لـ SnapKit.");
        p("ok", "OK", "موافق");
        p("master_status", "Master key %s...\nCredit packs signed: %d\nOwn keys made: %d", "المفتاح الرئيسي %s...\nحزم الرصيد الموقعة: %d\nالمفاتيح الخاصة المنشأة: %d");
        p("make_pack", "Make a credit pack for a distributor", "إنشاء حزمة رصيد لموزع");
        p("packs_list", "Credit packs signed", "حزم الرصيد الموقعة");
        p("keys_list", "Keys made", "المفاتيح المنشأة");
        p("show_pub", "Master public key", "المفتاح العام الرئيسي");
        p("pub_text", "Put this in SK_LICENSE_PUBKEY when building the SnapKit release and the Key Maker app. It is public: safe to share.", "ضع هذا في SK_LICENSE_PUBKEY عند بناء إصدار SnapKit وتطبيق صانع المفاتيح. هذا مفتاح عام: مشاركته آمنة.");
        p("backup", "Back up the master key", "نسخ المفتاح الرئيسي احتياطيًا");
        p("make_backup", "Make backup", "إنشاء نسخة احتياطية");
        p("backup_ready", "Backup text below. Keep it offline (paper or USB) and keep the password somewhere else. Anyone with both can make keys.", "نص النسخة الاحتياطية أدناه. احتفظ به دون اتصال (ورق أو USB) واحفظ كلمة المرور في مكان آخر. من يملك الاثنين يستطيع إنشاء المفاتيح.");
        p("preq_label", "Distributor's request code (SKPREQ1-...)", "رمز طلب الموزع (SKPREQ1-...)");
        p("dist_no", "Distributor number (2 or more)", "رقم الموزع (2 أو أكثر)");
        p("quota", "Number of keys (credits)", "عدد المفاتيح (الرصيد)");
        p("first_serial", "First serial", "أول رقم تسلسلي");
        p("sign_pack", "Sign credit pack", "توقيع حزمة الرصيد");
        p("pack_ready", "Credit pack for distributor %d: %d keys, serials %d-%d. Send it to the distributor; they add it in SnapKit Key Maker.", "حزمة رصيد للموزع %d: %d مفتاح، الأرقام التسلسلية %d-%d. أرسلها إلى الموزع ليضيفها في صانع المفاتيح.");
        p("bad_preq", "This is not a distributor request code (SKPREQ1-...), or it has a typo.", "هذا ليس رمز طلب موزع (SKPREQ1-...)، أو يحتوي على خطأ.");
        p("overlap", "These serials already belong to another credit pack. Use the suggested first serial.", "هذه الأرقام التسلسلية تخص حزمة رصيد أخرى. استخدم أول رقم تسلسلي مقترح.");
        // key maker app
        p("dist_status", "Credits left: %d of %d", "الرصيد المتبقي: %d من %d");
        p("dist_number", "Distributor number: %d", "رقم الموزع: %d");
        p("no_pack", "No credits yet. Tap \"Get credits\" and send the code to Anis Ansari.", "لا يوجد رصيد بعد. اضغط \"طلب رصيد\" وأرسل الرمز إلى أنيس أنصاري.");
        p("get_credits", "Get credits (code for Anis)", "طلب رصيد (رمز لأنيس)");
        p("get_credits_text", "Send this code to Anis Ansari. He sends back a credit pack (SKPACK1-...) that works only on this phone.", "أرسل هذا الرمز إلى أنيس أنصاري. سيرسل لك حزمة رصيد (SKPACK1-...) تعمل على هذا الهاتف فقط.");
        p("import_pack", "Add a credit pack", "إضافة حزمة رصيد");
        p("pack_label", "Credit pack (SKPACK1-...)", "حزمة الرصيد (SKPACK1-...)");
        p("add", "Add", "إضافة");
        p("pack_added", "Added %d keys (serials %d-%d).", "تمت إضافة %d مفتاح (الأرقام التسلسلية %d-%d).");
        p("pack_refused", "Credit pack refused: ", "تم رفض حزمة الرصيد: ");
        p("pr_sig", "it is not signed by Anis Ansari.", "غير موقعة من أنيس أنصاري.");
        p("pr_device", "it is for another phone.", "إنها لهاتف آخر.");
        p("pr_already", "it was already added.", "تمت إضافتها من قبل.");
        p("pr_notreq", "this phone did not ask for it. Get credits again.", "هذا الهاتف لم يطلبها. اطلب رصيدًا مرة أخرى.");
        p("pr_range", "its serial range is wrong.", "نطاق الأرقام التسلسلية غير صحيح.");
        p("bad_pack", "This is not a SnapKit credit pack (SKPACK1-...).", "هذه ليست حزمة رصيد SnapKit (SKPACK1-...).");
        p("no_credits", "No credits left. Get a new credit pack from Anis Ansari.", "لا يوجد رصيد متبقٍ. احصل على حزمة رصيد جديدة من أنيس أنصاري.");
        p("credits_after", "Credits left: %d", "الرصيد المتبقي: %d");
    }
}
