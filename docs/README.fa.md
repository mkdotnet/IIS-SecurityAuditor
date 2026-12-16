# راهنمای فارسی IIS Security Auditor

ابزار PowerShell برای ممیزی متمرکز وصله‌های Windows، نسخه واقعی .NET Framework، تنظیمات IIS و ASP.NET و بررسی اولیه آثار احتمالی نفوذ.

نسخه ۲٫۲ پیش‌نمایش است. هیچ آپدیتی نصب نمی‌کند و سرورها را ری‌استارت نمی‌کند. اسکن آنلاین Windows Update ممکن است کش و اطلاعات سرویس به‌روزرسانی را تازه کند.

## اجرای سریع

روی سیستم مدیریتی عضو دامین، با Windows PowerShell 5.1 نسخه ۶۴ بیتی و دسترسی مجاز اجرا کنید. ابتدا سورس را بازبینی کنید.

```powershell
git clone https://github.com/mkdotnet/IIS-SecurityAuditor.git
cd IIS-SecurityAuditor
Unblock-File .\Audit-IISSecurity.ps1
.\Audit-IISSecurity.ps1 -Local -FastOnly -OpenReport
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -ThrottleLimit 16 -OpenReport
```

برای اسکن کامل از منبع تنظیم‌شده Windows Update یا WSUS، پارامتر FastOnly را حذف کنید. برای بررسی محدود آثار نفوذ از ThreatHunt استفاده کنید؛ ابتدا روی تعداد کمی سرور آزمایش کنید.

## تفسیر گزارش

- BASELINE_PASS_ONLY: معیارهای اختصاصی بررسی شده‌اند؛ اسکن آنلاین انجام نشده است.
- PASS_CONFIGURED_SOURCE: وصله‌های معیار تأیید شده‌اند و منبع تنظیم‌شده آپدیت امنیتی باقی‌مانده گزارش نکرده است.
- UPDATE_REQUIRED: نیازمند بررسی و نصب وصله.
- REBOOT_REVIEW: شواهد نیاز به راه‌اندازی مجدد یا بازبینی زمان نصب.
- REVIEW: نیازمند بررسی تکمیلی.
- REMOTE_FAILED / AUDIT_ERROR / SCAN_INCOMPLETE: بررسی ناموفق یا ناقص.
- INVESTIGATE: یافته نیازمند بررسی رخداد؛ سایر وضعیت‌ها نیز ممکن است یافته مهم داشته باشند.

گزارش Findings.csv را مستقل از وضعیت کلی مرور کنید. PASS به معنی عدم نفوذ نیست. برای سیستم‌عامل‌های ناشناخته، ممیزی عمومی ادامه می‌یابد اما معیار اختصاصی CVE ممکن است نامشخص بماند. نسخه واقعی Runtime با Target Framework متفاوت است.

فایل‌های گزارش محرمانه هستند؛ نام واقعی سرورها، مسیرها، کلیدها و گزارش‌های سازمان را در GitHub قرار ندهید. برای خطای WUA یا WinRM تنظیمات امنیتی را تضعیف نکنید؛ در صورت لزوم بررسی محلی انجام دهید.

[راهنمای عملیات](OPERATIONS.md) · [تفسیر گزارش‌ها](REPORTS.md) · [محدودیت‌ها و نگهداری معیارها](BASELINES.md)

## تغییرات نسخه 2.2

وضعیت نصب وصله، راه‌اندازی مجدد پس از نصب وصله و نیاز عمومی به Restart مستقل گزارش می‌شوند. خطای دسترسی WUA در WinRM به معنی نصب نبودن وصله یا عدم نیاز به Restart نیست.

| ستون | معنی |
|---|---|
| SecurityPatchRestartStatus | ترتیب زمانی نصب وصله‌های امنیتی و آخرین Boot |
| GeneralRebootStatus | وجود یا عدم مشاهده شاخص‌های عمومی Restart |
| WuaRebootStatus | وضعیت مستقل COM مربوط به WUA |
| RebootEvidenceCoverage | کامل یا ناقص بودن بررسی شاخص‌های عمومی |
| WorkerRestartStatus | بررسی زمان شروع Workerهای IIS نسبت به شواهد نصب |
| WindowsPatchInstalledAt / DotNetPatchInstalledAt | زمان نصب UTC یا تاریخ محلی در صورت وجود فقط QFE |
| InstallEvidenceSource | منبع شواهد نصب |
| DotNetParentKB / DotNetComponentKB | KB مادر و بسته اختصاصی |

اگر WUA از راه دور در دسترس نباشد و شاخص‌های دیگر منفی باشند، نتیجه عمومی NO_INDICATORS_FOUND همراه با پوشش PARTIAL است؛ ستون PendingReboot خالی می‌ماند، نه False.

برای بررسی اختیاری WUA Reboot Flag روی یک سرور مجاز:

```powershell
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test -FastOnly -LocalWuaCollector -OpenReport
```

این گزینه روی سرور مقصد یک Scheduled Task موقت با حساب SYSTEM ایجاد می‌کند، فقط Reboot Flag را می‌خواند و برای حذف Task تلاش می‌کند. در صورت قطع ناگهانی اسکن، Task باقیمانده را بررسی کنید. در حالت پیش‌فرض هیچ Taskی ایجاد نمی‌شود. این قابلیت جایگزین اسکن کامل Windows Update نیست.

برای به‌روزرسانی کد پروژه: `git pull --ff-only`. ابتدا روی یک یا دو سرور آزمایش کنید.
