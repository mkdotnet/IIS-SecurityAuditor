# راهنمای فارسی IIS Security Auditor

ابزار PowerShell برای ممیزی متمرکز وصله‌های Windows، نسخه واقعی .NET Framework، تنظیمات IIS و ASP.NET و بررسی اولیه آثار احتمالی نفوذ.

نسخه ۲٫۱ پیش‌نمایش است. هیچ آپدیتی نصب نمی‌کند و سرورها را ری‌استارت نمی‌کند. اسکن آنلاین Windows Update ممکن است کش و اطلاعات سرویس به‌روزرسانی را تازه کند.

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
