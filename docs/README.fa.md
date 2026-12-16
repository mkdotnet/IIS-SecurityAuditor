# راهنمای فارسی IIS Security Auditor

**[English README](../README.md) | [راهنمای فارسی](README.fa.md)**

ابزار PowerShell برای ممیزی متمرکز وصله‌های Windows، نسخه واقعی .NET Framework، تنظیمات IIS و ASP.NET و بررسی اولیه آثار احتمالی نفوذ.

نسخه ۲٫۵ پیش‌نمایش است. هیچ آپدیتی نصب نمی‌کند و سرورها را ری‌استارت نمی‌کند. اسکن آنلاین Windows Update ممکن است کش و اطلاعات سرویس به‌روزرسانی را تازه کند.

## اجرای سریع (Quick Start)

از Windows PowerShell 5.1 نسخه ۶۴ بیتی استفاده کنید. فقط یکی از دو روش الف یا ب را انتخاب کنید و سپس به مرحله دوم بروید. نصب Git الزامی نیست.

### مرحله اول — دریافت اسکریپت

#### روش الف — دانلود مستقیم (بدون Git)

[دانلود مستقیم فایل Audit-IISSecurity.ps1](https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/main/Audit-IISSecurity.ps1) · [دانلود کل پروژه به‌صورت ZIP](https://github.com/mkdotnet/IIS-SecurityAuditor/archive/refs/heads/main.zip)

فایل را در پوشه کاری ذخیره کنید یا با PowerShell مستقیماً دانلود کنید:

```powershell
Invoke-WebRequest -UseBasicParsing `
    -Uri 'https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/main/Audit-IISSecurity.ps1' `
    -OutFile '.\Audit-IISSecurity.ps1'
```

#### روش ب — دریافت با Git

```powershell
git clone https://github.com/mkdotnet/IIS-SecurityAuditor.git
cd IIS-SecurityAuditor
```

### مرحله دوم — اجرای اسکریپت (مشترک برای هر دو روش)

ابتدا سورس را بررسی کنید و پس از اطمینان از قابل اعتماد بودن آن، PowerShell را با دسترسی Administrator در پوشه اسکریپت اجرا کنید.

```powershell
Unblock-File .\Audit-IISSecurity.ps1

# Local server (domain or workgroup)
.\Audit-IISSecurity.ps1 -Local -FastOnly -OpenReport

# All domain servers
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -ThrottleLimit 16 -OpenReport
```

برای اسکن کامل از منبع تنظیم‌شده Windows Update یا WSUS، پارامتر FastOnly را حذف کنید. برای بررسی محدود آثار نفوذ از ThreatHunt استفاده کنید؛ ابتدا روی تعداد کمی سرور آزمایش کنید.

لینک‌های دانلود به آخرین نسخه شاخه main اشاره می‌کنند، نه یک Release ثابت. برای به‌روزرسانی، فایل را دوباره دانلود کنید یا در نسخه Git از `git pull --ff-only` استفاده کنید. تغییرات را قبل از اجرا بررسی کنید. اگر سرور به GitHub دسترسی ندارد، فایل را روی سیستم مدیریتی مجاز دانلود و به سرور منتقل کنید.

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
| WindowsPatchInstalledAt / DotNetPatchInstalledAt | زمان محلی سرور تا دقیقه، یا فقط تاریخ در صورت وجود فقط QFE |
| InstallEvidenceSource | منبع شواهد نصب |
| DotNetParentKB / DotNetComponentKB | KB مادر و بسته اختصاصی |

اگر WUA از راه دور در دسترس نباشد و شاخص‌های دیگر منفی باشند، نتیجه عمومی NO_INDICATORS_FOUND همراه با پوشش PARTIAL است؛ ستون PendingReboot خالی می‌ماند، نه False.

برای بررسی اختیاری WUA Reboot Flag روی یک سرور مجاز:

```powershell
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test -FastOnly -LocalWuaCollector -OpenReport
```

این گزینه روی سرور مقصد یک Scheduled Task موقت با حساب SYSTEM ایجاد می‌کند، فقط Reboot Flag را می‌خواند و برای حذف Task تلاش می‌کند. در صورت قطع ناگهانی اسکن، Task باقیمانده را بررسی کنید. در حالت پیش‌فرض هیچ Taskی ایجاد نمی‌شود. این قابلیت جایگزین اسکن کامل Windows Update نیست.

برای به‌روزرسانی نسخه Git از `git pull --ff-only` استفاده کنید؛ اگر فایل را مستقیم دانلود کرده‌اید، دوباره از لینک دانلود دریافت و بررسی کنید. ابتدا روی یک یا دو سرور آزمایش کنید.

## داشبورد نسخه 2.4.1

- زمان‌ها در منطقه زمانی Windows هر سرور، به شکل YYYY-MM-DD HH:mm نمایش داده می‌شوند. اگر فقط تاریخ نصب معلوم باشد ساعت فرضی اضافه نمی‌شود. زمان UTC دقیق در ستون‌های اختیاری و JSON حفظ می‌شود. دامین AD منطقه زمانی واحد ذاتی ندارد.
- در ابتدا ۱۳ ستون ضروری نمایش داده می‌شوند. با Choose columns ستون‌های دیگر را انتخاب کنید؛ Essential columns حالت اولیه را برمی‌گرداند.
- روی عنوان ستون برای مرتب‌سازی و روی کارت وضعیت یا فیلتر برای محدود کردن سرورها کلیک کنید.
- علامت ? کنار عنوان ستون و وضعیت، معنی و اقدام پیشنهادی را نمایش می‌دهد. دکمه Help: فارسی در نوار ابزار یا پنجره راهنما، شرح و اقدام پیشنهادی را فارسی و راست‌چین می‌کند؛ عنوان‌ها و کد وضعیت‌ها انگلیسی می‌مانند. دکمه Help: English زبان شرح را برمی‌گرداند. هر دو زبان آفلاین هستند. در نسخه 2.4.1 تمام متن‌های راهنمای فارسی از نو نوشته شده‌اند تا معنی هر وضعیت و اقدام لازم برای مدیر شبکه روشن باشد. عبارت‌ها و کدهای فنی که باید در گزارش یا PowerShell پیدا شوند، به انگلیسی باقی مانده‌اند.
- ستون IPv4 address در نمایش اولیه قرار دارد. آدرس‌های کارت شبکه خود سرور (به‌جز Loopback و آدرس نامشخص) جمع‌آوری می‌شوند؛ چند IP ممکن است طبیعی باشد. IPv6 address و IP inventory اختیاری هستند. آدرس‌های IP در CSV و JSON نیز ثبت می‌شوند؛ برای سرور ناموفق IP از DNS حدس زده نمی‌شود.
- Download full JSON تمام اطلاعات و جزئیات همه سرورها را ذخیره می‌کند. Download filtered JSON رکوردهای کامل خلاصه سرورهای فیلترشده را ذخیره می‌کند؛ ستون مخفی به معنی حذف اطلاعات نیست.
- اگر WUA از راه دور خطا بدهد و جمع‌آورنده محلی موفق شود، خطای اولیه دیگر در Notes هشدار تکراری ایجاد نمی‌کند. ستون WuaDirectStatus تلاش اولیه و WuaRebootStatus نتیجه نهایی را نشان می‌دهد.
- گزارش HTML کاملاً آفلاین است و اطلاعات تفصیلی را در خود دارد. آن را محرمانه نگه دارید.

## اجرای مستقل روی یک سرور خارج از دامین (Workgroup)

فایل Audit-IISSecurity.ps1 را روی سرور مقصد کپی و سورس آن را بررسی کنید. Windows PowerShell 5.1 نسخه ۶۴ بیتی را با Run as Administrator در پوشه اسکریپت باز کنید. اجرای محلی به عضویت دامین، Active Directory، RSAT، Kerberos، WinRM یا نصب Git وابسته نیست.

```powershell
# بررسی سریع
.\Audit-IISSecurity.ps1 -Local -FastOnly -OpenReport

# بررسی کامل همراه با جست‌وجوی آپدیت‌ها
.\Audit-IISSecurity.ps1 -Local -OpenReport

# بررسی کامل همراه با بررسی اولیه آثار نفوذ در ۳۰ روز گذشته
.\Audit-IISSecurity.ps1 -Local -ThreatHunt -HuntDays 30 -OpenReport
```

فقط همان سرور بررسی می‌شود. در حالت Local، محدودیت COM ناشی از WinRM وجود ندارد؛ البته سایر خطاهای محلی WUA ممکن است رخ دهند. نیازی به LocalWuaCollector و ایجاد Scheduled Task نیست. اسکن کامل آنلاین نیازمند دسترسی به منبع تنظیم‌شده Windows Update یا WSUS است. اگر سرور مرورگر ندارد (مثلاً Server Core)، پارامتر OpenReport را حذف کنید و گزارش را در سیستم مدیریتی مجاز باز کنید. گزارش HTML به‌صورت آفلاین کار می‌کند. فایل‌های گزارش محرمانه هستند. اسکریپت هیچ آپدیتی نصب نمی‌کند و سرور را ری‌استارت نمی‌کند.


## شناسایی تجهیزات شبکه (نسخه 2.5)

با گزینه NetworkDiscovery می‌توانید تجهیزات Windows، Linux و سایر دستگاه‌هایی را که در فهرست ممیزی یا AD پیدا نشده‌اند، شناسایی کنید. این بخش جدا از ممیزی امنیتی است و برای ورود به دستگاه‌های ناشناس تلاش نمی‌کند.

```powershell
# Authorized network ranges (replace examples)
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24','10.20.2.0/24' -OpenReport

# Local server and its authorized network
.\Audit-IISSecurity.ps1 -Local -FastOnly -NetworkDiscovery -DiscoveryCidr '192.168.10.0/24' -OpenReport
```

در صورت نصب Nmap، ابتدا از آن استفاده می‌شود. در غیر این صورت ابزار از ICMP، پاسخ‌های TCP، جدول همسایگی شبکه و روش‌های پیدا کردن نام استفاده می‌کند. در صورت داشتن مجوز و ماژول Windows DHCP، با DiscoveryDhcpServer می‌توان اطلاعات اجاره IP را نیز خواند. اطلاعات صادرشده از MikroTik، Linux یا vCenter را می‌توان از طریق DiscoveryInventoryCsv وارد کرد؛ اتصال مستقیم به API این سامانه‌ها در این نسخه پیاده نشده است.

اگر DiscoveryCidr مشخص نشود، زیرشبکه‌های خصوصی تنظیم‌شده روی کارت‌های شبکه سیستم مدیریتی به‌صورت خودکار انتخاب می‌شوند؛ کارت‌های مجازی یا VPN هم ممکن است در این محدوده باشند. تنها در صورتی از حالت خودکار استفاده کنید که مجوز بررسی همه این شبکه‌ها را داشته باشید. مسیرهای Routed و VLANهای دیگر را صریحاً تعیین کنید. سقف پیش‌فرض ۴۰۹۶ آدرس و محدودیت زمان و هم‌زمانی قابل تنظیم است.

نتیجه در بخش جداگانه Network discovery گزارش HTML و فایل‌های NetworkDiscovery.csv و NetworkDiscovery.json قرار می‌گیرد. فیلتر No AD match فقط دستگاه‌هایی را نشان می‌دهد که نام پیدا شده آن‌ها در فهرست AD خوانده‌شده تطبیق نداشته است. دستگاهی که نامش پیدا نشده یا AD قابل دسترس نیست، وضعیت جداگانه دارد. فیلتر No IP-matched audit result دستگاه‌هایی را نشان می‌دهد که نتیجه قابل اتکای مرتبط با IP آن‌ها در گزارش ممیزی پیدا نشده است. نبود نام در AD به معنی Workgroup بودن نیست؛ پاسخ ندادن به Ping نیز خاموش بودن را ثابت نمی‌کند.

برای ستون‌ها و وضعیت‌های اصلی این بخش نیز با علامت سؤال می‌توان توضیح فارسی یا انگلیسی را خواند. نام دستگاه، منبع نام، میزان اطمینان، نام کامل، MAC، وضعیت مشاهده، وضعیت تطبیق با AD و ممیزی در گزارش آمده‌اند؛ اطلاعاتی که قابل تأیید نیستند خالی یا UNKNOWN باقی می‌مانند. کشف فعال در این نسخه فقط IPv4 است.

[راهنمای تفصیلی روش‌های شناسایی، پارامترها و محدودیت‌ها](NETWORK-DISCOVERY.md)
