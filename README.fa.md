<div dir="rtl">

<div align="center">

# ProbeForge

**اسکنر ماژولار و دقیق شبکه و آی‌پی تمیز (IPv4 و IPv6) ساخته‌شده با Rust، Tauri v2 و React.**

[English](README.md) · **فارسی**

</div>

---

## معرفی

**ProbeForge** به‌جای اتکا به پینگ ساده ICMP یا باز بودن پورت TCP، آی‌پی‌ها را از یک **خط لوله چندمرحله‌ای دقیق** عبور می‌دهد: هندشیک واقعی TLS/SNI، بررسی پایداری و Jitter روی `/cdn-cgi/trace` همراه با تشخیص و فیلتر دیتاسنتر (`colo`)، میکروتست دوطرفه دانلود و آپلود، بررسی واقعی WebSocket Upgrade (`HTTP 101`) و در صورت نیاز **تأیید زنده با هسته [`patterniha/Xray-core`](https://github.com/patterniha/Xray-core)**.

ساختار برنامه به‌صورت **پلاگین‌محور (`Plugin SDK`)** طراحی شده است تا اسکنرهای جدید (مثل WARP، DNS یا سایر شبکه/CDNها) بدون نیاز به تغییر هسته یا UI اضافه شوند.

---

## قابلیت‌های کلیدی

- **خط لوله چندمرحله‌ای دقیق (Config-less & Real-Core)**
  - تست اتصال TCP L4 (بدون نیاز به ICMP)
  - بررسی واقعی TLS / SNI / ALPN با `rustls` خالص
  - اندازه‌گیری `p50`، `p95`، Jitter، نرخ ریزش و فیلتر دیتاسنترهای مجاز/مسدود (`Allow` / `Block PoPs`)
  - تست هم‌زمان **دانلود و آپلود** برای شناسایی آی‌پی‌های دارای محدودیت یا آپلود صفر
  - تست واقعی هندشیک WebSocket (`101 Switching Protocols`) بدون نیاز به کانفیگ سرور
- **تست زنده و موازی با `patterniha/Xray-core` (Streaming Pool)**
  - اجرای یک Worker استخرشده Xray **هم‌زمان** با مراحل ۱ تا ۳ و نمایش لحظه‌ای نتایج `Core: OK` / `Fail` و نوار پیشرفت `Xray Pool`
  - پشتیبانی کامل از فرمت مسطح **`Xray-core v26.x`** برای `VLESS`، `VMess` و `Trojan`، ترنسپورت‌های `ws`، `httpupgrade`، `grpc`، `xhttp`/`splithttp`، `tcp` و پارامترهای `finalmask` (`fm`، `merge`، `oob`)، `cipherSuites`، `fp` و `dialMode`
  - **ویرایشگر دوحالته Outbound:** تبدیل `URI → JSON`، ویرایش آزاد **Raw Outbound JSON** (با حفظ کامل `decoy` و فیلدهای سفارشی) و تست بومی با `xray run -test`
  - **دانلود تک‌کلیکی هسته** همراه با بررسی خودکار SHA-256
- **حالت‌های پیشرفته اسکن**
  - **Whitelist Hunt:** پوشش ۱ آی‌پی از هر `/24` و پیشوندهای فعال IPv6 `/48`، توسعه خودکار همسایه‌های `/24` هنگام یافتن آی‌پی زنده، توقف پس از `N` نتیجه موفق و حفظ آی‌پی‌های `L4 Only` در نبود SNI
  - **Continuous Scan:** اسکن مداوم و نامحدود تا توقف دستی با جلوگیری از تکرار آی‌پی‌ها و سقف ایمن حافظه
- **رابط کاربری مدرن و دو‌زبانه**
  - پشتیبانی کامل **انگلیسی (`LTR`)** و **فارسی (`RTL`)** با **۶ تم متنوع** (*Linear Dark*, *Midnight Blue*, *Obsidian Emerald*, *Nord Frost*, *Crisp Light*, *Warm Paper*)
  - تاریخچه اسکن‌ها در SQLite، فیلترهای سریع `All` / `Core OK` / `L4` / `PoP`، خروجی `TXT`، `CSV`، `JSON` و لینک آماده `vless://` / `vmess://` / `trojan://`، و بررسی غیرمزاحم آپدیت از گیت‌هاب

---

## شروع سریع

### نسخه دسکتاپ
آخرین فایل نصبی (`-setup.exe`، `.AppImage`، `.deb`، `.dmg`) یا نسخه **Portable ویندوز** را از بخش [**Releases**](https://github.com/NetForgeDev/ProbeForge/releases) دانلود کنید.

### بیلد از سورس
پیش‌نیازها: **Rust** (stable)، **Node.js 20+** و پیش‌نیازهای Tauri v2.

```bash
cd ui && npm install && npm run build && cd ..
cargo run -p nf-desktop --release
```

### استفاده از CLI
```bash
cargo run -p nf-cli -- scan --ip-version dual --max-candidates 200 --top 20
cargo run -p nf-cli -- update-core
```

---

## لایسنس

- **ProbeForge** تحت لایسنس **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** منتشر می‌شود — فایل [`LICENSE`](LICENSE) را ببینید.

</div>