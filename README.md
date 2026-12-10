# SiteWatchman Pro

![WordPress Plugin Version](https://img.shields.io/badge/Version-2.0.0-blue)
![PHP Version](https://img.shields.io/badge/PHP-8.0%2B-777BB4)
![License](https://img.shields.io/badge/License-GPLv2-green)

**SiteWatchman Pro** is a lightweight, zero-bloat system administration, security telemetry, and traffic control suite engineered for WordPress administrators who require direct, low-level oversight of their environment.

⚙️ **[Developer API Reference](https://adminkov.bcr.by/doc/swm7_doc/index.html)** | 📦 **[WordPress.org Plugin Page](https://wordpress.org/plugins/sitewatchman/)** | 🌐 **[Author Portal](https://adminkov.bcr.by/)**

---
## Screenshots

![SiteWatchman Pro Banner](images/banner.png)

---

## Architecture & Engineering Highlights

* **Token-Level File Validation (`token_get_all`):** Key system file edits (`index.php`, `robots.txt`, `.htaccess`, `wp-config.php`) are passed through PHP's native Zend lexical scanner (`token_get_all()`) and linted for syntax anomalies before saving—eliminating the risk of broken code or White Screen of Death (WSOD).
* **Real-Time Traffic & Attack Telemetry:** Detailed logging of visitor actions, IP intelligence, and automated threat detection without external tracking scripts.
* **Granular `wp-cron` Oversight:** Direct inspection, manual execution, and management of scheduled WordPress cron tasks right from the admin panel.
* **Geolocation & Blacklist Enforcement:** Multi-provider IP geolocation lookup (IP-API, IPinfo, IpApi, Geobytes) paired with local access control and traffic statistics (tables and visual graphs).
* **Built-in secure console:** For executing PHP and WordPress commands.
* **Clean, Dependency-Free Core (`sitewatchman\swm7`):** Written in pure PHP 8.0+ without third-party Composer dependency chains.

## Quick Start

1. Download from [Support](https://adminkov.bcr.by/support/) or clone this repository into your `/wp-content/plugins/sitewatchman-pro/` directory.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Access **Visitors** from your WordPress Admin Dashboard.

## Support & Author

* **Author:** Oleg Klenitsky ([https://:adminkov.bcr.by](https://:adminkov.bcr.by))
* **Support Portal** [https://adminkov.bcr.by/support/](https://adminkov.bcr.by/support/)
* **Contact:** `klenitskiy.oleg@mail.ru`
