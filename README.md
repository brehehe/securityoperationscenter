# IDTOTECH Security Operations Center (SOC) Bot

Bot Telegram **"Security Operations Center"** (terpisah dengan bot ID/token sendiri) untuk pemantauan keamanan multi-project, file, database, dan server secara **non-destruktif (Detection & Alert Only)** dengan penyimpanan riwayat di **PostgreSQL**.

## Fitur Utama (Fase 1 - MVP)
- **Log & Intrusion Watch:** Deteksi SSH Brute Force, Privilege Escalation (`sudo`/`su`), serta serangan pada Nginx (SQLi, XSS, Path Traversal, RCE, probe `.env`/`.git`).
- **File Integrity & WebShell:** Baseline SHA-256 pada file kritis (`/etc/nginx`, `/etc/ssh/sshd_config`, `/etc/crontab`, dll.), deteksi `APP_DEBUG=true` di Laravel, serta pemindaian pola *web shell* PHP.
- **Port Monitoring:** Deteksi port/service baru via `ss -tulnp`.
- **Dependency & Vulnerability Audit:** `composer audit`, `npm audit`, serta integrasi opsional `nuclei` dan `clamscan` (prioritas rendah `nice`).
- **PostgreSQL Persistence:** Seluruh server, website/project, event (dengan deduplikasi `fingerprint`), job scan, daily report, dan log notifikasi tersimpan di PostgreSQL.
- **Telegram Reporting:** Real-time alert untuk insiden `CRITICAL`/`HIGH`, Daily Security Report (07:00 WIB), serta tombol `Ack` / `Resolve`.

## Setup Cepat
1. Buat bot baru di `@BotFather` dengan nama **Security Operations Center** dan salin token-nya.
2. Buat database PostgreSQL khusus SOC (misal `soc_history`):
   ```bash
   sudo -u postgres createdb soc_history
   ```
3. Setup virtual environment dan `.env`:
   ```bash
   cd /var/www/html/webmonitoringsystem/securityoperationscenter
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt

   cp .env.example .env
   chmod 600 .env
   nano .env
   ```
4. Jalankan manual untuk test:
   ```bash
   ./venv/bin/python bot.py
   ```
5. Jalankan 24/7 via `systemd`:
   ```bash
   sudo cp deploy/soc-bot.service /etc/systemd/system/soc-bot.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now soc-bot
   sudo journalctl -u soc-bot -f
   ```

## Perintah Telegram
- `/start` atau `/menu` — Menu interaktif SOC
- `/status` — Ringkasan server, website, dan insiden OPEN
- `/incidents [CRITICAL|HIGH|MEDIUM]` — Daftar insiden OPEN
- `/ack <event_id>` — Tandai insiden sedang ditangani
- `/resolve <event_id> [catatan]` — Tutup insiden
- `/report` — Kirim Daily Security Report sekarang
- `/scan <fim|ports|deps|malware|all>` — Jalankan scan ringan on-demand
# securityoperationscenter
