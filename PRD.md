# Product Requirements Document (PRD)
## IDTOTECH Security Operations Center (SOC) & Security Guard Bot

**Versi Dokumen:** 1.0  
**Tanggal:** 22 Desember 2026  
**Nama Bot Telegram:** `Security Operations Center`  
**Status:** Draft — Menunggu Review & Persetujuan  

---

## 1. Ringkasan Eksekutif

**IDTOTECH Security Operations Center (SOC)** adalah sistem pemantauan keamanan dan infrastruktur terpusat berbasis multi-server dan multi-website yang berjalan otomatis 24/7. Sistem ini mengintegrasikan berbagai *open-source security engine*, menyimpan seluruh riwayat insiden, kerentanan, dan hasil pemindaian ke dalam **PostgreSQL**, serta mengirimkan notifikasi real-time dan laporan berkala ke bot Telegram **"Security Operations Center"**.

Pada tahap awal (MVP), sistem berfokus pada modul inti **IDTOTECH Security Guard** dengan prinsip **non-destruktif** dan mode **Detection & Alert Only** (tanpa menghapus file, memblokir IP, atau menghentikan service secara otomatis) guna memastikan akurasi deteksi dan menjaga stabilitas layanan production.

---

## 2. Latar Belakang & Tujuan

### 2.1 Kondisi Saat Ini
IDTOTECH telah memiliki 3 bot monitoring:
1. **Backup System Prod VPS** — Backup data otomatis
2. **Monitoring Access Prod** — Monitoring akses server
3. **Web Monitoring System** — Monitoring status online/offline website

### 2.2 Kesenjangan (Gap)
Ketiga sistem tersebut belum mampu mendeteksi kerentanan aplikasi/OS, percobaan eksploitasi (SQLi, XSS, RCE, Path Traversal), keberadaan *web shell*/malware, perubahan file production tanpa izin, maupun kebocoran kredensial.

### 2.3 Tujuan Produk
1. Menyediakan sistem deteksi ancaman keamanan terpusat (mini-SOC) untuk seluruh server dan website production IDTOTECH.
2. Memisahkan secara tegas antara **Percobaan Serangan**, **Kerentanan Ditemukan**, dan **Indikasi Kompromi/Peretasan Aktif**.
3. Menyimpan seluruh data deteksi, hasil audit, dan laporan harian secara terstruktur di **PostgreSQL** untuk keperluan audit, analisis tren, dan forensik.
4. Menyajikan notifikasi insiden kritis secara real-time serta ringkasan laporan harian melalui bot Telegram **"Security Operations Center"**.

---

## 3. Ruang Lingkup & Target Lingkungan

### 3.1 Stack Teknologi yang Didukung
- **Sistem Operasi:** Ubuntu Linux (Production VPS)
- **Web Server & Runtime:** Nginx, PHP / PHP-FPM, Node.js
- **Framework & CMS:** Laravel, WordPress
- **Database & Cache:** PostgreSQL (juga sebagai datastore utama SOC), MySQL, Redis
- **Process Manager:** Supervisor

### 3.2 Prinsip Operasional
- **Non-Destruktif:** Pemindaian pada production tidak menjalankan *active exploitation* atau payload yang merusak data/layanan.
- **Resource-Aware:** Pemindaian terjadwal menggunakan pembatasan CPU/I/O (`nice`, `ionice`, *rate-limiting*).
- **Isolasi Monitoring:** Server SOC ditempatkan di **VPS terpisah** (idealnya di provider berbeda dari VPS production) agar log dan sistem alert tetap bertahan jika server production mengalami gangguan atau kompromi.

---

## 4. Arsitektur Sistem

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     PRODUCTION SERVERS (Multi-VPS)                      │
│  Ubuntu • Nginx • PHP-FPM • Laravel • WordPress • Node.js • DB • Redis  │
│                                                                         │
│  [Wazuh Agent] [Auditd] [AIDE/FIM] [ClamAV] [Fail2Ban Log] [App Logs]   │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Encrypted Channel (TLS / SSH / Agent)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                  SOC MONITORING VPS (Isolated Provider)                 │
│                                                                         │
│  ┌──────────────────────┐    ┌───────────────────────────────────────┐  │
│  │  Security Engines    │    │         SOC Core Orchestrator         │  │
│  │  - Wazuh Manager     │───▶│  - Event Normalizer & Classifier      │  │
│  │  - Nuclei (Curated)  │    │  - Alert Deduplicator & Correlator    │  │
│  │  - OWASP ZAP Baseline│    │  - Scheduler (Cron / Worker)          │  │
│  │  - Trivy / Lynis     │    │  - Report Generator (Daily / Weekly)  │  │
│  │  - Composer/npm/WP   │    └──────────────────┬────────────────────┘  │
│  └──────────────────────┘                       │                       │
│                                                 ▼                       │
│  ┌──────────────────────┐    ┌───────────────────────────────────────┐  │
│  │     PostgreSQL       │◀───│   Telegram Bot Engine                 │  │
│  │  - servers/websites  │    │   "Security Operations Center"        │  │
│  │  - security_events   │    │  - Real-time Alerts & Daily Report    │  │
│  │  - vulnerabilities   │    │  - Interactive Commands (/status, etc)│  │
│  │  - daily_reports     │    └──────────────────┬────────────────────┘  │
│  └──────────────────────┘                       │                       │
└─────────────────────────────────────────────────┼───────────────────────┘
                                                  ▼
                                   Telegram Group / Channel SOC
```

---

## 5. Kebutuhan Fungsional (Functional Requirements)

### 5.1 Manajemen Aset (Multi-Server & Multi-Website)
- **FR-1.1:** Sistem dapat mendaftarkan banyak server production (nama host, IP, provider, OS, tag lingkungan, status aktif).
- **FR-1.2:** Sistem dapat mendaftarkan banyak website/aplikasi per server (domain, stack: Laravel/WordPress/Node.js, path root, tingkat kritikalitas).

### 5.2 Lapisan Deteksi Keamanan (16 Threat & Security Checks)
| No | Jenis Pemeriksaan | Target Deteksi | Sumber Engine Utama |
|----|-------------------|----------------|---------------------|
| 1 | SQL Injection | Pola serangan SQLi pada log Nginx/WAF | Wazuh + ModSecurity/Nginx Log |
| 2 | XSS | Pola injeksi JavaScript pada request | Wazuh + OWASP ZAP Baseline |
| 3 | RCE | Percobaan eksekusi perintah OS tanpa izin | Wazuh + Auditd |
| 4 | Path Traversal | Percobaan akses file sensitif (`../../etc/passwd`) | Wazuh + Nginx Log |
| 5 | Web Shell | File PHP/skrip mencurigakan (`eval`, `base64_decode`, dll.) | Wazuh + ClamAV + YARA/FIM |
| 6 | Brute Force | Login gagal berulang (SSH, WP-Login, API Auth) | Wazuh + Fail2Ban/CrowdSec |
| 7 | Privilege Escalation | Penggunaan `sudo`, `su`, perubahan user/group | Wazuh + Auditd |
| 8 | Credential Exposure | File `.env`, `.git`, backup SQL, API key terekspos | Nuclei + ZAP Baseline |
| 9 | CVE Detection | Kerentanan OS, PHP, Nginx, Node.js, DB | Wazuh Vulnerability + Trivy |
| 10 | Port Monitoring | Port atau service baru terbuka tanpa otorisasi | `ss`/Nmap diff check |
| 11 | File Integrity (FIM) | Perubahan file core/config production tanpa izin | Wazuh FIM / AIDE |
| 12 | Cronjob Monitoring | Penambahan/perubahan crontab & systemd timer | Wazuh + Auditd |
| 13 | Outbound Monitoring | Koneksi keluar abnormal (reverse shell, C2) | Wazuh + Netflow/Socket check |
| 14 | WordPress Security | Plugin, tema, dan core rentan | WPScan (non-intrusive) |
| 15 | Laravel Security | Config `APP_DEBUG=true`, `.env` exposure, dependency | Composer Audit + Nuclei |
| 16 | Data Exfiltration | Lonjakan transfer keluar atau dump DB mencurigakan | Auditd + Network/DB Log |

### 5.3 Klasifikasi Event & Tingkat Keparahan (Severity)
Setiap temuan wajib diklasifikasikan ke dalam **3 Kategori Utama** agar operator tidak bingung antara serangan yang gagal, celah yang harus ditambal, dan insiden peretasan nyata:
1. **`ATTACK_ATTEMPT` (Percobaan Serangan):** Aktivitas serangan dari luar yang terdeteksi di log (mis. SQLi, brute force SSH, scanning path) tanpa bukti kompromi.
2. **`VULNERABILITY` (Kerentanan Ditemukan):** Celah konfigurasi, dependency rentan, CVE, atau file sensitif terekspos yang perlu *patching*.
3. **`COMPROMISE_INDICATOR` (Indikasi Peretasan / Insiden Aktif):** Indikasi kuat sistem telah ditembus (mis. *web shell* terdeteksi, modifikasi file production di luar deploy, *privilege escalation* mencurigakan, koneksi *reverse shell*).

**Tingkat Keparahan (`Severity`):**
- `CRITICAL`: Butuh investigasi segera (notifikasi instan ke Telegram).
- `HIGH`: Berisiko tinggi, perlu tindakan cepat (notifikasi instan / dikelompokkan singkat).
- `MEDIUM`: Perlu perbaikan terjadwal (masuk ringkasan harian / alert ringan).
- `LOW` / `INFO`: Dicatat di PostgreSQL untuk audit & laporan harian.

### 5.4 Penjadwalan Pemeriksaan Otomatis
| Pemeriksaan | Frekuensi | Mode |
|-------------|-----------|------|
| Intrusion Detection (Wazuh/IDS) | Real-time (24/7) | Streaming Log |
| Aktivitas SSH & Privilege Escalation | Real-time | Streaming Log |
| Nginx Attack Log | Real-time | Streaming Log |
| Perubahan File Kritis (FIM) | Real-time | Event-driven |
| Server Health & Status Service | 1 menit | Polling ringan |
| Port Monitoring | 15 menit | Scheduled Job |
| SSL & DNS Monitoring | 1 jam | Scheduled Job |
| Pemeriksaan CVE | 6–24 jam | Scheduled Job |
| Website Vulnerability Scan Ringan (ZAP Baseline / Nuclei) | 24 jam | Scheduled Job (Off-peak) |
| Dependency Security Audit (Composer / npm / WPScan) | 24 jam | Scheduled Job |
| Malware Scanning (ClamAV) | Harian (dini hari) | Low-priority (`nice`/`ionice`) |
| Full Server Security Audit (Lynis) | Mingguan | Scheduled Job |
| Pengujian Restore Backup | Mingguan | Scheduled Job |
| Penetration Testing Mendalam | Bulanan | Staging Only |

### 5.5 Penyimpanan Data PostgreSQL
Seluruh aktivitas, hasil scan, dan laporan disimpan di PostgreSQL. Desain tabel inti:
1. `servers`: `id`, `hostname`, `ip_address`, `provider`, `os_version`, `environment`, `is_active`, `last_seen_at`, `created_at`
2. `websites`: `id`, `server_id`, `domain`, `stack_type` (laravel/wordpress/node/other), `root_path`, `criticality`, `is_active`, `created_at`
3. `security_events`: `id`, `fingerprint` (untuk deduplikasi), `server_id`, `website_id`, `event_class` (`ATTACK_ATTEMPT` | `VULNERABILITY` | `COMPROMISE_INDICATOR`), `category`, `severity`, `title`, `description`, `raw_evidence` (JSONB), `source_engine`, `recommended_action`, `status` (`OPEN` | `ACKNOWLEDGED` | `RESOLVED` | `FALSE_POSITIVE`), `occurrence_count`, `first_seen_at`, `last_seen_at`
4. `vulnerabilities`: `id`, `server_id`, `website_id`, `cve_id`, `package_name`, `installed_version`, `fixed_version`, `severity`, `scanner`, `status` (`OPEN` | `PATCHED` | `ACCEPTED`), `detected_at`, `resolved_at`
5. `scan_jobs`: `id`, `job_type`, `target_type`, `target_id`, `status` (`RUNNING` | `SUCCESS` | `FAILED`), `started_at`, `finished_at`, `summary` (JSONB)
6. `daily_reports`: `id`, `report_date`, `servers_monitored`, `websites_monitored`, `attack_attempts_count`, `vulnerabilities_count`, `critical_incidents_count`, `malware_count`, `overall_status`, `payload` (JSONB), `sent_to_telegram_at`
7. `notification_logs`: `id`, `event_id`, `report_id`, `telegram_chat_id`, `message_id`, `status`, `error_message`, `sent_at`

### 5.6 Integrasi Bot Telegram ("Security Operations Center")
1. **Real-Time Alert Format:**
   Menampilkan ikon severity, judul ancaman, nama server, website (jika relevan), severity, kategori, status, timestamp (WIB), dan daftar *Recommended Action*.
2. **Daily Security Report (Terjadwal, mis. 07:00 WIB):**
   Merangkum jumlah server dipantau, website dipantau, percobaan serangan, kerentanan ditemukan, insiden kritikal, deteksi malware, dan status tindak lanjut dari data PostgreSQL.
3. **Deduplikasi & Anti-Spam:**
   Serangan berulang dengan `fingerprint` yang sama dalam jendela waktu tertentu (mis. 5–15 menit) tidak mengirim ratusan pesan terpisah, melainkan memperbarui `occurrence_count` di PostgreSQL dan mengirim ringkasan periodik.
4. **Perintah Interaktif Bot (Operator Allowlist):**
   - `/status` — Status kesehatan SOC, jumlah server aktif, dan ringkasan insiden terbuka.
   - `/incidents [severity]` — Daftar insiden berstatus `OPEN`.
   - `/ack <event_id>` — Menandai insiden sedang ditangani operator.
   - `/resolve <event_id> [catatan]` — Menutup insiden setelah mitigasi.
   - `/report` — Memicu pembuatan dan pengiriman laporan harian secara manual.
   - `/scan <domain|server>` — Memicu pemindaian ringan non-destruktif *on-demand*.

---

## 6. Kebutuhan Non-Fungsional (Non-Functional Requirements)

1. **Keamanan Sistem SOC:**
   - Komunikasi antara agent di production dan server SOC terenkripsi (TLS/mTLS atau SSH tunnel).
   - Akses bot Telegram dibatasi menggunakan whitelist `chat_id` / `user_id` operator resmi.
   - Kredensial database dan token bot disimpan menggunakan environment variables/secret manager (tidak *hardcoded*).
2. **Kinerja & Ketersediaan:**
   - Proses ingestion event dan pengiriman alert Telegram berjalan secara *asynchronous* (queue/worker) agar tidak memblokir proses pemindaian.
   - Jika koneksi Telegram bermasalah sementara, pesan masuk antrean *retry* dan tercatat di `notification_logs`.
3. **Auditabilitas:**
   - Setiap perubahan status insiden (`/ack`, `/resolve`) mencatat siapa operator Telegram yang melakukan aksi dan kapan waktunya.

---

## 7. Roadmap Implementasi Bertahap

### Fase 1: MVP — IDTOTECH Security Guard (Prioritas Utama)
- Setup PostgreSQL schema & migrasi database.
- Setup Bot Telegram **"Security Operations Center"** (real-time alert + daily report + command dasar `/status`, `/incidents`, `/ack`, `/resolve`, `/report`).
- Integrasi deteksi real-time awal: Wazuh/log ingestion (SSH brute force, Nginx attack log, File Integrity Monitoring, deteksi web shell dasar).
- Mode **Detection & Alert Only** (tanpa auto-block/auto-delete).

### Fase 2: Vulnerability & Application Security
- Integrasi **Nuclei** (template non-destruktif terseleksi) & **OWASP ZAP Baseline**.
- Integrasi audit dependency terjadwal: **Composer Audit**, **npm/Bun Audit**, **WPScan**, **Trivy**, dan **Lynis**.
- Dashboard/query pelaporan kerentanan & CVE tracking di PostgreSQL.

### Fase 3: Ekspansi Modul SOC Lengkap
- Integrasi metrik **Server Health** (CPU, RAM, Disk, Nginx, PHP-FPM, Redis, Supervisor).
- Integrasi **Database Monitor** (PostgreSQL/MySQL koneksi, slow query, WAL).
- Integrasi **SSL, Domain & DNS Monitor** (Certbot renewal, expiry check).

### Fase 4: Controlled Active Response (Opsional Setelah Akurasi Teruji)
- Penambahan tombol konfirmasi inline di Telegram (*Human-in-the-Loop*), misalnya tombol *"Block IP via Fail2Ban"* atau *"Isolate File"* yang hanya dieksekusi setelah disetujui admin.

---

## 8. Kriteria Keberhasilan (Success Metrics)
1. **Zero Production Downtime:** Tidak ada gangguan layanan production akibat proses scanning SOC.
2. **Alert Latency:** Insiden berstatus `CRITICAL` terkirim ke Telegram dan tersimpan di PostgreSQL dalam waktu < 30 detik sejak terdeteksi.
3. **Akurasi & Kebersihan Alert:** Tingkat *false positive* terkendali berkat deduplikasi dan pemisahan kategori (`ATTACK_ATTEMPT` vs `VULNERABILITY` vs `COMPROMISE_INDICATOR`).
4. **Konsistensi Laporan:** Daily Security Report terkirim otomatis setiap hari pukul 07:00 WIB dengan data akurat dari PostgreSQL.
