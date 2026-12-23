"""Configuration loader for the IDTOTECH Security Operations Center (SOC) Bot."""

from __future__ import annotations

from dataclasses import dataclass
import os
from dotenv import load_dotenv

load_dotenv()


def _parse_bool(val: str, default: bool = False) -> bool:
    if not val:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _parse_list(val: str) -> list[str]:
    if not val:
        return []
    return [item.strip() for item in val.split(",") if item.strip()]


@dataclass(frozen=True)
class Config:
    # Telegram (dedicated bot identity)
    telegram_bot_token: str
    admin_chat_ids: list[int]
    bot_display_name: str
    timezone: str

    # PostgreSQL SOC Datastore
    pg_dsn: str

    # Server & Targets
    server_name: str
    server_provider: str
    project_roots: list[str]
    nginx_log_paths: list[str]
    auth_log_path: str
    modsec_audit_log_path: str
    ignore_modsec_ips: list[str]
    fail2ban_log_path: str
    backup_history_dsn: str
    critical_fim_paths: list[str]
    target_domains: list[str]

    # Schedules
    log_watch_interval_seconds: int
    port_check_interval_minutes: int
    fim_check_interval_minutes: int
    health_check_interval_minutes: int
    ssl_dns_interval_minutes: int
    dependency_audit_interval_hours: int
    vuln_scan_interval_hours: int
    malware_scan_hour: int
    weekly_audit_day: int
    daily_report_hour: int
    daily_report_minute: int

    # Behavior
    alert_dedup_minutes: int
    detection_only: bool
    nice_level: int
    disk_warn_percent: int
    ram_warn_percent: int
    cpu_load_warn: float
    ssl_warn_days: int

    # External Security Tools
    nuclei_bin: str
    trivy_bin: str
    lynis_bin: str
    clamscan_bin: str
    wpscan_bin: str
    wpscan_api_token: str

    @classmethod
    def from_env(cls) -> "Config":
        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        if not token:
            raise ValueError("TELEGRAM_BOT_TOKEN wajib diisi di file .env")

        admin_ids = [int(x) for x in _parse_list(os.getenv("ADMIN_CHAT_IDS", ""))]
        if not admin_ids:
            raise ValueError("ADMIN_CHAT_IDS wajib diisi di file .env")

        pg_dsn = os.getenv("PG_DSN", "").strip()
        if not pg_dsn:
            raise ValueError("PG_DSN wajib diisi di file .env")

        return cls(
            telegram_bot_token=token,
            admin_chat_ids=admin_ids,
            bot_display_name=os.getenv("BOT_DISPLAY_NAME", "Security Operations Center").strip(),
            timezone=os.getenv("TIMEZONE", "Asia/Jakarta").strip(),
            pg_dsn=pg_dsn,
            server_name=os.getenv("SERVER_NAME", "idtotech-prod-01").strip(),
            server_provider=os.getenv("SERVER_PROVIDER", "vps").strip(),
            project_roots=_parse_list(os.getenv("PROJECT_ROOTS", "/var/www/html")),
            nginx_log_paths=_parse_list(
                os.getenv("NGINX_LOG_PATHS", "/var/log/nginx/access.log,/var/log/nginx/error.log")
            ),
            auth_log_path=os.getenv("AUTH_LOG_PATH", "/var/log/auth.log").strip(),
            modsec_audit_log_path=os.getenv("MODSEC_AUDIT_LOG_PATH", "/var/log/nginx/modsec_audit.log").strip(),
            ignore_modsec_ips=_parse_list(os.getenv("IGNORE_MODSEC_IPS", "127.0.0.1,::1")),
            fail2ban_log_path=os.getenv("FAIL2BAN_LOG_PATH", "/var/log/fail2ban.log").strip(),
            backup_history_dsn=os.getenv("BACKUP_HISTORY_DSN", "dbname=backup_history user=root").strip(),
            critical_fim_paths=_parse_list(
                os.getenv("CRITICAL_FIM_PATHS", "/etc/nginx,/etc/ssh/sshd_config,/etc/crontab")
            ),
            target_domains=_parse_list(os.getenv("TARGET_DOMAINS", "")),
            log_watch_interval_seconds=max(15, int(os.getenv("LOG_WATCH_INTERVAL_SECONDS", "60"))),
            port_check_interval_minutes=max(1, int(os.getenv("PORT_CHECK_INTERVAL_MINUTES", "15"))),
            fim_check_interval_minutes=max(1, int(os.getenv("FIM_CHECK_INTERVAL_MINUTES", "5"))),
            health_check_interval_minutes=max(1, int(os.getenv("HEALTH_CHECK_INTERVAL_MINUTES", "1"))),
            ssl_dns_interval_minutes=max(5, int(os.getenv("SSL_DNS_INTERVAL_MINUTES", "60"))),
            dependency_audit_interval_hours=max(1, int(os.getenv("DEPENDENCY_AUDIT_INTERVAL_HOURS", "24"))),
            vuln_scan_interval_hours=max(1, int(os.getenv("VULN_SCAN_INTERVAL_HOURS", "24"))),
            malware_scan_hour=max(0, min(23, int(os.getenv("MALWARE_SCAN_HOUR", "2")))),
            weekly_audit_day=max(0, min(6, int(os.getenv("WEEKLY_AUDIT_DAY", "6")))),
            daily_report_hour=max(0, min(23, int(os.getenv("DAILY_REPORT_HOUR", "7")))),
            daily_report_minute=max(0, min(59, int(os.getenv("DAILY_REPORT_MINUTE", "0")))),
            alert_dedup_minutes=max(1, int(os.getenv("ALERT_DEDUP_MINUTES", "15"))),
            detection_only=_parse_bool(os.getenv("DETECTION_ONLY", "true"), True),
            nice_level=max(0, min(19, int(os.getenv("NICE_LEVEL", "19")))),
            disk_warn_percent=max(50, min(99, int(os.getenv("DISK_WARN_PERCENT", "85")))),
            ram_warn_percent=max(50, min(99, int(os.getenv("RAM_WARN_PERCENT", "85")))),
            cpu_load_warn=max(1.0, float(os.getenv("CPU_LOAD_WARN", "6.0"))),
            ssl_warn_days=max(1, int(os.getenv("SSL_WARN_DAYS", "14"))),
            nuclei_bin=os.getenv("NUCLEI_BIN", "nuclei").strip(),
            trivy_bin=os.getenv("TRIVY_BIN", "trivy").strip(),
            lynis_bin=os.getenv("LYNIS_BIN", "lynis").strip(),
            clamscan_bin=os.getenv("CLAMSCAN_BIN", "clamscan").strip(),
            wpscan_bin=os.getenv("WPSCAN_BIN", "wpscan").strip(),
            wpscan_api_token=os.getenv("WPSCAN_API_TOKEN", "").strip(),
        )
