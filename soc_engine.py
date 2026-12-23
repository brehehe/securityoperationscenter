"""Non-destructive SOC detection & audit engine (Detection & Alert Only)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
from typing import Any
from urllib.parse import unquote

from config import Config
from db import SOCDatabase

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None  # type: ignore

logger = logging.getLogger(__name__)

# Pre-compiled detection patterns for Nginx access/error logs
NGINX_ATTACK_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "SQL Injection",
        "HIGH",
        "ATTACK_ATTEMPT",
        re.compile(r"(union\s+select|select\s+.*\s+from|information_schema|sleep\(\d+\)|benchmark\(|or\s+1=1)", re.I),
    ),
    (
        "XSS",
        "MEDIUM",
        "ATTACK_ATTEMPT",
        re.compile(r"(<script|javascript:|onerror=|onload=|document\.cookie)", re.I),
    ),
    (
        "Path Traversal",
        "HIGH",
        "ATTACK_ATTEMPT",
        re.compile(r"(\.\./\.\./|/etc/passwd|/etc/shadow|/proc/self/environ)", re.I),
    ),
    (
        "RCE",
        "CRITICAL",
        "ATTACK_ATTEMPT",
        re.compile(r"(cmd=|exec\(|/bin/sh|/bin/bash|wget\s+http|curl\s+http|\$\{jndi:)", re.I),
    ),
    (
        "Credential Exposure Probe",
        "HIGH",
        "ATTACK_ATTEMPT",
        re.compile(r"(/\.env|/\.git/config|/wp-config\.php\.bak|/\.aws/credentials)", re.I),
    ),
]

SSH_FAILED_RE = re.compile(r"(Failed password|Invalid user|authentication failure).*from\s+(\d+\.\d+\.\d+\.\d+)")
SSH_SUCCESS_RE = re.compile(r"Accepted\s+(publickey|password)\s+for\s+(\S+)\s+from\s+(\S+)")
PRIVESC_RE = re.compile(r"(sudo:.*COMMAND=|su\[\d+\]: Successful su|usermod|useradd)")

WEBSHELL_PATTERNS = [
    re.compile(r"(eval|assert)\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(", re.I),
    re.compile(r"(shell_exec|passthru|system|proc_open|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", re.I),
    re.compile(r"preg_replace\s*\(\s*['\"].*/e['\"]", re.I),
]


@dataclass
class AlertPayload:
    event_id: int
    server_name: str
    website: str
    event_class: str
    category: str
    severity: str
    title: str
    detail: str
    occurrence_count: int
    recommended_action: list[str]
    is_new: bool
    source_ip: str = "-"
    rule_id: str = "-"
    endpoint: str = "-"
    action_status: str = "DETECTED"


def _validate_ip(raw: str) -> str:
    candidate = (raw or "").split(",")[0].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "-"


def _sanitize_endpoint(raw_uri: str) -> str:
    """Strip query parameters so tokens/credentials/PII never reach Telegram."""
    path = (raw_uri or "-").split("?", 1)[0].strip()
    return path[:120] or "/"


def _fingerprint(*parts: str) -> str:
    raw = "|".join(parts).encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:24]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SOCEngine:
    """Runs non-destructive security checks and persists findings to PostgreSQL."""

    def __init__(self, cfg: Config, db: SOCDatabase) -> None:
        self.cfg = cfg
        self.db = db
        self._log_offsets: dict[str, int] = {}
        self._last_backup_id: int | None = None
        self._locks: dict[str, asyncio.Lock] = {
            "logs": asyncio.Lock(),
            "modsec": asyncio.Lock(),
            "fail2ban": asyncio.Lock(),
            "backup": asyncio.Lock(),
            "fim": asyncio.Lock(),
            "ports": asyncio.Lock(),
            "deps": asyncio.Lock(),
            "vulns": asyncio.Lock(),
            "malware": asyncio.Lock(),
            "cron": asyncio.Lock(),
            "outbound": asyncio.Lock(),
            "health": asyncio.Lock(),
            "ssl_dns": asyncio.Lock(),
            "patches": asyncio.Lock(),
            "weekly": asyncio.Lock(),
        }

    async def bootstrap(self) -> None:
        await asyncio.to_thread(self.db.init_schema)
        await asyncio.to_thread(self.db.upsert_server, self.cfg.server_name, self.cfg.server_provider)
        await self.discover_projects()

    async def discover_projects(self) -> list[tuple[str, str, str]]:
        """Discover Laravel, WordPress, Node.js projects under PROJECT_ROOTS + TARGET_DOMAINS."""
        discovered: dict[str, tuple[str, str, str]] = {}
        for root_str in self.cfg.project_roots:
            root = Path(root_str)
            if not root.is_dir():
                continue
            for entry in root.iterdir():
                if not entry.is_dir() or entry.name.startswith("."):
                    continue
                stack = "other"
                if (entry / "artisan").exists() and (entry / "composer.json").exists():
                    stack = "laravel"
                elif (entry / "wp-config.php").exists() or (entry / "wp-login.php").exists():
                    stack = "wordpress"
                elif (entry / "package.json").exists():
                    stack = "nodejs"
                elif (entry / "composer.json").exists():
                    stack = "php"
                discovered[entry.name] = (entry.name, stack, str(entry))

        for domain in self.cfg.target_domains:
            if domain not in discovered:
                discovered[domain] = (domain, "web", "")

        items = list(discovered.values())
        if items:
            await asyncio.to_thread(self.db.sync_websites, self.cfg.server_name, items)
        return items

    def _read_new_lines(self, path_str: str, max_bytes: int = 512_000) -> list[str]:
        path = Path(path_str)
        if not path.is_file():
            return []
        try:
            size = path.stat().st_size
            last_offset = self._log_offsets.get(path_str)
            if last_offset is None:
                # First run: tail from current EOF to avoid replaying old logs on restart
                self._log_offsets[path_str] = size
                return []
            elif size < last_offset:
                # Log rotated
                last_offset = 0

            with path.open("rb") as f:
                f.seek(last_offset)
                chunk = f.read(max_bytes)
                self._log_offsets[path_str] = f.tell()

            return chunk.decode("utf-8", errors="ignore").splitlines()
        except OSError as exc:
            logger.debug("Cannot read log %s: %s", path_str, exc)
            return []

    async def _record_and_maybe_alert(
        self,
        *,
        fingerprint: str,
        website: str,
        event_class: str,
        category: str,
        severity: str,
        title: str,
        description: str,
        evidence: dict[str, Any],
        source_engine: str,
        recommended_action: list[str],
        source_ip: str = "-",
        rule_id: str = "-",
        endpoint: str = "-",
        action_status: str = "DETECTED",
    ) -> AlertPayload | None:
        rec = await asyncio.to_thread(
            self.db.record_event,
            fingerprint=fingerprint,
            server_name=self.cfg.server_name,
            website=website,
            event_class=event_class,
            category=category,
            severity=severity,
            title=title,
            description=description,
            evidence=evidence,
            source_engine=source_engine,
            recommended_action=recommended_action,
            dedup_minutes=self.cfg.alert_dedup_minutes,
        )
        if rec.should_alert:
            return AlertPayload(
                event_id=rec.event_id,
                server_name=self.cfg.server_name,
                website=website or "-",
                event_class=event_class,
                category=category,
                severity=severity,
                title=title,
                detail=description[:180],
                occurrence_count=rec.occurrence_count,
                recommended_action=recommended_action,
                is_new=rec.is_new,
                source_ip=source_ip,
                rule_id=rule_id,
                endpoint=endpoint,
                action_status=action_status,
            )
        return None

    async def scan_logs(self) -> list[AlertPayload]:
        """Inspect new lines in auth.log and Nginx logs."""
        if self._locks["logs"].locked():
            return []
        async with self._locks["logs"]:
            alerts: list[AlertPayload] = []

            # 1. Auth log (SSH Brute Force & Privilege Escalation)
            auth_lines = await asyncio.to_thread(self._read_new_lines, self.cfg.auth_log_path)
            ssh_failures: dict[str, int] = {}
            for line in auth_lines:
                m = SSH_FAILED_RE.search(line)
                if m:
                    ip = m.group(2)
                    ssh_failures[ip] = ssh_failures.get(ip, 0) + 1
                m_ok = SSH_SUCCESS_RE.search(line)
                if m_ok:
                    auth_method, ssh_user, raw_ip = m_ok.group(1), m_ok.group(2), m_ok.group(3)
                    valid_ip = _validate_ip(raw_ip)
                    fp = _fingerprint("ssh_ok", self.cfg.server_name, ssh_user, valid_ip)
                    await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="ACCESS_AUDIT",
                        category="SSH Login Berhasil",
                        severity="INFO",
                        title=f"SSH Login Berhasil ({auth_method}) user {ssh_user}",
                        description=f"Login SSH berhasil dari {valid_ip} metode {auth_method}.",
                        evidence={"user": ssh_user, "source_ip": valid_ip, "method": auth_method},
                        source_engine="auth-log-watcher",
                        recommended_action=["Pastikan login SSH berasal dari administrator sah."],
                        source_ip=valid_ip,
                        action_status="DETECTED",
                    )
                if PRIVESC_RE.search(line):
                    # Ignore root dropping privileges to service users (postgres, www-data)
                    if re.search(r"sudo:\s+root\s*:.*USER=(postgres|www-data)\b", line):
                        continue
                    # Deduplicate by server + actor/command (strip timestamp & PID)
                    cmd_part = line.split("COMMAND=")[-1][:60] if "COMMAND=" in line else line[-60:]
                    fp = _fingerprint("privesc", self.cfg.server_name, cmd_part.strip())
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="COMPROMISE_INDICATOR",
                        category="Privilege Escalation",
                        severity="HIGH",
                        title="Aktivitas Privilege Escalation Terdeteksi",
                        description=line[:300],
                        evidence={"log_line": line[:500]},
                        source_engine="auth-log-watcher",
                        recommended_action=[
                            "Verifikasi apakah aktivitas sudo/su dilakukan oleh admin sah.",
                            "Periksa sesi SSH aktif dengan perintah `who` dan `last`.",
                        ],
                    )
                    if alert:
                        alerts.append(alert)

            for ip, count in ssh_failures.items():
                if count >= 5:
                    fp = _fingerprint("ssh_bf", self.cfg.server_name, ip)
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="ATTACK_ATTEMPT",
                        category="Brute Force",
                        severity="HIGH" if count >= 15 else "MEDIUM",
                        title=f"SSH Brute Force dari IP {ip} ({count}x gagal)",
                        description=f"Terdeteksi {count} percobaan login SSH gagal dari {ip}.",
                        evidence={"source_ip": ip, "failed_count": count},
                        source_engine="auth-log-watcher",
                        recommended_action=[
                            f"Periksa status Fail2Ban/CrowdSec untuk IP {ip}.",
                            "Pastikan autentikasi SSH hanya menggunakan SSH Key.",
                        ],
                    )
                    if alert:
                        alerts.append(alert)

            # 2. Nginx logs (SQLi, XSS, Path Traversal, RCE, Credential Exposure Probe)
            ip_re = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
            for log_path in self.cfg.nginx_log_paths:
                lines = await asyncio.to_thread(self._read_new_lines, log_path)
                for line in lines:
                    decoded = unquote(line)
                    for cat, sev, ev_class, pattern in NGINX_ATTACK_PATTERNS:
                        if pattern.search(decoded):
                            ip_m = ip_re.search(decoded)
                            src_ip = ip_m.group(1) if ip_m else "unknown"
                            status_m = re.search(r"(?:status=|\s)(\d{3})\s", decoded)
                            http_status = status_m.group(1) if status_m else ""
                            eff_sev = sev
                            eff_class = ev_class
                            if cat == "Credential Exposure Probe":
                                if http_status == "200":
                                    eff_sev = "CRITICAL"
                                    eff_class = "VULNERABILITY"
                                elif http_status in {"301", "302", "403", "404"}:
                                    eff_sev = "MEDIUM"
                            fp = _fingerprint("nginx", cat, self.cfg.server_name, src_ip)
                            alert = await self._record_and_maybe_alert(
                                fingerprint=fp,
                                website=Path(log_path).stem,
                                event_class=eff_class,
                                category=cat,
                                severity=eff_sev,
                                title=f"Percobaan {cat} dari {src_ip}",
                                description=decoded[:300],
                                evidence={
                                    "source_ip": src_ip,
                                    "http_status": http_status,
                                    "log_path": log_path,
                                    "sample": decoded[:500],
                                },
                                source_engine="nginx-log-watcher",
                                recommended_action=[
                                    f"Periksa IP {src_ip} dan status HTTP response di log Nginx.",
                                    "Pastikan WAF / ModSecurity rule aktif untuk pola ini.",
                                ],
                            )
                            if alert:
                                alerts.append(alert)
                            break

            return alerts

    def _collect_fim_and_webshell_findings(
        self, baselines: dict[str, dict[str, Any]]
    ) -> tuple[list[tuple[str, str, float, int]], list[dict[str, Any]]]:
        """Blocking filesystem scan run in worker thread so Telegram event loop stays responsive."""
        new_entries: list[tuple[str, str, float, int]] = []
        raw_findings: list[dict[str, Any]] = []
        is_initial_baseline = len(baselines) == 0

        for target_str in self.cfg.critical_fim_paths:
            target = Path(target_str)
            files = [target] if target.is_file() else (list(target.rglob("*")) if target.is_dir() else [])
            for fpath in files[:500]:
                if not fpath.is_file():
                    continue
                try:
                    st = fpath.stat()
                    sha = _sha256_file(fpath)
                except OSError:
                    continue
                key = str(fpath)
                new_entries.append((key, sha, st.st_mtime, st.st_size))
                if not is_initial_baseline:
                    prev = baselines.get(key)
                    if prev is None or prev["sha256"] != sha:
                        change_type = "File Baru Kritis" if prev is None else "Perubahan File Kritis"
                        raw_findings.append(
                            {
                                "fingerprint": _fingerprint("fim", key, sha),
                                "website": "-",
                                "event_class": "COMPROMISE_INDICATOR",
                                "category": "File Integrity",
                                "severity": "CRITICAL",
                                "title": f"{change_type}: {fpath.name}",
                                "description": f"Path {key} berubah atau baru ditambahkan tanpa baseline.",
                                "evidence": {"file_path": key, "new_sha256": sha},
                                "source_engine": "soc-fim",
                                "recommended_action": [
                                    f"Verifikasi perubahan file {key}.",
                                    "Bandingkan dengan riwayat deploy atau git commit terakhir.",
                                    "Amankan log dan bukti digital jika tidak dikenal.",
                                ],
                            }
                        )

        skip_dirs = {"vendor", "node_modules", ".git", "venv", "__pycache__", "cache"}
        for root_str in self.cfg.project_roots:
            root = Path(root_str)
            if not root.is_dir():
                continue
            for proj in root.iterdir():
                if not proj.is_dir() or proj.name.startswith("."):
                    continue
                env_file = proj / ".env"
                if env_file.is_file():
                    try:
                        content = env_file.read_text(encoding="utf-8", errors="ignore")
                        if re.search(r"^APP_DEBUG\s*=\s*true", content, re.M | re.I):
                            raw_findings.append(
                                {
                                    "fingerprint": _fingerprint("app_debug", proj.name),
                                    "website": proj.name,
                                    "event_class": "VULNERABILITY",
                                    "category": "Laravel Security",
                                    "severity": "HIGH",
                                    "title": f"APP_DEBUG=true aktif di {proj.name}",
                                    "description": "Mode debug aktif di production berisiko membocorkan kredensial.",
                                    "evidence": {"file": str(env_file)},
                                    "source_engine": "config-auditor",
                                    "recommended_action": [
                                        f"Ubah APP_DEBUG=false pada {env_file}.",
                                        "Jalankan `php artisan config:cache` setelah perbaikan.",
                                    ],
                                }
                            )
                    except OSError:
                        pass

                for dirpath, dirnames, filenames in os.walk(proj):
                    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
                    for fname in filenames:
                        if not fname.endswith(".php"):
                            continue
                        php_file = Path(dirpath) / fname
                        try:
                            if php_file.stat().st_size > 512_000:
                                continue
                            text = php_file.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue
                        for pat in WEBSHELL_PATTERNS:
                            if pat.search(text):
                                raw_findings.append(
                                    {
                                        "fingerprint": _fingerprint("webshell", str(php_file)),
                                        "website": proj.name,
                                        "event_class": "COMPROMISE_INDICATOR",
                                        "category": "Suspected Web Shell",
                                        "severity": "CRITICAL",
                                        "title": f"Suspicious File Detected: {php_file.name}",
                                        "description": f"Pola eksekusi berbahaya ditemukan di {php_file}.",
                                        "evidence": {"file_path": str(php_file), "pattern": pat.pattern},
                                        "source_engine": "webshell-scanner",
                                        "recommended_action": [
                                            f"Investigasi file mencurigakan: {php_file}.",
                                            "Amankan log dan bukti digital.",
                                            "Periksa aktivitas akses Nginx terkait file tersebut.",
                                            "Isolasi layanan jika kompromi terkonfirmasi.",
                                        ],
                                    }
                                )
                                break

        return new_entries, raw_findings

    async def scan_fim_and_webshells(self) -> list[AlertPayload]:
        """Check critical file integrity, .env misconfigurations, and suspected web shells."""
        if self._locks["fim"].locked():
            return []
        async with self._locks["fim"]:
            job_id = await asyncio.to_thread(self.db.start_scan_job, "fim_and_webshell", self.cfg.server_name)
            alerts: list[AlertPayload] = []
            findings = 0
            try:
                baselines = await asyncio.to_thread(self.db.get_fim_baselines)
                new_entries, raw_findings = await asyncio.to_thread(
                    self._collect_fim_and_webshell_findings, baselines
                )
                await asyncio.to_thread(self.db.upsert_fim_baselines, new_entries)

                for item in raw_findings:
                    findings += 1
                    alert = await self._record_and_maybe_alert(**item)
                    if alert:
                        alerts.append(alert)

                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "SUCCESS", findings, {"alerts": len(alerts)}
                )
            except Exception as exc:
                logger.exception("FIM/Webshell scan error: %s", exc)
                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "FAILED", findings, {"error": str(exc)}
                )
            return alerts

    async def scan_ports(self) -> list[AlertPayload]:
        """Monitor listening TCP/UDP ports using `ss -tulnp`."""
        if self._locks["ports"].locked():
            return []
        async with self._locks["ports"]:
            job_id = await asyncio.to_thread(self.db.start_scan_job, "port_monitor", self.cfg.server_name)
            alerts: list[AlertPayload] = []
            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    ["ss", "-tulnp"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                known = await asyncio.to_thread(self.db.get_known_ports)
                is_initial = len(known) == 0
                current: list[tuple[str, str]] = []
                for line in proc.stdout.splitlines()[1:]:
                    cols = line.split()
                    if len(cols) < 5:
                        continue
                    proto = cols[0]
                    local_addr = cols[4]
                    proc_info = cols[6] if len(cols) > 6 else ""
                    port_key = f"{proto}:{local_addr}"
                    current.append((port_key, proc_info))
                    # Ignore ephemeral localhost-only IDE/agent ports (e.g. agy)
                    is_loopback = local_addr.startswith("127.0.0.1:") or local_addr.startswith("[::1]:")
                    if is_loopback and ('"agy"' in proc_info or (local_addr.rsplit(":", 1)[-1].isdigit() and int(local_addr.rsplit(":", 1)[-1]) >= 32768)):
                        continue
                    if not is_initial and port_key not in known:
                        fp = _fingerprint("port", self.cfg.server_name, port_key)
                        alert = await self._record_and_maybe_alert(
                            fingerprint=fp,
                            website="-",
                            event_class="VULNERABILITY",
                            category="Port Monitoring",
                            severity="HIGH",
                            title=f"Port Baru Terbuka: {port_key}",
                            description=f"Service baru mendengarkan pada {port_key} ({proc_info}).",
                            evidence={"port_key": port_key, "process": proc_info},
                            source_engine="ss-port-monitor",
                            recommended_action=[
                                f"Verifikasi apakah port {port_key} memang dibutuhkan.",
                                "Tutup atau batasi akses firewall jika tidak sah.",
                            ],
                        )
                        if alert:
                            alerts.append(alert)
                await asyncio.to_thread(self.db.upsert_ports, current)
                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "SUCCESS", len(alerts), {"ports": len(current)}
                )
            except Exception as exc:
                logger.exception("Port scan error: %s", exc)
                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "FAILED", 0, {"error": str(exc)}
                )
            return alerts

    async def scan_dependencies_and_vulns(self) -> list[AlertPayload]:
        """Run non-destructive dependency audits (Composer, npm) & optional Nuclei/Trivy."""
        if self._locks["deps"].locked():
            return []
        async with self._locks["deps"]:
            job_id = await asyncio.to_thread(self.db.start_scan_job, "dependency_vuln_audit", self.cfg.server_name)
            alerts: list[AlertPayload] = []
            findings = 0
            try:
                projects = await self.discover_projects()
                for name, stack, root_path in projects:
                    if not root_path:
                        continue
                    proj_dir = Path(root_path)

                    # Composer Audit
                    if (proj_dir / "composer.lock").is_file() and shutil.which("composer"):
                        proc = await asyncio.to_thread(
                            subprocess.run,
                            ["nice", "-n", str(self.cfg.nice_level), "composer", "audit", "--format=json", "--no-interaction"],
                            cwd=str(proj_dir),
                            capture_output=True,
                            text=True,
                            timeout=120,
                        )
                        try:
                            data = json.loads(proc.stdout or "{}")
                            advisories = data.get("advisories", {})
                            if advisories:
                                findings += len(advisories)
                                fp = _fingerprint("composer_audit", name)
                                alert = await self._record_and_maybe_alert(
                                    fingerprint=fp,
                                    website=name,
                                    event_class="VULNERABILITY",
                                    category="CVE Detection",
                                    severity="HIGH",
                                    title=f"{len(advisories)} Package PHP Rentan di {name}",
                                    description="Composer audit menemukan dependency PHP dengan CVE aktif.",
                                    evidence={"packages": list(advisories.keys())[:10]},
                                    source_engine="composer-audit",
                                    recommended_action=[
                                        f"Jalankan `composer audit` di {root_path} untuk detail CVE.",
                                        "Update dependency ke versi yang sudah di-patch.",
                                    ],
                                )
                                if alert:
                                    alerts.append(alert)
                        except json.JSONDecodeError:
                            pass

                    # npm Audit
                    if (proj_dir / "package-lock.json").is_file() and shutil.which("npm"):
                        proc = await asyncio.to_thread(
                            subprocess.run,
                            ["nice", "-n", str(self.cfg.nice_level), "npm", "audit", "--json"],
                            cwd=str(proj_dir),
                            capture_output=True,
                            text=True,
                            timeout=120,
                        )
                        try:
                            data = json.loads(proc.stdout or "{}")
                            meta = data.get("metadata", {}).get("vulnerabilities", {})
                            high_crit = int(meta.get("high", 0)) + int(meta.get("critical", 0))
                            if high_crit > 0:
                                findings += high_crit
                                fp = _fingerprint("npm_audit", name)
                                alert = await self._record_and_maybe_alert(
                                    fingerprint=fp,
                                    website=name,
                                    event_class="VULNERABILITY",
                                    category="CVE Detection",
                                    severity="HIGH",
                                    title=f"{high_crit} Vulnerability High/Critical Node.js di {name}",
                                    description="npm audit menemukan kerentanan High/Critical.",
                                    evidence={"vulnerabilities": meta},
                                    source_engine="npm-audit",
                                    recommended_action=[
                                        f"Jalankan `npm audit` di {root_path}.",
                                        "Perbarui package rentan di staging terlebih dahulu.",
                                    ],
                                )
                                if alert:
                                    alerts.append(alert)
                        except json.JSONDecodeError:
                            pass

                # Optional Nuclei passive/non-destructive scan on TARGET_DOMAINS
                if self.cfg.target_domains and shutil.which(self.cfg.nuclei_bin):
                    for domain in self.cfg.target_domains:
                        url = domain if domain.startswith("http") else f"https://{domain}"
                        proc = await asyncio.to_thread(
                            subprocess.run,
                            [
                                "nice", "-n", str(self.cfg.nice_level),
                                self.cfg.nuclei_bin,
                                "-u", url,
                                "-tags", "exposure,misconfig",
                                "-severity", "medium,high,critical",
                                "-rl", "10",
                                "-jsonl", "-silent",
                            ],
                            capture_output=True,
                            text=True,
                            timeout=180,
                        )
                        for line in proc.stdout.splitlines():
                            try:
                                item = json.loads(line)
                            except json.JSONDecodeError:
                                continue
                            findings += 1
                            info = item.get("info", {})
                            sev = str(info.get("severity", "medium")).upper()
                            t_name = str(info.get("name", item.get("template-id", "Nuclei Finding")))
                            fp = _fingerprint("nuclei", domain, item.get("template-id", t_name))
                            alert = await self._record_and_maybe_alert(
                                fingerprint=fp,
                                website=domain,
                                event_class="VULNERABILITY",
                                category="Website Vulnerability",
                                severity=sev if sev in {"CRITICAL", "HIGH", "MEDIUM"} else "MEDIUM",
                                title=f"{t_name} pada {domain}",
                                description=str(info.get("description", ""))[:300],
                                evidence={"matched_at": item.get("matched-at", url)},
                                source_engine="nuclei",
                                recommended_action=[
                                    f"Periksa temuan {t_name} pada {url}.",
                                    "Tutup akses publik atau perbaiki konfigurasi terkait.",
                                ],
                            )
                            if alert:
                                alerts.append(alert)

                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "SUCCESS", findings, {"alerts": len(alerts)}
                )
            except Exception as exc:
                logger.exception("Dependency/vuln scan error: %s", exc)
                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "FAILED", findings, {"error": str(exc)}
                )
            return alerts

    async def scan_malware_clamav(self) -> list[AlertPayload]:
        """Run low-priority ClamAV scan if clamscan is available."""
        if self._locks["malware"].locked() or not shutil.which(self.cfg.clamscan_bin):
            return []
        async with self._locks["malware"]:
            job_id = await asyncio.to_thread(self.db.start_scan_job, "clamav_malware", self.cfg.server_name)
            alerts: list[AlertPayload] = []
            try:
                infected_lines: list[str] = []
                for root_str in self.cfg.project_roots:
                    if not Path(root_str).is_dir():
                        continue
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        [
                            "nice", "-n", str(self.cfg.nice_level),
                            self.cfg.clamscan_bin, "-r", "-i", "--no-summary", root_str,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=600,
                    )
                    for line in proc.stdout.splitlines():
                        if line.endswith("FOUND"):
                            infected_lines.append(line)

                for line in infected_lines:
                    file_part = line.split(":")[0].strip()
                    fp = _fingerprint("clamav", file_part)
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="COMPROMISE_INDICATOR",
                        category="Malware",
                        severity="CRITICAL",
                        title=f"Malware Terdeteksi: {Path(file_part).name}",
                        description=line[:300],
                        evidence={"raw": line},
                        source_engine="clamav",
                        recommended_action=[
                            f"Investigasi file {file_part} (mode detection-only, tidak dihapus otomatis).",
                            "Amankan log akses sebelum melakukan karantina manual.",
                        ],
                    )
                    if alert:
                        alerts.append(alert)

                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "SUCCESS", len(infected_lines), {"infected": len(infected_lines)}
                )
            except Exception as exc:
                logger.exception("ClamAV scan error: %s", exc)
                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "FAILED", 0, {"error": str(exc)}
                )
            return alerts

    async def scan_cronjobs(self) -> list[AlertPayload]:
        """Detect unauthorized additions or modifications in cron files."""
        if self._locks["cron"].locked():
            return []
        async with self._locks["cron"]:
            cron_roots = ["/etc/crontab", "/etc/cron.d", "/var/spool/cron/crontabs"]
            baselines = await asyncio.to_thread(self.db.get_fim_baselines)
            alerts: list[AlertPayload] = []
            entries: list[tuple[str, str, float, int]] = []
            has_cron_baseline = any(
                k.startswith("/etc/cron") or k.startswith("/var/spool/cron") for k in baselines
            )

            for root_str in cron_roots:
                p = Path(root_str)
                files = [p] if p.is_file() else (list(p.rglob("*")) if p.is_dir() else [])
                for fpath in files:
                    if not fpath.is_file():
                        continue
                    try:
                        st = fpath.stat()
                        sha = await asyncio.to_thread(_sha256_file, fpath)
                    except OSError:
                        continue
                    key = str(fpath)
                    entries.append((key, sha, st.st_mtime, st.st_size))
                    if has_cron_baseline:
                        prev = baselines.get(key)
                        if prev is None or prev["sha256"] != sha:
                            fp = _fingerprint("cron", key, sha)
                            alert = await self._record_and_maybe_alert(
                                fingerprint=fp,
                                website="-",
                                event_class="COMPROMISE_INDICATOR",
                                category="Cronjob Monitoring",
                                severity="HIGH",
                                title=f"Perubahan Cronjob Terdeteksi: {fpath.name}",
                                description=f"File cron {key} baru atau dimodifikasi.",
                                evidence={"file_path": key, "sha256": sha},
                                source_engine="cron-watcher",
                                recommended_action=[
                                    f"Periksa isi {key} untuk memastikan tidak ada persistence backdoor.",
                                ],
                            )
                            if alert:
                                alerts.append(alert)

            await asyncio.to_thread(self.db.upsert_fim_baselines, entries)
            return alerts

    async def scan_outbound(self) -> list[AlertPayload]:
        """Inspect established outbound connections for suspicious reverse-shell ports or tools."""
        if self._locks["outbound"].locked():
            return []
        async with self._locks["outbound"]:
            alerts: list[AlertPayload] = []
            suspicious_port_re = re.compile(r":(4444|5555|1337|6667|9001)\b")
            suspicious_procs = ('"nc"', '"ncat"', '"socat"', '"telnet"')
            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    ["ss", "-tunap", "state", "established"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                for line in proc.stdout.splitlines()[1:]:
                    cols = line.split()
                    if len(cols) < 5:
                        continue
                    local_addr = cols[3]
                    # Ignore incoming HTTP/HTTPS client traffic to nginx (:80 / :443)
                    if local_addr.endswith(":80") or local_addr.endswith(":443"):
                        continue
                    low = line.lower()
                    if suspicious_port_re.search(low) or any(pr in low for pr in suspicious_procs):
                        fp = _fingerprint("outbound", self.cfg.server_name, line[:60])
                        alert = await self._record_and_maybe_alert(
                            fingerprint=fp,
                            website="-",
                            event_class="COMPROMISE_INDICATOR",
                            category="Outbound Monitoring",
                            severity="CRITICAL",
                            title="Koneksi Keluar Mencurigakan Terdeteksi",
                            description=line[:300],
                            evidence={"connection": line[:400]},
                            source_engine="outbound-monitor",
                            recommended_action=[
                                "Periksa PID dan binary proses yang membuka koneksi keluar.",
                                "Cek kemungkinan reverse shell atau data exfiltration.",
                            ],
                        )
                        if alert:
                            alerts.append(alert)
            except Exception as exc:
                logger.debug("Outbound scan skipped/error: %s", exc)
            return alerts

    async def scan_security_patches(self) -> list[AlertPayload]:
        """Check pending Ubuntu security updates using apt-check or apt-get -s."""
        if self._locks["patches"].locked():
            return []
        async with self._locks["patches"]:
            alerts: list[AlertPayload] = []
            sec_count = 0
            try:
                apt_check = Path("/usr/lib/update-notifier/apt-check")
                if apt_check.is_file():
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        [str(apt_check)],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    # apt-check outputs "total;security" on stderr
                    out = (proc.stderr or proc.stdout).strip()
                    if ";" in out:
                        sec_count = int(out.split(";")[1])
                if sec_count > 0:
                    fp = _fingerprint("apt_security", self.cfg.server_name, str(sec_count))
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="VULNERABILITY",
                        category="Security Patch Monitoring",
                        severity="HIGH" if sec_count >= 10 else "MEDIUM",
                        title=f"{sec_count} Update Keamanan Ubuntu Tersedia",
                        description=f"Terdapat {sec_count} security patch OS yang belum terpasang.",
                        evidence={"security_updates": sec_count},
                        source_engine="apt-patch-monitor",
                        recommended_action=[
                            "Tinjau daftar update dengan `apt list --upgradable`.",
                            "Jadwalkan patching di window maintenance.",
                        ],
                    )
                    if alert:
                        alerts.append(alert)
            except Exception as exc:
                logger.debug("Security patch check error: %s", exc)
            return alerts

    async def scan_weekly_audit(self) -> list[AlertPayload]:
        """Run optional Trivy, Lynis, and WPScan non-destructively if installed."""
        if self._locks["weekly"].locked():
            return []
        async with self._locks["weekly"]:
            job_id = await asyncio.to_thread(self.db.start_scan_job, "weekly_audit", self.cfg.server_name)
            alerts: list[AlertPayload] = []
            findings = 0
            try:
                # 1. Trivy filesystem scan on PROJECT_ROOTS
                if shutil.which(self.cfg.trivy_bin):
                    for root_str in self.cfg.project_roots:
                        if not Path(root_str).is_dir():
                            continue
                        proc = await asyncio.to_thread(
                            subprocess.run,
                            [
                                "nice", "-n", str(self.cfg.nice_level),
                                self.cfg.trivy_bin, "fs", "--severity", "HIGH,CRITICAL",
                                "--format", "json", "--quiet", root_str,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=300,
                        )
                        try:
                            data = json.loads(proc.stdout or "{}")
                            results = data.get("Results", [])
                            vuln_total = sum(len(r.get("Vulnerabilities", []) or []) for r in results)
                            if vuln_total > 0:
                                findings += vuln_total
                                fp = _fingerprint("trivy", root_str)
                                alert = await self._record_and_maybe_alert(
                                    fingerprint=fp,
                                    website=root_str,
                                    event_class="VULNERABILITY",
                                    category="CVE Detection",
                                    severity="HIGH",
                                    title=f"Trivy Menemukan {vuln_total} CVE High/Critical",
                                    description=f"Scan filesystem pada {root_str}.",
                                    evidence={"root": root_str, "vuln_count": vuln_total},
                                    source_engine="trivy",
                                    recommended_action=[
                                        f"Jalankan `trivy fs --severity HIGH,CRITICAL {root_str}` untuk daftar CVE.",
                                    ],
                                )
                                if alert:
                                    alerts.append(alert)
                        except json.JSONDecodeError:
                            pass

                # 2. Lynis system audit
                if shutil.which(self.cfg.lynis_bin):
                    proc = await asyncio.to_thread(
                        subprocess.run,
                        ["nice", "-n", str(self.cfg.nice_level), self.cfg.lynis_bin, "audit", "system", "--quick", "--quiet"],
                        capture_output=True,
                        text=True,
                        timeout=300,
                    )
                    warnings = [l for l in proc.stdout.splitlines() if "Warning:" in l]
                    if warnings:
                        findings += len(warnings)
                        fp = _fingerprint("lynis", self.cfg.server_name)
                        alert = await self._record_and_maybe_alert(
                            fingerprint=fp,
                            website="-",
                            event_class="VULNERABILITY",
                            category="Server Security Audit",
                            severity="MEDIUM",
                            title=f"Lynis Audit: {len(warnings)} Warning Konfigurasi",
                            description=warnings[0][:250],
                            evidence={"warnings_count": len(warnings), "sample": warnings[:5]},
                            source_engine="lynis",
                            recommended_action=["Periksa `/var/log/lynis-report.dat` untuk hardening OS."],
                        )
                        if alert:
                            alerts.append(alert)

                # 3. WPScan (if WordPress domains configured & wpscan installed)
                if shutil.which(self.cfg.wpscan_bin) and self.cfg.target_domains:
                    projects = await self.discover_projects()
                    wp_names = {name for name, stack, _ in projects if stack == "wordpress"}
                    for domain in self.cfg.target_domains:
                        if wp_names and not any(w in domain for w in wp_names):
                            continue
                        cmd = [
                            "nice", "-n", str(self.cfg.nice_level),
                            self.cfg.wpscan_bin, "--url", f"https://{domain}",
                            "--no-update", "--format", "json",
                        ]
                        if self.cfg.wpscan_api_token:
                            cmd.extend(["--api-token", self.cfg.wpscan_api_token])
                        proc = await asyncio.to_thread(
                            subprocess.run, cmd, capture_output=True, text=True, timeout=180
                        )
                        try:
                            data = json.loads(proc.stdout or "{}")
                            vulns = (data.get("version", {}) or {}).get("vulnerabilities", []) or []
                            if vulns:
                                findings += len(vulns)
                                fp = _fingerprint("wpscan", domain)
                                alert = await self._record_and_maybe_alert(
                                    fingerprint=fp,
                                    website=domain,
                                    event_class="VULNERABILITY",
                                    category="WordPress Security",
                                    severity="HIGH",
                                    title=f"WPScan: {len(vulns)} Kerentanan pada {domain}",
                                    description="Ditemukan kerentanan WordPress core/plugin/theme.",
                                    evidence={"vuln_count": len(vulns)},
                                    source_engine="wpscan",
                                    recommended_action=["Update WordPress core, plugin, dan tema ke versi terbaru."],
                                )
                                if alert:
                                    alerts.append(alert)
                        except json.JSONDecodeError:
                            pass

                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "SUCCESS", findings, {"alerts": len(alerts)}
                )
            except Exception as exc:
                logger.exception("Weekly audit error: %s", exc)
                await asyncio.to_thread(
                    self.db.finish_scan_job, job_id, "FAILED", findings, {"error": str(exc)}
                )
            return alerts

    def get_health_snapshot(self) -> dict[str, Any]:
        """Collect CPU load, RAM %, Disk %, and systemd service statuses."""
        load1, load5, _ = os.getloadavg()
        mem_total = mem_avail = 0
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1])
        except OSError:
            pass
        ram_pct = round(((mem_total - mem_avail) / mem_total) * 100, 1) if mem_total else 0.0
        du = shutil.disk_usage("/")
        disk_pct = round((du.used / du.total) * 100, 1) if du.total else 0.0

        services_status: dict[str, str] = {}
        for svc in ("nginx", "postgresql", "mysql", "mariadb", "redis-server", "supervisor"):
            res = subprocess.run(
                ["systemctl", "is-active", svc],
                capture_output=True,
                text=True,
                timeout=5,
            )
            state = res.stdout.strip() or res.stderr.strip()
            if state in {"active", "failed", "activating"}:
                services_status[svc] = state

        return {
            "load1": round(load1, 2),
            "load5": round(load5, 2),
            "ram_pct": ram_pct,
            "disk_pct": disk_pct,
            "services": services_status,
        }

    async def scan_server_and_db_health(self) -> list[AlertPayload]:
        """Check server resources, key services, and PostgreSQL connections/slow queries."""
        if self._locks["health"].locked():
            return []
        async with self._locks["health"]:
            alerts: list[AlertPayload] = []
            snap = await asyncio.to_thread(self.get_health_snapshot)
            if snap["disk_pct"] >= self.cfg.disk_warn_percent:
                sev = "CRITICAL" if snap["disk_pct"] >= 95 else "HIGH"
                fp = _fingerprint("disk_full", self.cfg.server_name)
                alert = await self._record_and_maybe_alert(
                    fingerprint=fp,
                    website="-",
                    event_class="VULNERABILITY",
                    category="Server Health",
                    severity=sev,
                    title=f"Disk Usage Tinggi: {snap['disk_pct']}%",
                    description=f"Partisi / mencapai {snap['disk_pct']}%.",
                    evidence=snap,
                    source_engine="health-monitor",
                    recommended_action=["Bersihkan log lama atau file temporary yang tidak terpakai."],
                )
                if alert:
                    alerts.append(alert)

            if snap["ram_pct"] >= self.cfg.ram_warn_percent:
                sev = "CRITICAL" if snap["ram_pct"] >= 95 else "HIGH"
                fp = _fingerprint("ram_high", self.cfg.server_name)
                alert = await self._record_and_maybe_alert(
                    fingerprint=fp,
                    website="-",
                    event_class="VULNERABILITY",
                    category="Server Health",
                    severity=sev,
                    title=f"RAM Usage Tinggi: {snap['ram_pct']}%",
                    description=f"Pemakaian memori mencapai {snap['ram_pct']}%.",
                    evidence=snap,
                    source_engine="health-monitor",
                    recommended_action=["Periksa proses pemakan RAM terbesar (`ps aux --sort=-%mem | head`)."],
                    action_status="DETECTED",
                )
                if alert:
                    alerts.append(alert)

            if snap["load5"] >= self.cfg.cpu_load_warn:
                sev = "CRITICAL" if snap["load5"] >= self.cfg.cpu_load_warn * 1.5 else "HIGH"
                fp = _fingerprint("cpu_high", self.cfg.server_name)
                alert = await self._record_and_maybe_alert(
                    fingerprint=fp,
                    website="-",
                    event_class="VULNERABILITY",
                    category="Server Health",
                    severity=sev,
                    title=f"CPU Load Tinggi: {snap['load5']} (5m)",
                    description=f"Load average 1m={snap['load1']}, 5m={snap['load5']}.",
                    evidence=snap,
                    source_engine="health-monitor",
                    recommended_action=["Periksa proses CPU tertinggi (`top -bn1 | head -n 15`)."],
                    action_status="DETECTED",
                )
                if alert:
                    alerts.append(alert)

            for svc, state in snap["services"].items():
                if state == "failed":
                    fp = _fingerprint("svc_failed", self.cfg.server_name, svc)
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="VULNERABILITY",
                        category="Server Health",
                        severity="CRITICAL",
                        title=f"Service {svc} Berstatus FAILED",
                        description=f"Layanan {svc} berhenti/gagal pada {self.cfg.server_name}.",
                        evidence={"service": svc, "state": state},
                        source_engine="health-monitor",
                        recommended_action=[f"Periksa log dengan `journalctl -u {svc} -n 50`."],
                    )
                    if alert:
                        alerts.append(alert)

            try:
                pg = await asyncio.to_thread(self.db.check_pg_health)
                if pg["slow_queries"] > 0:
                    first = (pg.get("samples") or [{}])[0]
                    db_label = first.get("datname", "-")
                    dur = first.get("duration_sec", 30)
                    q_sample = first.get("query_sample", "")
                    fp = _fingerprint("pg_slow", self.cfg.server_name, str(db_label))
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website=str(db_label),
                        event_class="VULNERABILITY",
                        category="Database Monitor",
                        severity="MEDIUM",
                        title=f"{pg['slow_queries']} Slow Query PostgreSQL (>30s) di {db_label}",
                        description=f"Conn: {pg['total_connections']} | {dur}s: {q_sample}",
                        evidence=pg,
                        source_engine="db-monitor",
                        recommended_action=["Periksa `pg_stat_activity` untuk query yang tertahan/lock."],
                    )
                    if alert:
                        alerts.append(alert)
            except Exception as exc:
                logger.debug("PG health check error: %s", exc)

            return alerts

    async def scan_ssl_and_dns(self) -> list[AlertPayload]:
        """Check TLS certificate expiry and DNS resolution changes for TARGET_DOMAINS."""
        if self._locks["ssl_dns"].locked() or not self.cfg.target_domains:
            return []
        async with self._locks["ssl_dns"]:
            alerts: list[AlertPayload] = []
            dns_baselines = await asyncio.to_thread(self.db.get_dns_baselines)

            for raw_domain in self.cfg.target_domains:
                domain = raw_domain.replace("https://", "").replace("http://", "").split("/")[0]
                # 1. DNS check
                try:
                    ips = sorted({info[4][0] for info in await asyncio.to_thread(socket.getaddrinfo, domain, None)})
                    ip_str = ",".join(ips)
                    prev_ips = dns_baselines.get(domain)
                    if prev_ips and prev_ips != ip_str:
                        fp = _fingerprint("dns_change", domain, ip_str)
                        alert = await self._record_and_maybe_alert(
                            fingerprint=fp,
                            website=domain,
                            event_class="VULNERABILITY",
                            category="DNS Monitoring",
                            severity="HIGH",
                            title=f"Perubahan DNS Terdeteksi: {domain}",
                            description=f"IP berubah dari {prev_ips} menjadi {ip_str}.",
                            evidence={"old": prev_ips, "new": ip_str},
                            source_engine="dns-monitor",
                            recommended_action=["Pastikan perubahan A/AAAA record memang disengaja."],
                        )
                        if alert:
                            alerts.append(alert)
                    await asyncio.to_thread(self.db.upsert_dns_baseline, domain, ip_str)
                except OSError as exc:
                    logger.debug("DNS resolve failed for %s: %s", domain, exc)

                # 2. SSL expiry check
                try:
                    def _get_days_left() -> int:
                        ctx = ssl.create_default_context()
                        with socket.create_connection((domain, 443), timeout=10) as sock:
                            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                                cert = ssock.getpeercert()
                        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        return (not_after - datetime.now(timezone.utc)).days

                    days_left = await asyncio.to_thread(_get_days_left)
                    if days_left <= self.cfg.ssl_warn_days:
                        sev = "CRITICAL" if days_left <= 3 else "HIGH"
                        fp = _fingerprint("ssl_exp", domain, str(days_left <= 3))
                        alert = await self._record_and_maybe_alert(
                            fingerprint=fp,
                            website=domain,
                            event_class="VULNERABILITY",
                            category="SSL Monitoring",
                            severity=sev,
                            title=f"SSL {domain} Akan Kedaluwarsa ({days_left} hari)",
                            description=f"Sertifikat TLS untuk {domain} tersisa {days_left} hari.",
                            evidence={"domain": domain, "days_left": days_left},
                            source_engine="ssl-monitor",
                            recommended_action=[
                                "Periksa status perpanjangan Certbot (`certbot renew --dry-run`).",
                            ],
                        )
                        if alert:
                            alerts.append(alert)
                except Exception as exc:
                    fp = _fingerprint("ssl_err", domain)
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website=domain,
                        event_class="VULNERABILITY",
                        category="SSL Monitoring",
                        severity="HIGH",
                        title=f"Gagal Memeriksa SSL {domain}",
                        description=str(exc)[:250],
                        evidence={"domain": domain, "error": str(exc)},
                        source_engine="ssl-monitor",
                        recommended_action=["Periksa port 443 dan validitas sertifikat SSL domain."],
                    )
                    if alert:
                        alerts.append(alert)

            return alerts

    async def scan_modsec_audit(self) -> list[AlertPayload]:
        """Parse ModSecurity JSON audit log (sanitized: no cookies/bodies/query params)."""
        if self._locks["modsec"].locked() or not self.cfg.modsec_audit_log_path:
            return []
        async with self._locks["modsec"]:
            lines = await asyncio.to_thread(self._read_new_lines, self.cfg.modsec_audit_log_path)
            alerts: list[AlertPayload] = []
            for line in lines:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                tx = entry.get("transaction", {})
                req = tx.get("request", {})
                resp = tx.get("response", {})
                headers = {str(k).lower(): str(v) for k, v in (req.get("headers") or {}).items()}
                messages = tx.get("messages") or []
                if not messages:
                    continue

                domain = (headers.get("host") or "-").split(":")[0][:100]
                endpoint = _sanitize_endpoint(str(req.get("uri", "/")))
                raw_ip = headers.get("cf-connecting-ip") or headers.get("x-forwarded-for") or str(tx.get("client_ip", ""))
                source_ip = _validate_ip(raw_ip)
                if source_ip in self.cfg.ignore_modsec_ips:
                    continue
                http_code = int(resp.get("http_code") or 0)
                action_status = "BLOCKED" if http_code == 403 else "DETECTED"

                # Pick primary CRS rule (ignore generic 949110 summary if specific rule exists)
                primary = messages[0]
                for msg_item in messages:
                    rid = str((msg_item.get("details") or {}).get("ruleId", ""))
                    if rid and rid not in {"949110", "980130"}:
                        primary = msg_item
                        break

                details = primary.get("details") or {}
                rule_id = str(details.get("ruleId") or "-")
                tags = [str(t).lower() for t in (details.get("tags") or [])]

                category = "WAF Anomaly"
                severity = "MEDIUM"
                if any("sqli" in t for t in tags) or rule_id.startswith("942"):
                    category, severity = "SQL Injection", "HIGH"
                elif any("xss" in t for t in tags) or rule_id.startswith("941"):
                    category, severity = "Cross-Site Scripting", "HIGH"
                elif any(t in t for t in tags if "rce" in t or "injection" in t) or rule_id.startswith(("932", "933")):
                    category, severity = "Code Injection", "CRITICAL"
                elif any(t in t for t in tags if "lfi" in t or "rfi" in t) or rule_id.startswith(("930", "931")):
                    category, severity = "File Inclusion", "HIGH"
                elif any("scanner" in t for t in tags) or rule_id.startswith("913"):
                    category, severity = "Bot / Scanner Mencurigakan", "MEDIUM"

                fp = _fingerprint("modsec", category, rule_id, domain, source_ip)
                alert = await self._record_and_maybe_alert(
                    fingerprint=fp,
                    website=domain,
                    event_class="ATTACK_ATTEMPT",
                    category=category,
                    severity=severity,
                    title=f"ModSecurity {category} ({action_status})",
                    description=f"Rule {rule_id} pada {domain}{endpoint} dari {source_ip}",
                    evidence={"domain": domain, "endpoint": endpoint, "rule_id": rule_id, "source_ip": source_ip, "status": action_status},
                    source_engine="modsecurity-crs",
                    recommended_action=[
                        f"Evaluasi Rule {rule_id} pada endpoint {endpoint} sebelum mengaktifkan mode blocking.",
                    ],
                    source_ip=source_ip,
                    rule_id=rule_id,
                    endpoint=endpoint,
                    action_status=action_status,
                )
                if alert:
                    alerts.append(alert)
            return alerts

    async def scan_fail2ban(self) -> list[AlertPayload]:
        """Monitor Fail2Ban Ban and Unban actions from /var/log/fail2ban.log."""
        if self._locks["fail2ban"].locked() or not self.cfg.fail2ban_log_path:
            return []
        async with self._locks["fail2ban"]:
            lines = await asyncio.to_thread(self._read_new_lines, self.cfg.fail2ban_log_path)
            alerts: list[AlertPayload] = []
            f2b_re = re.compile(r"\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)")
            for line in lines:
                m = f2b_re.search(line)
                if not m:
                    continue
                jail, action, raw_ip = m.group(1), m.group(2), m.group(3)
                source_ip = _validate_ip(raw_ip)
                is_ban = action == "Ban"
                sev = "HIGH" if is_ban else "INFO"
                status = "BLOCKED" if is_ban else "UNBANNED"
                fp = _fingerprint("f2b", jail, action, source_ip)
                alert = await self._record_and_maybe_alert(
                    fingerprint=fp,
                    website="-",
                    event_class="DEFENSE_ACTION",
                    category=f"Fail2Ban {action}",
                    severity=sev,
                    title=f"Fail2Ban [{jail}] {action} IP {source_ip}",
                    description=f"Jail {jail} melakukan {action} terhadap {source_ip}.",
                    evidence={"jail": jail, "action": action, "source_ip": source_ip},
                    source_engine="fail2ban",
                    recommended_action=[f"Pantau aktivitas IP {source_ip} pada jail {jail}."],
                    source_ip=source_ip,
                    rule_id=jail,
                    action_status=status,
                )
                if alert:
                    alerts.append(alert)
            return alerts

    async def scan_backup_status(self) -> list[AlertPayload]:
        """Monitor backup_history.backup_runs for backup success and failures."""
        if self._locks["backup"].locked() or not self.cfg.backup_history_dsn or psycopg is None:
            return []
        async with self._locks["backup"]:
            def _fetch_new_runs() -> list[dict[str, Any]]:
                with psycopg.connect(self.cfg.backup_history_dsn, row_factory=dict_row) as conn:
                    with conn.cursor() as cur:
                        if self._last_backup_id is None:
                            cur.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM backup_runs")
                            self._last_backup_id = int(cur.fetchone()["max_id"])
                            return []
                        cur.execute(
                            """
                            SELECT id, tier, status, error_stage
                            FROM backup_runs
                            WHERE id > %s
                            ORDER BY id ASC
                            LIMIT 20
                            """,
                            (self._last_backup_id,),
                        )
                        return [dict(r) for r in cur.fetchall()]

            alerts: list[AlertPayload] = []
            try:
                rows = await asyncio.to_thread(_fetch_new_runs)
                for row in rows:
                    self._last_backup_id = max(self._last_backup_id or 0, int(row["id"]))
                    tier = str(row.get("tier") or "-")
                    st = str(row.get("status") or "").lower()
                    is_fail = st != "success"
                    fp = _fingerprint("backup", str(row["id"]), tier, st)
                    alert = await self._record_and_maybe_alert(
                        fingerprint=fp,
                        website="-",
                        event_class="BACKUP_AUDIT",
                        category="Backup Monitoring",
                        severity="CRITICAL" if is_fail else "INFO",
                        title=f"Backup Tier {tier} {'GAGAL' if is_fail else 'Berhasil'}",
                        description=f"Backup run #{row['id']} tier={tier} status={st}.",
                        evidence={"run_id": row["id"], "tier": tier, "status": st},
                        source_engine="backup-monitor",
                        recommended_action=(
                            ["Periksa log `journalctl -u backup-bot -n 50` segera."]
                            if is_fail
                            else ["Backup berjalan normal."]
                        ),
                        action_status="FAILED" if is_fail else "SUCCESS",
                    )
                    if alert:
                        alerts.append(alert)
            except Exception as exc:
                logger.debug("Backup status check skipped/error: %s", exc)
            return alerts

