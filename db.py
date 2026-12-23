"""PostgreSQL persistence layer for IDTOTECH Security Operations Center."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
import json
import logging
from typing import Any, Optional

import psycopg
from psycopg.rows import dict_row

logger = logging.getLogger(__name__)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS servers (
    id SERIAL PRIMARY KEY,
    hostname TEXT UNIQUE NOT NULL,
    provider TEXT NOT NULL DEFAULT 'vps',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS websites (
    id SERIAL PRIMARY KEY,
    server_id INTEGER REFERENCES servers(id) ON DELETE CASCADE,
    domain TEXT UNIQUE NOT NULL,
    stack_type TEXT NOT NULL DEFAULT 'unknown',
    root_path TEXT NOT NULL DEFAULT '',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    server_name TEXT NOT NULL,
    website TEXT NOT NULL DEFAULT '-',
    event_class TEXT NOT NULL,      -- ATTACK_ATTEMPT | VULNERABILITY | COMPROMISE_INDICATOR
    category TEXT NOT NULL,         -- SQL Injection, Web Shell, Brute Force, FIM, etc.
    severity TEXT NOT NULL,         -- CRITICAL | HIGH | MEDIUM | LOW | INFO
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    source_engine TEXT NOT NULL,
    recommended_action JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'OPEN', -- OPEN | ACKNOWLEDGED | RESOLVED | FALSE_POSITIVE
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    acked_by TEXT DEFAULT NULL,
    resolved_note TEXT DEFAULT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_alerted_at TIMESTAMPTZ DEFAULT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_fp_status
    ON security_events (fingerprint, status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_status_sev
    ON security_events (status, severity, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id BIGSERIAL PRIMARY KEY,
    job_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,           -- RUNNING | SUCCESS | FAILED
    findings_count INTEGER NOT NULL DEFAULT 0,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS daily_reports (
    id BIGSERIAL PRIMARY KEY,
    report_date DATE UNIQUE NOT NULL,
    servers_monitored INTEGER NOT NULL DEFAULT 0,
    websites_monitored INTEGER NOT NULL DEFAULT 0,
    attack_attempts_count INTEGER NOT NULL DEFAULT 0,
    vulnerabilities_count INTEGER NOT NULL DEFAULT 0,
    critical_incidents_count INTEGER NOT NULL DEFAULT 0,
    malware_count INTEGER NOT NULL DEFAULT 0,
    overall_status TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    sent_to_telegram_at TIMESTAMPTZ DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS notification_logs (
    id BIGSERIAL PRIMARY KEY,
    event_id BIGINT REFERENCES security_events(id) ON DELETE SET NULL,
    report_id BIGINT REFERENCES daily_reports(id) ON DELETE SET NULL,
    telegram_chat_id BIGINT NOT NULL,
    message_id BIGINT DEFAULT NULL,
    status TEXT NOT NULL,           -- SENT | FAILED
    error_message TEXT DEFAULT NULL,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fim_baselines (
    file_path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    mtime_epoch DOUBLE PRECISION NOT NULL,
    size_bytes BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS port_baselines (
    port_key TEXT PRIMARY KEY,      -- e.g. "tcp:0.0.0.0:443"
    process_name TEXT NOT NULL DEFAULT '',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dns_baselines (
    domain TEXT PRIMARY KEY,
    resolved_ips TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


@dataclass
class RecordedEvent:
    event_id: int
    is_new: bool
    should_alert: bool
    occurrence_count: int


class SOCDatabase:
    """Synchronous PostgreSQL helper (called via asyncio.to_thread from bot/engine)."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def _connect(self) -> psycopg.Connection[Any]:
        return psycopg.connect(self.dsn, row_factory=dict_row)

    def init_schema(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(SCHEMA_SQL)
            conn.commit()
        logger.info("PostgreSQL SOC schema initialized.")

    def upsert_server(self, hostname: str, provider: str) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO servers (hostname, provider, last_seen_at)
                    VALUES (%s, %s, NOW())
                    ON CONFLICT (hostname) DO UPDATE
                    SET provider = EXCLUDED.provider, last_seen_at = NOW(), is_active = TRUE
                    """,
                    (hostname, provider),
                )
            conn.commit()

    def sync_websites(self, server_name: str, websites: list[tuple[str, str, str]]) -> None:
        """Register discovered or configured websites (domain, stack_type, root_path)."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM servers WHERE hostname = %s", (server_name,))
                row = cur.fetchone()
                server_id = row["id"] if row else None
                for domain, stack_type, root_path in websites:
                    cur.execute(
                        """
                        INSERT INTO websites (server_id, domain, stack_type, root_path)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (domain) DO UPDATE
                        SET server_id = EXCLUDED.server_id,
                            stack_type = EXCLUDED.stack_type,
                            root_path = EXCLUDED.root_path,
                            is_active = TRUE
                        """,
                        (server_id, domain, stack_type, root_path),
                    )
            conn.commit()

    def record_event(
        self,
        *,
        fingerprint: str,
        server_name: str,
        website: str,
        event_class: str,
        category: str,
        severity: str,
        title: str,
        description: str,
        evidence: dict[str, Any],
        source_engine: str,
        recommended_action: list[str],
        dedup_minutes: int,
    ) -> RecordedEvent:
        """Insert or deduplicate an OPEN event within dedup_minutes."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, occurrence_count, last_alerted_at
                    FROM security_events
                    WHERE fingerprint = %s AND status = 'OPEN'
                    ORDER BY last_seen_at DESC
                    LIMIT 1
                    """,
                    (fingerprint,),
                )
                existing = cur.fetchone()
                if existing:
                    new_count = int(existing["occurrence_count"]) + 1
                    last_alerted = existing["last_alerted_at"]
                    should_alert = (
                        last_alerted is None
                        or (datetime.now(last_alerted.tzinfo) - last_alerted)
                        >= timedelta(minutes=dedup_minutes)
                    )
                    cur.execute(
                        """
                        UPDATE security_events
                        SET occurrence_count = %s,
                            last_seen_at = NOW(),
                            evidence = %s::jsonb,
                            last_alerted_at = CASE WHEN %s THEN NOW() ELSE last_alerted_at END
                        WHERE id = %s
                        """,
                        (new_count, json.dumps(evidence), should_alert, existing["id"]),
                    )
                    conn.commit()
                    return RecordedEvent(
                        event_id=int(existing["id"]),
                        is_new=False,
                        should_alert=should_alert,
                        occurrence_count=new_count,
                    )

                should_alert = severity in {"CRITICAL", "HIGH"}
                cur.execute(
                    """
                    INSERT INTO security_events (
                        fingerprint, server_name, website, event_class, category,
                        severity, title, description, evidence, source_engine,
                        recommended_action, last_alerted_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s::jsonb,
                            CASE WHEN %s THEN NOW() ELSE NULL END)
                    RETURNING id
                    """,
                    (
                        fingerprint,
                        server_name,
                        website or "-",
                        event_class,
                        category,
                        severity,
                        title,
                        description,
                        json.dumps(evidence),
                        source_engine,
                        json.dumps(recommended_action),
                        should_alert,
                    ),
                )
                new_id = int(cur.fetchone()["id"])
            conn.commit()
            return RecordedEvent(
                event_id=new_id,
                is_new=True,
                should_alert=should_alert,
                occurrence_count=1,
            )

    def start_scan_job(self, job_type: str, target: str) -> int:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO scan_jobs (job_type, target, status)
                    VALUES (%s, %s, 'RUNNING')
                    RETURNING id
                    """,
                    (job_type, target),
                )
                job_id = int(cur.fetchone()["id"])
            conn.commit()
            return job_id

    def finish_scan_job(
        self, job_id: int, status: str, findings_count: int, summary: dict[str, Any]
    ) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE scan_jobs
                    SET status = %s,
                        findings_count = %s,
                        summary = %s::jsonb,
                        finished_at = NOW()
                    WHERE id = %s
                    """,
                    (status, findings_count, json.dumps(summary), job_id),
                )
            conn.commit()

    def get_open_incidents(
        self, severity: Optional[str] = None, limit: int = 15
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                if severity:
                    cur.execute(
                        """
                        SELECT id, server_name, website, event_class, category, severity,
                               title, occurrence_count, last_seen_at, status
                        FROM security_events
                        WHERE status = 'OPEN' AND severity = %s
                        ORDER BY
                            CASE severity
                                WHEN 'CRITICAL' THEN 1
                                WHEN 'HIGH' THEN 2
                                WHEN 'MEDIUM' THEN 3
                                ELSE 4
                            END,
                            last_seen_at DESC
                        LIMIT %s
                        """,
                        (severity.upper(), limit),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id, server_name, website, event_class, category, severity,
                               title, occurrence_count, last_seen_at, status
                        FROM security_events
                        WHERE status = 'OPEN'
                        ORDER BY
                            CASE severity
                                WHEN 'CRITICAL' THEN 1
                                WHEN 'HIGH' THEN 2
                                WHEN 'MEDIUM' THEN 3
                                ELSE 4
                            END,
                            last_seen_at DESC
                        LIMIT %s
                        """,
                        (limit,),
                    )
                return list(cur.fetchall())

    def ack_incident(self, event_id: int, operator: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE security_events
                    SET status = 'ACKNOWLEDGED', acked_by = %s
                    WHERE id = %s AND status = 'OPEN'
                    RETURNING id
                    """,
                    (operator, event_id),
                )
                updated = cur.fetchone() is not None
            conn.commit()
            return updated

    def resolve_all_incidents(self, operator: str, severity: Optional[str] = None) -> int:
        """Bulk-resolve OPEN/ACKNOWLEDGED incidents, optionally filtered by severity."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                if severity:
                    cur.execute(
                        """
                        UPDATE security_events
                        SET status = 'RESOLVED',
                            acked_by = COALESCE(acked_by, %s),
                            resolved_note = 'Bulk resolved via Telegram'
                        WHERE status IN ('OPEN', 'ACKNOWLEDGED') AND severity = %s
                        """,
                        (operator, severity.upper()),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE security_events
                        SET status = 'RESOLVED',
                            acked_by = COALESCE(acked_by, %s),
                            resolved_note = 'Bulk resolved via Telegram'
                        WHERE status IN ('OPEN', 'ACKNOWLEDGED')
                        """,
                        (operator,),
                    )
                count = cur.rowcount or 0
            conn.commit()
            return count

    def resolve_incident(self, event_id: int, operator: str, note: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE security_events
                    SET status = 'RESOLVED',
                        acked_by = COALESCE(acked_by, %s),
                        resolved_note = %s
                    WHERE id = %s AND status IN ('OPEN', 'ACKNOWLEDGED')
                    RETURNING id
                    """,
                    (operator, note or "Resolved via Telegram", event_id),
                )
                updated = cur.fetchone() is not None
            conn.commit()
            return updated

    def resolve_all_incidents(self, operator: str, severity: Optional[str] = None) -> int:
        """Bulk-resolve OPEN/ACKNOWLEDGED incidents, optionally filtered by severity."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                if severity:
                    cur.execute(
                        """
                        UPDATE security_events
                        SET status = 'RESOLVED',
                            acked_by = COALESCE(acked_by, %s),
                            resolved_note = 'Bulk resolved via Telegram'
                        WHERE status IN ('OPEN', 'ACKNOWLEDGED') AND severity = %s
                        """,
                        (operator, severity.upper()),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE security_events
                        SET status = 'RESOLVED',
                            acked_by = COALESCE(acked_by, %s),
                            resolved_note = 'Bulk resolved via Telegram'
                        WHERE status IN ('OPEN', 'ACKNOWLEDGED')
                        """,
                        (operator,),
                    )
                count = cur.rowcount or 0
            conn.commit()
            return count

    def get_status_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS cnt FROM servers WHERE is_active = TRUE")
                servers_cnt = int(cur.fetchone()["cnt"])
                cur.execute("SELECT COUNT(*) AS cnt FROM websites WHERE is_active = TRUE")
                websites_cnt = int(cur.fetchone()["cnt"])
                cur.execute(
                    """
                    SELECT severity, COUNT(*) AS cnt
                    FROM security_events
                    WHERE status = 'OPEN'
                    GROUP BY severity
                    """
                )
                open_by_sev = {r["severity"]: int(r["cnt"]) for r in cur.fetchall()}
                cur.execute(
                    """
                    SELECT job_type, status, findings_count, finished_at
                    FROM scan_jobs
                    ORDER BY started_at DESC
                    LIMIT 5
                    """
                )
                recent_jobs = list(cur.fetchall())
                return {
                    "servers": servers_cnt,
                    "websites": websites_cnt,
                    "open_by_severity": open_by_sev,
                    "recent_jobs": recent_jobs,
                }

    def get_daily_threat_recap(self, target_date: date) -> dict[str, Any]:
        """Return detailed threat recap for target_date from security_events."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(*) AS unique_events,
                           COALESCE(SUM(occurrence_count), 0) AS total_hits
                    FROM security_events
                    WHERE (last_seen_at AT TIME ZONE 'Asia/Jakarta')::date = %s
                    """,
                    (target_date,),
                )
                totals = dict(cur.fetchone())

                cur.execute(
                    """
                    SELECT severity, COUNT(*) AS cnt, COALESCE(SUM(occurrence_count), 0) AS hits
                    FROM security_events
                    WHERE (last_seen_at AT TIME ZONE 'Asia/Jakarta')::date = %s
                    GROUP BY severity
                    """,
                    (target_date,),
                )
                by_severity = {r["severity"]: {"cnt": int(r["cnt"]), "hits": int(r["hits"])} for r in cur.fetchall()}

                cur.execute(
                    """
                    SELECT category, COUNT(*) AS cnt, COALESCE(SUM(occurrence_count), 0) AS hits
                    FROM security_events
                    WHERE (last_seen_at AT TIME ZONE 'Asia/Jakarta')::date = %s
                    GROUP BY category
                    ORDER BY hits DESC
                    LIMIT 8
                    """,
                    (target_date,),
                )
                top_categories = [dict(r) for r in cur.fetchall()]

                cur.execute(
                    """
                    SELECT website, COALESCE(SUM(occurrence_count), 0) AS hits
                    FROM security_events
                    WHERE (last_seen_at AT TIME ZONE 'Asia/Jakarta')::date = %s
                      AND website NOT IN ('-', 'access', 'error', '')
                    GROUP BY website
                    ORDER BY hits DESC
                    LIMIT 5
                    """,
                    (target_date,),
                )
                top_domains = [dict(r) for r in cur.fetchall()]

                cur.execute(
                    """
                    SELECT evidence->>'source_ip' AS ip, COALESCE(SUM(occurrence_count), 0) AS hits
                    FROM security_events
                    WHERE (last_seen_at AT TIME ZONE 'Asia/Jakarta')::date = %s
                      AND COALESCE(evidence->>'source_ip', '') NOT IN ('', '-')
                    GROUP BY evidence->>'source_ip'
                    ORDER BY hits DESC
                    LIMIT 5
                    """,
                    (target_date,),
                )
                top_ips = [dict(r) for r in cur.fetchall()]

                return {
                    "date": target_date.isoformat(),
                    "unique_events": int(totals["unique_events"]),
                    "total_hits": int(totals["total_hits"]),
                    "by_severity": by_severity,
                    "top_categories": top_categories,
                    "top_domains": top_domains,
                    "top_ips": top_ips,
                }

    def generate_daily_report(self, target_date: date) -> tuple[int, dict[str, Any]]:
        """Aggregate 24h metrics from PostgreSQL and store in daily_reports."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS cnt FROM servers WHERE is_active = TRUE")
                servers_cnt = int(cur.fetchone()["cnt"])
                cur.execute("SELECT COUNT(*) AS cnt FROM websites WHERE is_active = TRUE")
                websites_cnt = int(cur.fetchone()["cnt"])

                cur.execute(
                    """
                    SELECT
                        COALESCE(SUM(CASE WHEN event_class = 'ATTACK_ATTEMPT' THEN occurrence_count ELSE 0 END), 0) AS attacks,
                        COALESCE(SUM(CASE WHEN event_class = 'VULNERABILITY' THEN 1 ELSE 0 END), 0) AS vulns,
                        COALESCE(SUM(CASE WHEN severity = 'CRITICAL' AND status = 'OPEN' THEN 1 ELSE 0 END), 0) AS critical_open,
                        COALESCE(SUM(CASE WHEN category ILIKE '%%malware%%' OR category ILIKE '%%web shell%%' THEN 1 ELSE 0 END), 0) AS malware
                    FROM security_events
                    WHERE last_seen_at >= (%s::date - INTERVAL '1 day')
                      AND last_seen_at < (%s::date + INTERVAL '1 day')
                    """,
                    (target_date, target_date),
                )
                stats = cur.fetchone()
                attacks = int(stats["attacks"])
                vulns = int(stats["vulns"])
                critical_open = int(stats["critical_open"])
                malware = int(stats["malware"])

                if critical_open > 0 or malware > 0:
                    overall_status = "CRITICAL — Perlu investigasi segera"
                elif vulns > 0 or attacks > 0:
                    overall_status = "Perlu tindak lanjut"
                else:
                    overall_status = "Aman"

                payload = {
                    "report_date": target_date.isoformat(),
                    "servers_monitored": servers_cnt,
                    "websites_monitored": websites_cnt,
                    "attack_attempts_count": attacks,
                    "vulnerabilities_count": vulns,
                    "critical_incidents_count": critical_open,
                    "malware_count": malware,
                    "overall_status": overall_status,
                }

                cur.execute(
                    """
                    INSERT INTO daily_reports (
                        report_date, servers_monitored, websites_monitored,
                        attack_attempts_count, vulnerabilities_count,
                        critical_incidents_count, malware_count,
                        overall_status, payload, sent_to_telegram_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, NOW())
                    ON CONFLICT (report_date) DO UPDATE
                    SET servers_monitored = EXCLUDED.servers_monitored,
                        websites_monitored = EXCLUDED.websites_monitored,
                        attack_attempts_count = EXCLUDED.attack_attempts_count,
                        vulnerabilities_count = EXCLUDED.vulnerabilities_count,
                        critical_incidents_count = EXCLUDED.critical_incidents_count,
                        malware_count = EXCLUDED.malware_count,
                        overall_status = EXCLUDED.overall_status,
                        payload = EXCLUDED.payload,
                        sent_to_telegram_at = NOW()
                    RETURNING id
                    """,
                    (
                        target_date,
                        servers_cnt,
                        websites_cnt,
                        attacks,
                        vulns,
                        critical_open,
                        malware,
                        overall_status,
                        json.dumps(payload),
                    ),
                )
                report_id = int(cur.fetchone()["id"])
            conn.commit()
            return report_id, payload

    def log_notification(
        self,
        *,
        chat_id: int,
        status: str,
        event_id: Optional[int] = None,
        report_id: Optional[int] = None,
        message_id: Optional[int] = None,
        error_message: Optional[str] = None,
    ) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO notification_logs (
                        event_id, report_id, telegram_chat_id, message_id, status, error_message
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (event_id, report_id, chat_id, message_id, status, error_message),
                )
            conn.commit()

    def get_fim_baselines(self) -> dict[str, dict[str, Any]]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT file_path, sha256, mtime_epoch, size_bytes FROM fim_baselines")
                return {r["file_path"]: dict(r) for r in cur.fetchall()}

    def upsert_fim_baselines(self, entries: list[tuple[str, str, float, int]]) -> None:
        if not entries:
            return
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.executemany(
                    """
                    INSERT INTO fim_baselines (file_path, sha256, mtime_epoch, size_bytes, updated_at)
                    VALUES (%s, %s, %s, %s, NOW())
                    ON CONFLICT (file_path) DO UPDATE
                    SET sha256 = EXCLUDED.sha256,
                        mtime_epoch = EXCLUDED.mtime_epoch,
                        size_bytes = EXCLUDED.size_bytes,
                        updated_at = NOW()
                    """,
                    entries,
                )
            conn.commit()

    def get_known_ports(self) -> set[str]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT port_key FROM port_baselines")
                return {r["port_key"] for r in cur.fetchall()}

    def upsert_ports(self, ports: list[tuple[str, str]]) -> None:
        if not ports:
            return
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.executemany(
                    """
                    INSERT INTO port_baselines (port_key, process_name, last_seen_at)
                    VALUES (%s, %s, NOW())
                    ON CONFLICT (port_key) DO UPDATE
                    SET process_name = EXCLUDED.process_name, last_seen_at = NOW()
                    """,
                    ports,
                )
            conn.commit()

    def get_dns_baselines(self) -> dict[str, str]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT domain, resolved_ips FROM dns_baselines")
                return {r["domain"]: r["resolved_ips"] for r in cur.fetchall()}

    def upsert_dns_baseline(self, domain: str, resolved_ips: str) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO dns_baselines (domain, resolved_ips, updated_at)
                    VALUES (%s, %s, NOW())
                    ON CONFLICT (domain) DO UPDATE
                    SET resolved_ips = EXCLUDED.resolved_ips, updated_at = NOW()
                    """,
                    (domain, resolved_ips),
                )
            conn.commit()

    def check_pg_health(self) -> dict[str, Any]:
        """Inspect PostgreSQL connections and long-running application queries (>30s), excluding pg_dump/autovacuum."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) AS total_conn FROM pg_stat_activity")
                total_conn = int(cur.fetchone()["total_conn"])
                cur.execute(
                    """
                    SELECT datname,
                           EXTRACT(EPOCH FROM (NOW() - query_start))::int AS duration_sec,
                           LEFT(query, 120) AS query_sample
                    FROM pg_stat_activity
                    WHERE state = 'active'
                      AND backend_type = 'client backend'
                      AND query_start IS NOT NULL
                      AND NOW() - query_start > INTERVAL '30 seconds'
                      AND COALESCE(application_name, '') NOT IN ('pg_dump', 'pg_dumpall', 'pg_basebackup')
                      AND query NOT ILIKE '%%pg_stat_activity%%'
                      AND query NOT ILIKE 'COPY %% TO stdout%%'
                    ORDER BY duration_sec DESC
                    LIMIT 3
                    """
                )
                slow_rows = [dict(r) for r in cur.fetchall()]
                return {
                    "total_connections": total_conn,
                    "slow_queries": len(slow_rows),
                    "samples": slow_rows,
                }
