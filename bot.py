"""Telegram Bot & Scheduler for IDTOTECH Security Operations Center (SOC)."""

from __future__ import annotations

import asyncio
from datetime import datetime, time as dt_time
from functools import wraps
import logging
from zoneinfo import ZoneInfo

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
)

from config import Config
from db import SOCDatabase
from soc_engine import AlertPayload, SOCEngine

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("soc-bot")


def _esc(text: str) -> str:
    """Escape minimal MarkdownV1 special chars for safe Telegram rendering."""
    for ch in ("_", "*", "`", "["):
        text = text.replace(ch, f"\\{ch}")
    return text


class SOCBotApp:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.tz = ZoneInfo(cfg.timezone)
        self.db = SOCDatabase(cfg.pg_dsn)
        self.engine = SOCEngine(cfg, self.db)

    def is_admin(self, chat_id: int) -> bool:
        return chat_id in self.cfg.admin_chat_ids

    def _menu_keyboard(self) -> InlineKeyboardMarkup:
        return InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("📊 Status SOC", callback_data="cmd:status"),
                    InlineKeyboardButton("🚨 Insiden Open", callback_data="cmd:incidents"),
                ],
                [
                    InlineKeyboardButton("🛡️ Scan FIM & WebShell", callback_data="scan:fim"),
                    InlineKeyboardButton("🔌 Cek Port Baru", callback_data="scan:ports"),
                ],
                [
                    InlineKeyboardButton("📦 Audit Dependency & Vuln", callback_data="scan:deps"),
                    InlineKeyboardButton("💻 Server Health", callback_data="cmd:health"),
                ],
                [
                    InlineKeyboardButton("🔒 Cek SSL & DNS", callback_data="scan:ssl"),
                    InlineKeyboardButton("📅 Rekap Hari Ini", callback_data="cmd:recap"),
                ],
                [
                    InlineKeyboardButton("📋 Kirim Daily Report", callback_data="cmd:report"),
                ],
            ]
        )

    def _format_alert(self, alert: AlertPayload) -> str:
        now_str = datetime.now(self.tz).strftime("%d-%m-%Y %H:%M WIB")
        icon = "🚨" if alert.severity == "CRITICAL" else "⚠️"
        actions = "\n".join(f"- {_esc(a)}" for a in alert.recommended_action) or "- Investigasi lebih lanjut."
        occ_line = f" (x{alert.occurrence_count})" if alert.occurrence_count > 1 else ""
        return (
            f"{icon} *{alert.severity} SECURITY ALERT*\n\n"
            f"*{_esc(alert.title)}*{occ_line}\n\n"
            f"• *Event ID*      : `#{alert.event_id}`\n"
            f"• *Server*        : `{_esc(alert.server_name)}`\n"
            f"• *Domain*        : `{_esc(alert.website)}`\n"
            f"• *IP Sumber*     : `{_esc(alert.source_ip)}`\n"
            f"• *Jenis Ancaman* : {_esc(alert.category)}\n"
            f"• *Severity*      : `{alert.severity}`\n"
            f"• *Rule ID*       : `{_esc(alert.rule_id)}`\n"
            f"• *Endpoint*      : `{_esc(alert.endpoint)}`\n"
            f"• *Status*        : `{_esc(alert.action_status)}`\n"
            f"• *Time*          : `{now_str}`\n\n"
            f"*Recommended Action:*\n{actions}"
        )

    def _format_daily_report(self, payload: dict) -> str:
        status = payload["overall_status"]
        status_icon = "✅" if status == "Aman" else "⚠️"
        return (
            f"🛡️ *DAILY SECURITY REPORT*\n"
            f"_{self.cfg.bot_display_name} · {payload['report_date']}_\n\n"
            f"• *Server dipantau* : `{payload['servers_monitored']}`\n"
            f"• *Website/Project* : `{payload['websites_monitored']}`\n"
            f"• *Percobaan serangan* : `{payload['attack_attempts_count']}`\n"
            f"• *Kerentanan ditemukan* : `{payload['vulnerabilities_count']}`\n"
            f"• *Critical incident (Open)* : `{payload['critical_incidents_count']}`\n"
            f"• *Malware / WebShell* : `{payload['malware_count']}`\n\n"
            f"*Status:* {status_icon} {status}"
        )

    async def _send_alerts(self, app: Application, alerts: list[AlertPayload]) -> None:
        for alert in alerts:
            text = self._format_alert(alert)
            kb = InlineKeyboardMarkup(
                [
                    [
                        InlineKeyboardButton("✅ Ack", callback_data=f"ack:{alert.event_id}"),
                        InlineKeyboardButton("🔒 Resolve", callback_data=f"res:{alert.event_id}"),
                    ]
                ]
            )
            for chat_id in self.cfg.admin_chat_ids:
                try:
                    msg = await app.bot.send_message(
                        chat_id=chat_id,
                        text=text,
                        parse_mode=ParseMode.MARKDOWN,
                        reply_markup=kb,
                    )
                    await asyncio.to_thread(
                        self.db.log_notification,
                        chat_id=chat_id,
                        status="SENT",
                        event_id=alert.event_id,
                        message_id=msg.message_id,
                    )
                except Exception as exc:
                    logger.error("Failed to send Telegram alert to %s: %s", chat_id, exc)
                    await asyncio.to_thread(
                        self.db.log_notification,
                        chat_id=chat_id,
                        status="FAILED",
                        event_id=alert.event_id,
                        error_message=str(exc),
                    )

    async def _send_daily_report(self, app: Application) -> None:
        today = datetime.now(self.tz).date()
        report_id, payload = await asyncio.to_thread(self.db.generate_daily_report, today)
        text = self._format_daily_report(payload)
        for chat_id in self.cfg.admin_chat_ids:
            try:
                msg = await app.bot.send_message(
                    chat_id=chat_id,
                    text=text,
                    parse_mode=ParseMode.MARKDOWN,
                )
                await asyncio.to_thread(
                    self.db.log_notification,
                    chat_id=chat_id,
                    status="SENT",
                    report_id=report_id,
                    message_id=msg.message_id,
                )
            except Exception as exc:
                logger.error("Failed to send daily report to %s: %s", chat_id, exc)
                await asyncio.to_thread(
                    self.db.log_notification,
                    chat_id=chat_id,
                    status="FAILED",
                    report_id=report_id,
                    error_message=str(exc),
                )

    # --- Scheduled Jobs ---
    async def job_watch_logs(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_logs()
        alerts.extend(await self.engine.scan_modsec_audit())
        alerts.extend(await self.engine.scan_fail2ban())
        alerts.extend(await self.engine.scan_backup_status())
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_fim(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_fim_and_webshells()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_ports(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_ports()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_deps_vulns(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_dependencies_and_vulns()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_malware(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_malware_clamav()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_cron_outbound(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_cronjobs()
        alerts.extend(await self.engine.scan_outbound())
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_health(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_server_and_db_health()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_ssl_dns(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_ssl_and_dns()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_patches(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_security_patches()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_weekly_audit(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        alerts = await self.engine.scan_weekly_audit()
        if alerts:
            await self._send_alerts(context.application, alerts)

    async def job_daily_report(self, context: ContextTypes.DEFAULT_TYPE) -> None:
        await self._send_daily_report(context.application)

    # --- Telegram Command Handlers ---
    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        mode = "Detection & Alert Only" if self.cfg.detection_only else "Active"
        await update.effective_message.reply_text(
            f"🛡️ *{self.cfg.bot_display_name}*\n"
            f"Server: `{self.cfg.server_name}`\n"
            f"Mode: `{mode}`\n\n"
            "Pilih aksi di bawah atau gunakan command:\n"
            "`/status` • `/health` • `/incidents` • `/recap_day` • `/ack <id>` • `/resolve <id>` • `/resolve_all` • `/report`\n"
            "`/scan <fim|ports|deps|malware|cron|outbound|ssl|patches|weekly|all>`",
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=self._menu_keyboard(),
        )

    async def cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        summary = await asyncio.to_thread(self.db.get_status_summary)
        sev = summary["open_by_severity"]
        text = (
            f"📊 *Status {self.cfg.bot_display_name}*\n\n"
            f"• Server aktif: `{summary['servers']}`\n"
            f"• Website/Project terdata: `{summary['websites']}`\n"
            f"• Insiden OPEN: "
            f"CRIT `{sev.get('CRITICAL', 0)}` | "
            f"HIGH `{sev.get('HIGH', 0)}` | "
            f"MED `{sev.get('MEDIUM', 0)}` | "
            f"LOW `{sev.get('LOW', 0)}`\n"
        )
        await update.effective_message.reply_text(text, parse_mode=ParseMode.MARKDOWN)

    async def cmd_incidents(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        sev_filter = context.args[0].upper() if context.args else None
        rows = await asyncio.to_thread(self.db.get_open_incidents, sev_filter, 10)
        if not rows:
            await update.effective_message.reply_text("✅ Tidak ada insiden berstatus OPEN.")
            return
        lines = ["🚨 *Daftar Insiden OPEN (Top 10):*\n"]
        for r in rows:
            lines.append(
                f"• `#{r['id']}` [{r['severity']}] *{_esc(r['title'])}* "
                f"(`{_esc(r['website'])}`, x{r['occurrence_count']})"
            )
        await update.effective_message.reply_text(
            "\n".join(lines),
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=InlineKeyboardMarkup(
                [[InlineKeyboardButton("🧹 Resolve Semua (OPEN)", callback_data="cmd:resolve_all")]]
            ),
        )

    async def cmd_ack(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        if not context.args or not context.args[0].isdigit():
            await update.effective_message.reply_text("Format: `/ack <event_id>`", parse_mode=ParseMode.MARKDOWN)
            return
        event_id = int(context.args[0])
        operator = update.effective_user.username or str(update.effective_chat.id)
        ok = await asyncio.to_thread(self.db.ack_incident, event_id, operator)
        msg = f"✅ Insiden `#{event_id}` di-ack oleh @{_esc(operator)}." if ok else f"⚠️ Insiden `#{event_id}` tidak ditemukan atau bukan OPEN."
        await update.effective_message.reply_text(msg, parse_mode=ParseMode.MARKDOWN)

    async def cmd_resolve(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        if not context.args or not context.args[0].isdigit():
            await update.effective_message.reply_text("Format: `/resolve <event_id> [catatan]`", parse_mode=ParseMode.MARKDOWN)
            return
        event_id = int(context.args[0])
        note = " ".join(context.args[1:]) if len(context.args) > 1 else "Resolved via Telegram"
        operator = update.effective_user.username or str(update.effective_chat.id)
        ok = await asyncio.to_thread(self.db.resolve_incident, event_id, operator, note)
        msg = f"🔒 Insiden `#{event_id}` ditutup (RESOLVED)." if ok else f"⚠️ Insiden `#{event_id}` tidak ditemukan atau sudah RESOLVED."
        await update.effective_message.reply_text(msg, parse_mode=ParseMode.MARKDOWN)

    async def cmd_resolve_all(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        sev = context.args[0].upper() if context.args else None
        operator = update.effective_user.username or str(update.effective_chat.id)
        cnt = await asyncio.to_thread(self.db.resolve_all_incidents, operator, sev)
        label = f" severity `{sev}`" if sev else ""
        await update.effective_message.reply_text(
            f"🧹 `{cnt}` insiden{label} ditutup (RESOLVED) oleh @{_esc(operator)}.",
            parse_mode=ParseMode.MARKDOWN,
        )

    async def cmd_health(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        snap = await asyncio.to_thread(self.engine.get_health_snapshot)
        svcs = "\n".join(f"  • `{k}`: `{v}`" for k, v in snap["services"].items()) or "  • (tidak terdeteksi)"
        text = (
            f"💻 *Server Health — {self.cfg.server_name}*\n\n"
            f"• Load Avg (1m / 5m): `{snap['load1']}` / `{snap['load5']}`\n"
            f"• RAM Usage: `{snap['ram_pct']}%`\n"
            f"• Disk Usage (/): `{snap['disk_pct']}%`\n\n"
            f"*Services:*\n{svcs}"
        )
        await update.effective_message.reply_text(text, parse_mode=ParseMode.MARKDOWN)

    async def cmd_report(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        await self._send_daily_report(context.application)

    async def cmd_recap(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        today = datetime.now(self.tz).date()
        recap = await asyncio.to_thread(self.db.get_daily_threat_recap, today)
        sev = recap["by_severity"]
        lines = [
            f"📅 *REKAP ANCAMAN HARIAN ({recap['date']})*",
            f"Server: `{self.cfg.server_name}`\n",
            f"• *Total Event Unik* : `{recap['unique_events']}`",
            f"• *Total Aktivitas*  : `{recap['total_hits']}x`",
            f"• *Severity* : CRIT `{sev.get('CRITICAL', {}).get('cnt', 0)}` | "
            f"HIGH `{sev.get('HIGH', {}).get('cnt', 0)}` | "
            f"MED `{sev.get('MEDIUM', {}).get('cnt', 0)}` | "
            f"LOW/INFO `{sev.get('LOW', {}).get('cnt', 0) + sev.get('INFO', {}).get('cnt', 0)}`\n",
        ]
        if recap["top_categories"]:
            lines.append("*Top Jenis Ancaman:*")
            for c in recap["top_categories"]:
                lines.append(f"  • {_esc(c['category'])}: `{c['cnt']}` event (`{c['hits']}x`)")
            lines.append("")
        if recap["top_domains"]:
            lines.append("*Top Domain Target:*")
            for d_item in recap["top_domains"]:
                lines.append(f"  • `{_esc(d_item['website'])}`: `{d_item['hits']}x`")
            lines.append("")
        if recap["top_ips"]:
            lines.append("*Top IP Penyerang:*")
            for ip_item in recap["top_ips"]:
                lines.append(f"  • `{_esc(ip_item['ip'])}`: `{ip_item['hits']}x`")
        await update.effective_message.reply_text("\n".join(lines), parse_mode=ParseMode.MARKDOWN)

    async def cmd_scan(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_chat or not self.is_admin(update.effective_chat.id):
            return
        target = (context.args[0].lower() if context.args else "all")
        await update.effective_message.reply_text(f"🔍 Menjalankan scan `{target}` (non-destruktif)...", parse_mode=ParseMode.MARKDOWN)
        alerts: list[AlertPayload] = []
        if target in {"fim", "all"}:
            alerts.extend(await self.engine.scan_fim_and_webshells())
        if target in {"ports", "all"}:
            alerts.extend(await self.engine.scan_ports())
        if target in {"deps", "all"}:
            alerts.extend(await self.engine.scan_dependencies_and_vulns())
        if target in {"malware", "all"}:
            alerts.extend(await self.engine.scan_malware_clamav())
        if target in {"cron", "all"}:
            alerts.extend(await self.engine.scan_cronjobs())
        if target in {"outbound", "all"}:
            alerts.extend(await self.engine.scan_outbound())
        if target in {"ssl", "all"}:
            alerts.extend(await self.engine.scan_ssl_and_dns())
        if target in {"patches", "all"}:
            alerts.extend(await self.engine.scan_security_patches())
        if target == "weekly":
            alerts.extend(await self.engine.scan_weekly_audit())

        if alerts:
            await self._send_alerts(context.application, alerts)
        else:
            await update.effective_message.reply_text(f"✅ Scan `{target}` selesai tanpa temuan alert baru.", parse_mode=ParseMode.MARKDOWN)

    async def on_callback(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        if not query or not query.message or not self.is_admin(query.message.chat_id):
            return
        await query.answer()
        data = query.data or ""
        operator = query.from_user.username or str(query.message.chat_id)

        if data == "cmd:status":
            await self.cmd_status(update, context)
        elif data == "cmd:health":
            await self.cmd_health(update, context)
        elif data == "cmd:incidents":
            context.args = []
            await self.cmd_incidents(update, context)
        elif data == "cmd:resolve_all":
            cnt = await asyncio.to_thread(self.db.resolve_all_incidents, operator, None)
            await query.message.reply_text(
                f"🧹 `{cnt}` insiden ditutup (RESOLVED) oleh @{_esc(operator)}.",
                parse_mode=ParseMode.MARKDOWN,
            )
        elif data == "cmd:report":
            await self._send_daily_report(context.application)
        elif data == "cmd:recap":
            await self.cmd_recap(update, context)
        elif data.startswith("scan:"):
            target = data.split(":", 1)[1]
            context.args = [target]
            await self.cmd_scan(update, context)
        elif data.startswith("ack:"):
            eid = int(data.split(":", 1)[1])
            ok = await asyncio.to_thread(self.db.ack_incident, eid, operator)
            if ok:
                try:
                    await query.edit_message_reply_markup(
                        reply_markup=InlineKeyboardMarkup(
                            [[InlineKeyboardButton(f"🔒 Resolve (#{eid})", callback_data=f"res:{eid}")]]
                        )
                    )
                except Exception:
                    pass
            await query.message.reply_text(
                f"✅ Insiden `#{eid}` di-ack oleh @{_esc(operator)}." if ok else f"⚠️ Insiden `#{eid}` sudah diproses.",
                parse_mode=ParseMode.MARKDOWN,
            )
        elif data.startswith("res:"):
            eid = int(data.split(":", 1)[1])
            ok = await asyncio.to_thread(self.db.resolve_incident, eid, operator, "Resolved via button")
            if ok:
                try:
                    await query.edit_message_reply_markup(reply_markup=None)
                except Exception:
                    pass
            await query.message.reply_text(
                f"🔒 Insiden `#{eid}` ditutup (RESOLVED)." if ok else f"⚠️ Insiden `#{eid}` sudah ditutup.",
                parse_mode=ParseMode.MARKDOWN,
            )

    async def post_init(self, app: Application) -> None:
        await self.engine.bootstrap()
        jq = app.job_queue
        if jq is None:
            raise RuntimeError("JobQueue tidak tersedia; pastikan python-telegram-bot[job-queue] terpasang.")

        jq.run_repeating(self.job_watch_logs, interval=self.cfg.log_watch_interval_seconds, first=10)
        jq.run_repeating(self.job_health, interval=self.cfg.health_check_interval_minutes * 60, first=15)
        jq.run_repeating(self.job_fim, interval=self.cfg.fim_check_interval_minutes * 60, first=20)
        jq.run_repeating(self.job_cron_outbound, interval=self.cfg.fim_check_interval_minutes * 60, first=25)
        jq.run_repeating(self.job_ports, interval=self.cfg.port_check_interval_minutes * 60, first=30)
        jq.run_repeating(self.job_ssl_dns, interval=self.cfg.ssl_dns_interval_minutes * 60, first=45)
        jq.run_repeating(self.job_deps_vulns, interval=self.cfg.dependency_audit_interval_hours * 3600, first=60)
        jq.run_repeating(self.job_patches, interval=self.cfg.vuln_scan_interval_hours * 3600, first=90)
        jq.run_daily(
            self.job_malware,
            time=dt_time(hour=self.cfg.malware_scan_hour, minute=0, tzinfo=self.tz),
        )
        jq.run_daily(
            self.job_weekly_audit,
            time=dt_time(hour=3, minute=0, tzinfo=self.tz),
            days=(self.cfg.weekly_audit_day,),
        )
        jq.run_daily(
            self.job_daily_report,
            time=dt_time(hour=self.cfg.daily_report_hour, minute=self.cfg.daily_report_minute, tzinfo=self.tz),
        )
        logger.info("%s started and jobs scheduled.", self.cfg.bot_display_name)


def main() -> None:
    cfg = Config.from_env()
    bot_app = SOCBotApp(cfg)
    app = (
        Application.builder()
        .token(cfg.telegram_bot_token)
        .post_init(bot_app.post_init)
        .build()
    )
    app.add_handler(CommandHandler(["start", "menu"], bot_app.cmd_start))
    app.add_handler(CommandHandler("status", bot_app.cmd_status))
    app.add_handler(CommandHandler("health", bot_app.cmd_health))
    app.add_handler(CommandHandler("incidents", bot_app.cmd_incidents))
    app.add_handler(CommandHandler("ack", bot_app.cmd_ack))
    app.add_handler(CommandHandler("resolve", bot_app.cmd_resolve))
    app.add_handler(CommandHandler("resolve_all", bot_app.cmd_resolve_all))
    app.add_handler(CommandHandler("report", bot_app.cmd_report))
    app.add_handler(CommandHandler(["recap", "recap_day"], bot_app.cmd_recap))
    app.add_handler(CommandHandler("scan", bot_app.cmd_scan))
    app.add_handler(CallbackQueryHandler(bot_app.on_callback))
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
