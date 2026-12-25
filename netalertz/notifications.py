"""Alert delivery: local inbox plus webhook, Telegram, SMTP and desktop.

Every channel is optional and configured from Settings → Integrations. A
delivery failure is captured as text instead of raising, so the network
monitor can never crash on a flaky webhook or an unreachable SMTP server.
"""

from __future__ import annotations

import json
import platform
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Any

from .utils import run_command, which


class Notifier:
    """Deliver alerts to the channels enabled in application settings."""

    def __init__(self, engine=None) -> None:
        self.engine = engine

    # ------------------------------------------------------------------ public
    def send(self, alert: dict[str, Any], settings) -> list[dict[str, Any]]:
        """Dispatch ``alert`` to every configured channel.

        Returns a list of ``{channel, ok, detail}`` dictionaries.
        """
        results: list[dict[str, Any]] = []
        title = str(alert.get("title") or "FingTUI alert")
        message = str(alert.get("message") or alert.get("detail") or "")
        severity = str(alert.get("severity") or "info")
        created = str(alert.get("created_at") or "")
        kind = str(alert.get("kind") or "system")
        text = f"[{severity.upper()}] {title}\n{message}".strip()
        payload = {
            "source": "FingTUI",
            "title": title,
            "message": message,
            "severity": severity,
            "kind": kind,
            "created_at": created,
            "network_id": alert.get("network_id"),
            "device_id": alert.get("device_id"),
        }

        webhook = str(self._get(settings, "webhook_url", "") or "").strip()
        if webhook:
            results.append(self._webhook(webhook, payload))

        token = str(self._get(settings, "telegram_token", "") or "").strip()
        chat = str(self._get(settings, "telegram_chat", "") or "").strip()
        if token and chat:
            results.append(self._telegram(token, chat, text))

        to_addr = str(self._get(settings, "alert_email_to", "") or "").strip()
        smtp_host = str(self._get(settings, "smtp_host", "") or "").strip()
        if to_addr and smtp_host:
            results.append(self._email(settings, to_addr, f"FingTUI · {title}", text))

        if self._get(settings, "notify_desktop", False):
            results.append(self._desktop(f"FingTUI · {title}", message))
        return results

    @staticmethod
    def _get(settings, key: str, default: Any = "") -> Any:
        """Read a setting through the typed Settings API when available."""
        if settings is None:
            return default
        try:
            return settings.get(key, default) if not isinstance(default, bool) else settings.get_bool(key, default)
        except Exception:
            try:
                return settings.get(key)
            except Exception:
                return default

    # ----------------------------------------------------------------- channels
    def _webhook(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        channel = "webhook"
        if not url.lower().startswith(("http://", "https://")):
            return {"channel": channel, "ok": False, "detail": "URL must start with http:// or https://"}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "FingTUI/2.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=7) as resp:
                code = getattr(resp, "status", 200)
            return {"channel": channel, "ok": 200 <= int(code) < 300, "detail": f"HTTP {code}"}
        except urllib.error.HTTPError as exc:
            return {"channel": channel, "ok": False, "detail": f"HTTP {exc.code} {exc.reason}"[:200]}
        except Exception as exc:  # URLError, timeout, DNS
            return {"channel": channel, "ok": False, "detail": str(exc)[:200]}

    def _telegram(self, token: str, chat: str, text: str) -> dict[str, Any]:
        channel = "telegram"
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body = urllib.parse.urlencode(
            {"chat_id": chat, "text": text[:4000], "disable_web_page_preview": "true"}
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "FingTUI/2.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                raw = resp.read(4096).decode("utf-8", "replace")
            try:
                ok = bool(json.loads(raw).get("ok"))
            except ValueError:
                ok = True
            return {"channel": channel, "ok": ok, "detail": "sent" if ok else raw[:200]}
        except urllib.error.HTTPError as exc:
            return {"channel": channel, "ok": False, "detail": f"HTTP {exc.code}"}
        except Exception as exc:
            return {"channel": channel, "ok": False, "detail": str(exc)[:200]}

    def _email(self, settings, to_addr: str, subject: str, body: str) -> dict[str, Any]:
        channel = "email"
        host = str(self._get(settings, "smtp_host", "") or "").strip()
        try:
            port = int(self._get(settings, "smtp_port", 587) or 587)
        except (TypeError, ValueError):
            port = 587
        user = str(self._get(settings, "smtp_user", "") or "").strip()
        password = str(self._get(settings, "smtp_password", "") or "")
        starttls = bool(self._get(settings, "smtp_starttls", True))
        sender = user if "@" in user else f"fingtu@{platform.node() or 'localhost'}"
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = to_addr
        msg["Subject"] = subject
        msg.set_content(body)
        try:
            if port == 465:
                context = ssl.create_default_context()
                with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as smtp:
                    if user:
                        smtp.login(user, password)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=10) as smtp:
                    smtp.ehlo()
                    if starttls:
                        try:
                            smtp.starttls(context=ssl.create_default_context())
                            smtp.ehlo()
                        except smtplib.SMTPException:
                            # Server without STARTTLS: continue plain if allowed.
                            pass
                    if user:
                        smtp.login(user, password)
                    smtp.send_message(msg)
            return {"channel": channel, "ok": True, "detail": f"sent to {to_addr}"}
        except Exception as exc:
            return {"channel": channel, "ok": False, "detail": str(exc)[:200]}

    def _desktop(self, title: str, message: str) -> dict[str, Any]:
        channel = "desktop"
        system = platform.system()
        if system == "Linux":
            if not which("notify-send"):
                return {"channel": channel, "ok": False, "detail": "notify-send is not installed"}
            code, _, err = run_command(["notify-send", "-a", "FingTUI", title, message[:400]], timeout=6)
            return {"channel": channel, "ok": code == 0, "detail": "sent" if code == 0 else (err or f"exit {code}")[:200]}
        if system == "Darwin":
            script = (
                f'display notification {json.dumps(message[:400])} '
                f'with title {json.dumps(title)}'
            )
            code, _, err = run_command(["osascript", "-e", script], timeout=6)
            return {"channel": channel, "ok": code == 0, "detail": "sent" if code == 0 else (err or f"exit {code}")[:200]}
        return {
            "channel": channel,
            "ok": False,
            "detail": "Desktop notifications need notify-send (Linux) or osascript (macOS); use webhook/Telegram/email on Windows.",
        }

    # ------------------------------------------------------------------ summary
    def configured_channels(self, settings) -> list[str]:
        """Names of channels that currently have enough configuration to fire."""
        names: list[str] = []
        if str(self._get(settings, "webhook_url", "") or "").strip():
            names.append("webhook")
        if str(self._get(settings, "telegram_token", "") or "").strip() and str(
            self._get(settings, "telegram_chat", "") or ""
        ).strip():
            names.append("telegram")
        if str(self._get(settings, "alert_email_to", "") or "").strip() and str(
            self._get(settings, "smtp_host", "") or ""
        ).strip():
            names.append("email")
        if self._get(settings, "notify_desktop", False):
            names.append("desktop")
        return names
