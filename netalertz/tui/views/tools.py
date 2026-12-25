"""Tools: ping, traceroute, DNS, port scan, WoL and speed test."""

from __future__ import annotations

from typing import Any

from rich.markup import escape as safe  # RichLog parses Rich markup
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, LoadingIndicator, RichLog, Static

from ... import diagnostics
from ...engine import Engine
from ..widgets import PlainTable as DataTable, level_color
from .base import BaseView, restore_table_cursor, table_cursor_key


class ToolsView(BaseView):
    """Diagnostic toolbox with output log and speed-test history."""

    view_id = "tools"
    nav_title = "Tools"
    nav_subtitle = "ping · traceroute · DNS · ports · WoL · speed test"

    BINDINGS = [
        Binding("p", "ping", "Ping"),
        Binding("t", "traceroute", "Traceroute"),
        Binding("d", "dns", "DNS"),
        Binding("o", "ports", "Port scan"),
        Binding("w", "wol", "Wake-on-LAN"),
        Binding("b", "speedtest", "Speed test"),
    ]

    def __init__(self, engine: Engine) -> None:
        super().__init__(engine)
        self._speed: list[dict[str, Any]] = []
        self.__busy = ""

    @property
    def _busy(self) -> str:
        return self.__busy

    @_busy.setter
    def _busy(self, label: str) -> None:
        self.__busy = label
        try:
            self.query_one("#tools-busy", Static).update(f"{label}…" if label else "")
            self.query_one("#tools-spin", LoadingIndicator).display = bool(label)
        except Exception:
            pass

    def compose(self) -> ComposeResult:
        """Compose the target toolbar, output log and speed history."""
        with Horizontal(classes="toolbar"):
            yield Static("Tools", classes="toolbar-title")
            yield Input(placeholder="IP, hostname or MAC address…", id="tools-target", classes="search-input")
            yield Button("Ping  p", id="tools-ping", variant="primary")
            yield Button("Trace  t", id="tools-trace")
            yield Button("DNS  d", id="tools-dns")
            yield Button("Ports  o", id="tools-ports")
            yield Button("WoL  w", id="tools-wol")
            yield Button("Speed  b", id="tools-speed")
            yield LoadingIndicator(id="tools-spin")
            yield Static("", id="tools-busy", classes="busy-label")
        with Horizontal(id="tools-split"):
            with Vertical(id="tools-output-panel", classes="panel"):
                yield Static("OUTPUT  [dim]· latest command result[/]", classes="panel-title")
                yield RichLog(id="tools-output", markup=True, wrap=True, highlight=False, max_lines=2000)
            with Vertical(id="tools-history-panel", classes="panel"):
                yield Static("SPEED TEST HISTORY", classes="panel-title")
                yield DataTable(id="speed-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        """Define speed history columns and print a welcome hint."""
        table = self.query_one("#speed-table", DataTable)
        table.add_column("When", width=8)
        table.add_column("Down", width=8)
        table.add_column("Up", width=8)
        table.add_column("Ping", width=6)
        table.add_column("Grade", width=5)
        super().on_mount()
        self.query_one("#tools-output", RichLog).write(
            "[dim]Pick a target above and run ping, traceroute, DNS lookup, TCP port scan "
            "or Wake-on-LAN. Enter a MAC for WoL. Speed test measures against Cloudflare "
            "and stores the result.[/]"
        )

    def refresh_data(self) -> None:
        """Reload speed-test history."""
        rows = self.engine.speed_tests(limit=30, network_id=self.active_network_id())
        self._speed = rows
        table = self.query_one("#speed-table", DataTable)
        previous = table_cursor_key(table)
        table.clear()
        for row in rows:
            ok = bool(row.get("ok"))
            table.add_row(
                Text(str(row.get("ago") or row.get("when") or "—"), style="dim"),
                f"{float(row.get('download_mbps') or 0):.1f}",
                f"{float(row.get('upload_mbps') or 0):.1f}",
                f"{float(row.get('ping_ms') or 0):.0f}",
                Text(str(row.get("grade") or "—"), style=f"bold {level_color('success' if ok else 'error')}"),
                key=str(row.get("id")),
            )
        if not rows:
            table.add_row(
                Text("—", style="dim"), "—", "—", "—",
                Text("No speed tests yet", style="dim"), key="none",
            )
        restore_table_cursor(table, previous)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Run the matching diagnostic."""
        handler = {
            "tools-ping": self.action_ping,
            "tools-trace": self.action_traceroute,
            "tools-dns": self.action_dns,
            "tools-ports": self.action_ports,
            "tools-wol": self.action_wol,
            "tools-speed": self.action_speedtest,
        }.get(event.button.id or "")
        if handler:
            handler()

    def _target(self) -> str:
        return self.query_one("#tools-target", Input).value.strip()

    def _write(self, text: str) -> None:
        """Append one markup line to the output log."""
        self.query_one("#tools-output", RichLog).write(text)

    def _begin(self, label: str) -> bool:
        if self._busy:
            self.notify(f"{self._busy} is still running", "warning")
            return False
        self._busy = label
        return True

    def _finish(self, message: str, severity: str = "information") -> None:
        self._busy = ""
        self.notify(message, severity)

    # ------------------------------------------------------------------ ping
    def action_ping(self) -> None:
        """Ping the target."""
        target = self._target()
        if not target:
            self.notify("Enter an IP or hostname first", "warning")
            return
        if not self._begin("Ping"):
            return
        self._write(f"\n[bold #7aa2f7]▸ ping {safe(target)}[/]")
        self._ping_worker(target)

    @work(thread=True, exclusive=True, group="tools")
    def _ping_worker(self, target: str) -> None:
        try:
            result = diagnostics.ping(target, count=4)
        except Exception as exc:
            result = {"ok": False, "error": str(exc), "raw": ""}
        self.app.call_from_thread(self._ping_done, target, result)

    def _ping_done(self, target: str, result: dict[str, Any]) -> None:
        if result.get("ok"):
            self._write(
                f"[#9ece6a]✓ {safe(target)} replied[/]  avg {result.get('avg_ms')} ms · "
                f"min {result.get('min_ms')} · max {result.get('max_ms')} · "
                f"loss {result.get('loss_pct', 0)}% · ttl {result.get('ttl') or '?'}"
            )
            self._finish(f"Ping {target}: {result.get('avg_ms')} ms")
        else:
            self._write(f"[#f7768e]✗ ping failed[/] {safe(result.get('error') or 'no reply')}")
            self._finish(f"Ping failed: {result.get('error') or 'no reply'}", "error")

    # ------------------------------------------------------------- traceroute
    def action_traceroute(self) -> None:
        """Trace the route to the target."""
        target = self._target()
        if not target:
            self.notify("Enter an IP or hostname first", "warning")
            return
        if not self._begin("Traceroute"):
            return
        self._write(f"\n[bold #7aa2f7]▸ traceroute {safe(target)}[/]")
        self._trace_worker(target)

    @work(thread=True, exclusive=True, group="tools")
    def _trace_worker(self, target: str) -> None:
        try:
            result = diagnostics.traceroute(target)
        except Exception as exc:
            result = {"ok": False, "hops": [], "raw": "", "error": str(exc)}
        self.app.call_from_thread(self._trace_done, target, result)

    def _trace_done(self, target: str, result: dict[str, Any]) -> None:
        hops = result.get("hops") or []
        if result.get("raw"):
            for line in str(result["raw"]).splitlines():
                self._write(f"[dim]{safe(line)}[/]")
        elif hops:
            for hop in hops:
                if isinstance(hop, dict):
                    self._write(
                        f"[#7dcfff]{hop.get('hop', '?'):>2}[/]  {hop.get('host') or hop.get('ip') or '*'}  "
                        f"[dim]{hop.get('ms', '') or ''}[/]"
                    )
                else:
                    self._write(f"[dim]{safe(hop)}[/]")
        else:
            self._write(f"[#f7768e]✗ {safe(result.get('error') or 'no hops discovered')}[/]")
        self._busy = ""
        ok = bool(result.get("ok") or result.get("raw") or hops)
        self.notify(
            f"Traceroute {target}: {len(hops)} hop(s)" if ok else f"Traceroute failed: {result.get('error') or 'no route'}",
            "information" if ok else "error",
        )

    # -------------------------------------------------------------------- DNS
    def action_dns(self) -> None:
        """Resolve the target via DNS."""
        target = self._target()
        if not target:
            self.notify("Enter an IP or hostname first", "warning")
            return
        if not self._begin("DNS lookup"):
            return
        self._write(f"\n[bold #7aa2f7]▸ dns {safe(target)}[/]")
        self._dns_worker(target)

    @work(thread=True, exclusive=True, group="tools")
    def _dns_worker(self, target: str) -> None:
        try:
            result = diagnostics.dns_lookup(target)
        except Exception as exc:
            result = {"answers": [], "error": str(exc)}
        self.app.call_from_thread(self._dns_done, target, result)

    def _dns_done(self, target: str, result: dict[str, Any]) -> None:
        answers = result.get("answers") or []
        if answers:
            self._write(f"[#9ece6a]✓ {safe(target)} →[/] " + ", ".join(safe(a) for a in answers))
            if result.get("canonical"):
                self._write(f"[dim]canonical: {safe(result['canonical'])}[/]")
            if result.get("ptr"):
                self._write(f"[dim]ptr: {safe(result['ptr'])}[/]")
        else:
            self._write(f"[#f7768e]✗ DNS lookup failed: {safe(result.get('error') or 'no records')}[/]")
        if result.get("raw") and not answers:
            for line in str(result["raw"]).splitlines()[:12]:
                self._write(f"[dim]{safe(line)}[/]")
        self._busy = ""
        self.notify(
            f"{target}: {len(answers)} record(s)" if answers else f"DNS failed: {result.get('error') or 'no records'}",
            "information" if answers else "error",
        )

    # --------------------------------------------------------------- port scan
    def action_ports(self) -> None:
        """Scan common TCP ports on the target."""
        target = self._target()
        if not target:
            self.notify("Enter an IPv4 address first", "warning")
            return
        if not self._begin("Port scan"):
            return
        self._write(f"\n[bold #7aa2f7]▸ port scan {safe(target)}[/]")
        self._ports_worker(target)

    @work(thread=True, exclusive=True, group="tools")
    def _ports_worker(self, target: str) -> None:
        try:
            result = diagnostics.port_scan(target)
        except Exception as exc:
            result = {"ports": [], "error": str(exc), "duration_ms": 0}
        self.app.call_from_thread(self._ports_done, target, result)

    def _ports_done(self, target: str, result: dict[str, Any]) -> None:
        ports = result.get("ports") or []
        if result.get("error"):
            self._write(f"[#f7768e]✗ {safe(result['error'])}[/]")
            self._busy = ""
            self.notify(f"Port scan failed: {result['error']}", "error")
            return
        if ports:
            for item in ports:
                self._write(
                    f"[#9ece6a]●[/] [bold]{item.get('port')}[/]/tcp  "
                    f"[dim]{item.get('service') or 'unknown'}[/]"
                )
        else:
            self._write("[dim]No open ports found on the common port set.[/]")
        self._write(f"[dim]Scanned in {result.get('duration_ms', 0)} ms[/]")
        self._busy = ""
        self.notify(f"{target}: {len(ports)} open port(s)")

    # ---------------------------------------------------------------- wake LAN
    def action_wol(self) -> None:
        """Send a Wake-on-LAN magic packet."""
        target = self._target()
        if not target:
            self.notify("Enter a MAC address first", "warning")
            return
        try:
            ok, message = diagnostics.wake_on_lan(target)
        except Exception as exc:
            ok, message = False, str(exc)
        self._write(
            f"\n[bold #7aa2f7]▸ wake-on-lan {safe(target)}[/]\n"
            + (f"[#9ece6a]✓ {safe(message)}[/]" if ok else f"[#f7768e]✗ {safe(message)}[/]")
        )
        self.notify(message, "information" if ok else "error")

    # --------------------------------------------------------------- speedtest
    def action_speedtest(self) -> None:
        """Run an internet speed test in a worker thread."""
        if not self._begin("Speed test"):
            return
        self._write("\n[bold #7aa2f7]▸ speed test against Cloudflare[/]")
        self._speed_worker(self.active_network_id())

    @work(thread=True, exclusive=True, group="tools")
    def _speed_worker(self, network_id: int | None) -> None:
        def progress(message: str) -> None:
            try:
                self.app.call_from_thread(self._write, f"[dim]… {message}[/]")
            except Exception:
                pass

        try:
            row = self.engine.run_speedtest(trigger="manual", network_id=network_id, progress=progress)
        except Exception as exc:
            row = {"ok": False, "error": str(exc), "status": "error"}
        self.app.call_from_thread(self._speed_done, row)

    def _speed_done(self, row: dict[str, Any]) -> None:
        self._busy = ""
        if row.get("ok") or str(row.get("status") or "") in {"ok", "partial"}:
            self._write(
                f"[#9ece6a]✓ Download {float(row.get('download_mbps') or 0):.1f} Mbps · "
                f"Upload {float(row.get('upload_mbps') or 0):.1f} Mbps · "
                f"Ping {float(row.get('ping_ms') or 0):.0f} ms[/]  "
                f"[dim]{safe(row.get('isp') or '')} · grade {row.get('grade') or '?'} "
                f"{row.get('rating') or ''}[/]"
            )
            self.notify(
                f"Speed test: {float(row.get('download_mbps') or 0):.1f}↓ / "
                f"{float(row.get('upload_mbps') or 0):.1f}↑ Mbps"
            )
        else:
            self._write(f"[#f7768e]✗ Speed test failed: {safe(row.get('error') or 'no result')}[/]")
            self.notify(f"Speed test failed: {row.get('error') or 'no result'}", "error")
        self.refresh_data()
        self.refresh_chrome()
