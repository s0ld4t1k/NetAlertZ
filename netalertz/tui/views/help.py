"""In-app help: FingTUI keyboard map, workflows, Fing feature mapping and CLI."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from ...config import APP_NAME, TAGLINE, VERSION, home, log_path
from .base import BaseView

HELP = """
[b #7aa2f7]FINGTUI[/]  [dim]the network, under your cursor[/]
[i]An Omarchy-flavoured terminal take on Fing — discovery, monitoring, security,
parental controls, diagnostics, reports and a local API/MCP server.[/]

[b]Quick start[/]
[#7aa2f7]1.[/] Press [b]s[/] to discover devices on the active network (add [b]--demo[/] to explore offline).
[#7aa2f7]2.[/] [b]2 Devices[/] — rename, set owner/type, favourite, favourite filters, open detail with Enter.
[#7aa2f7]3.[/] Open a device to ping, port-scan, Wake-on-LAN, block/unblock, archive or forget it.
[#7aa2f7]4.[/] [b]5 Security[/] runs the router audit and hidden-camera scan, and shows outage history.
[#7aa2f7]5.[/] [b]7 Control[/] — parental schedules (pause/block/unblock/notify) and blocked devices.
[#7aa2f7]6.[/] [b]8 Reports[/] generates Markdown, HTML, CSV and JSON exports.

[b]Keyboard[/]
[#7aa2f7]1 … 0[/]    jump between the ten views ([b]1[/b] Dashboard … [b]0[/b] Settings)
[#7aa2f7]? / F1[/]   this help          [#7aa2f7]Esc[/]    close a dialog without saving
[#7aa2f7]s[/]        discovery scan     [#7aa2f7]r[/]      refresh the current view
[#7aa2f7]F2[/]       cycle themes       [#7aa2f7]ctrl+q[/] quit
[#7aa2f7]/[/]        focus search       [#7aa2f7]Enter[/]  open / act on the selected row
[#7aa2f7]Tab[/]      move focus         [#7aa2f7]Space[/]  toggle a switch or schedule
[dim]Per-view keys are shown in each toolbar and footer: n new · e edit · d delete ·
m members · c camera scan · a audit · p ping · t traceroute · o ports · w WoL.[/]

[b]The views[/]
[#7aa2f7]1 Dashboard[/]  network head, KPIs, live alerts, health, activity and outages
[#7aa2f7]2 Devices[/]    searchable inventory with status/type/risk/blocked filters and CSV export
[#7aa2f7]3 Timeline[/]   alert inbox (mark read, delete) beside the raw event stream
[#7aa2f7]4 People[/]     household directory, presence sessions and tracked time
[#7aa2f7]5 Security[/]   router security audits, hidden-camera detection, findings and outages
[#7aa2f7]6 Tools[/]      ping, traceroute, DNS lookup, TCP port scan, WoL and speed test
[#7aa2f7]7 Control[/]    schedules and blocked devices/firewall backend state
[#7aa2f7]8 Reports[/]    generate + preview saved reports
[#7aa2f7]9 Networks[/]   multi-network workspaces, active switch and members/roles
[#7aa2f7]0 Settings[/]   all preferences, storage paths, local API/MCP status

[b]Fing features, locally[/]
[#7aa2f7]Discovery & recognition[/]  ARP/nmap/OS tools with vendor, type, OS, port and risk hints.
[#7aa2f7]24/7 monitoring[/]         periodic monitoring, arrivals/departures, internet outage detection.
[#7aa2f7]Alerts & notifications[/]  alert inbox plus webhook, Telegram, SMTP and desktop toasts.
[#7aa2f7]People & presence[/]      per-person presence time and session history.
[#7aa2f7]Router security audit[/]   grades gateway exposure, weak services and risky ports.
[#7aa2f7]Hidden camera scan[/]     flags camera-like vendors, ports and names for review.
[#7aa2f7]Tools[/]                  ping, traceroute, DNS, port scanner, Wake-on-LAN, speed test + ISP grade.
[#7aa2f7]Access control[/]         block / unblock via host firewall (iptables, pfctl, netsh) or demo simulation.
[#7aa2f7]Schedules[/]              time-window pause/block/unblock/notify rules for devices or whole network.
[#7aa2f7]Reports[/]                Markdown, HTML, CSV and JSON exports with in-app preview.
[#7aa2f7]Workspaces[/]             multiple networks with members and Roles (Owner/Admin/Member/Viewer).
[#7aa2f7]Automation[/]             local REST API and MCP tools at /api and /mcp.

[b]Local API & MCP[/b]
Start the server in [b]Settings → Local API & MCP[/b] (default [b]http://127.0.0.1:8765[/b]).
Every request needs the bearer token shown/generated there: [dim]Authorization: Bearer <token>[/].
Endpoints include /api/status, /api/devices, /api/alerts, /api/scan and /mcp
(JSON-RPC tools for status, devices, alerts, scan, block, report, etc.).

[b]Privileges & demo mode[/b]
Blocking uses the OS firewall (traffic with this computer only). Turn on
[#7aa2f7]Block via router[/] in Settings to cut a device off the whole internet via
the router (TP-Link / Xiaomi-Redmi / Tenda / D-Link; see the README caveats). It reports errors honestly when
unprivileged or unsupported. In demo mode (or with --demo) block actions are
simulated and never touch the host firewall. Diagnostics need ping/traceroute
or fall back to pure-Python TCP connect scans.

[b]Data & privacy[/b]
Everything lives in [dim]~/.fingtu[/dim] (override with [b]FINGTUI_HOME[/b]):
[dim]fingtu.db[/] — SQLite database (devices, history, alerts, reports, API log)
[dim]fingtu.log[/] — rotating file log
[dim]exports/[/] — CSV exports and generated reports
No telemetry leaves your machine unless you configure webhook/Telegram/SMTP.

[b]Command line[/]
[dim]$[/] netalertz                 start with the saved database
[dim]$[/] netalertz --demo          open a demo network (separate database)
[dim]$[/] netalertz --reset-demo    wipe and reload the demo dataset
[dim]$[/] netalertz --headless      monitor in the background without the TUI
[dim]$[/] netalertz --scan          scan immediately after launch
[dim]$[/] netalertz --no-scan       never scan automatically
[dim]$[/] netalertz --db PATH       use a specific database file
[dim]$[/] netalertz --interval 60   override the scan interval in seconds
[dim]$[/] netalertz --version       print the version
"""


class HelpView(BaseView):
    """Static reference documentation."""

    view_id = "help"
    nav_title = "Help"
    nav_subtitle = "keys · workflows · Fing features · CLI"

    auto_refresh = False

    def compose(self) -> ComposeResult:
        """Compose the scrollable help document."""
        yield VerticalScroll(Static(HELP, id="help-body", markup=True), id="help-scroll")
        yield Static(
            f"[dim]{APP_NAME} v{VERSION} · {TAGLINE} · data in {home()} · log {log_path()}[/]",
            classes="hint",
        )

    def refresh_data(self) -> None:
        """Help content is static."""

    def action_refresh(self) -> None:
        """Nothing to refresh."""
        self.notify("Help is already up to date")
