# FingTUI

**The network, under your cursor.**

FingTUI is a terminal clone of [Fing](https://www.fing.com/) (free and paid
tiers) rebuilt as a single Python app for Linux, macOS and Windows. It keeps
the Omarchy / old-terminal look: flat dark palettes, heavy and double borders,
ASCII accents and keyboard-first navigation.

No Docker, no browser, no cloud account. Just Python, your terminal and a
local SQLite database.

## What it does

| Fing capability | FingTUI implementation |
| --- | --- |
| **Discovery & recognition** | LAN sweep with `nmap`, ARP cache, `arp-scan`/`fping` when present, plus pure-Python TCP probes. Asks devices for their names over mDNS and SSDP. Normalises MACs, resolves hostnames, looks up vendors from local OUI tables, infers device type/OS/risk and probes common ports. |
| **24/7 monitoring** | Background scheduler checks arrivals, departures, online/offline transitions and internet outages; retention pruning keeps history bounded. |
| **Events, alerts & notifications** | Timeline with alert inbox (read/unread, delete), plus optional desktop notifications, webhook, Telegram, SMTP email and in-app toasts. |
| **People & presence** | Household directory with roles, presence sessions, tracked online time and per-device ownership. |
| **Device control** | Rename, classify, assign owner, favourite, archive, add manually, export CSV, Wake-on-LAN, forget. |
| **Ping, traceroute, DNS, ports** | Tools view with ping, traceroute, DNS lookup, TCP port scanner, port scan on devices and an internet speed test with ISP grade. |
| **Router security audit** | Grades the gateway and risky devices: exposed admin ports, weak services, suspicious endpoints and findings. |
| **Hidden-camera detection** | Scans inventory for camera vendors, ports, names and traffic hints; flags suspected devices for review. |
| **Outage detection** | Periodic connectivity probes record internet outages and downtime duration. |
| **Block / unblock + Auto Block** | Blocks traffic between a device and **this computer** (or everything, when this computer is the gateway). To cut a device off the internet, use the router. Honest OS firewall adapters: Linux `iptables` chain `FINGTU`, macOS `pfctl` anchor `fingtu/*`, Windows `netsh advfirewall` rules. Optionally auto-block unknown devices. Demo mode simulates the action. |
| **Schedules & parental controls** | Time-window pause/block/unblock/notify rules for a device or the whole network. |
| **Reports** | Markdown, HTML, CSV and JSON reports with in-app preview; saved under the exports folder. |
| **Workspaces & members** | Multiple networks with roles (Owner/Admin/Member/Viewer), active-network switching and member management. |
| **Automation & local API** | Token-protected REST API and MCP (JSON-RPC) server on `127.0.0.1`, plus CLI flags for scripted use. |
| **Themes & layout** | Ten dark palettes cycled with `F2`; responsive sidebar/rail and compact layouts for narrow or short terminals. |

## Requirements

- Python **3.10+**
- Textual **8.2.8** (installed from `requirements.txt` / `pyproject.toml`)
- Linux, macOS or Windows
- Optional discovery/diagnostic tools (FingTUI degrades gracefully without them):
  - [`nmap`](https://nmap.org/) — recommended host discovery and MAC/vendor data
  - `arp-scan` and/or `fping` — faster or higher-signal LAN sweeps
  - OS `ping` / `traceroute` / `arp` (or `ip`, `route`, `netsh`) — used when available
  - On Linux, `iptables` + `sudo -n` (or root) for real blocking; macOS `pfctl`; Windows `netsh` run as Administrator

FingTUI never prompts for `sudo` and never fakes privileged actions. When a
firewall backend is unsupported or unprivileged, the UI and API report the
exact reason.

## Quick start

```bash
cd NetAlertZ
./run.sh
```

`run.sh` (POSIX shells) creates `.venv`, installs the pinned dependency and
launches the app. On Windows, use:

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m netalertz
```

Explore without touching the network:

```bash
./run.sh --demo
```

Or install as a command:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
netalertz
```

## Command line

```text
netalertz [options]

  --db PATH          use a specific SQLite database file
  --demo             open a demo network, kept in its own database (demo.db)
  --reset-demo       wipe the demo database (or the --db one) and reseed it
  --headless         monitor in the background without the TUI until stopped
  --scan             run a discovery scan immediately after launch
  --no-scan          disable automatic and scheduled scanning for this session
  --interval SECONDS override the scan interval for this session (minimum 15)
  --version          print the version
  -h, --help         show help
```

Demo mode disables automatic scanning unless `--scan` is also given, so a demo
never generates surprise network traffic.

## Background monitoring

Monitoring stops when the TUI closes. To keep it running, start the headless
monitor; it also serves the local API when that is enabled:

```bash
./run.sh --headless
```

Only one instance monitors a database at a time. A TUI opened beside the
headless monitor shows its data. To start at login, run that command from a
launchd agent (macOS) or a systemd user service (Linux):

```ini
# ~/.config/systemd/user/fingtui.service
[Service]
ExecStart=/path/to/NetAlertZ/run.sh --headless
Restart=on-failure
[Install]
WantedBy=default.target
```

## Keyboard

| Key | Action |
| --- | --- |
| `1` … `0` | Jump to Dashboard, Devices, Timeline, People, Security, Tools, Control, Reports, Networks, Settings |
| `?` / `F1` | Open Help |
| `s` | Run a discovery scan on the active network |
| `r` | Refresh the current view |
| `F2` | Cycle themes: `crt-amber` (default), `crt-green` and ten Omarchy palettes (persisted) |
| `/` | Focus the view's search/filter |
| `Enter` | Open the selected device or act on the selected row |
| `Tab` | Move focus |
| `Esc` | Close a dialog without saving |
| `Ctrl+Q` | Quit |

Per-view shortcuts appear in each toolbar and the footer. Examples: `n` new
device/schedule/person/network; `e` edit/export; `d` delete; `m` add member;
`a` run audit / activate network; `c` camera scan / CSV report; `u` unblock;
`Space` toggles a schedule; in Tools `p` ping, `t` traceroute, `d` DNS, `o`
ports, `w` Wake-on-LAN, `b` speed test; in Reports `m` Markdown, `h` HTML,
`c` CSV, `j` JSON, `g` preview.

## The views

1. **Dashboard** — network head, device KPIs, live alerts, monitoring/API
   health, recent activity, outages and active schedules.
2. **Devices** — searchable inventory with status/type/risk/blocked filters,
   sorting, CSV export, add device and device detail screen (overview,
   activity, presence, sessions, schedules, diagnostics, edit/block/WoL/etc.).
3. **Timeline** — alert inbox with mark-all-read/delete beside the raw event
   stream, with CSV export.
4. **People** — household directory, presence sessions and tracked time.
5. **Security** — router security audit, hidden-camera scan, findings preview
   and outage history.
6. **Tools** — ping, traceroute, DNS lookup, TCP port scan, Wake-on-LAN and
   speed test with ISP rating.
7. **Control** — parental schedules (pause/block/unblock/notify) and blocked
   devices with firewall backend state.
8. **Reports** — generate and preview Markdown, HTML, CSV and JSON reports.
9. **Networks** — multi-network workspaces, active network switch, CIDR/gateway
   settings and members/roles.
10. **Settings** — every preference (discovery, alerts, automation, API,
    interface), storage paths and local API/MCP controls.

## Demo mode

`--demo` seeds a realistic network (30 devices across 2 networks, 6 people,
schedules, presence sessions, events, alerts, audits, camera scans, speed
tests and outages) in `~/.fingtu/demo.db`, apart from your real inventory.
`--reset-demo` wipes and reseeds it. In demo mode firewall block/unblock is
simulated and recorded in the timeline, and all data lives in the local
database only.

```bash
./run.sh --demo            # open the demo database
./run.sh --reset-demo      # wipe and reseed (destructive)
```

## How discovery works

1. **Plan targets** — use the active network's CIDR, or set `Scan target`
   (single IP, hostname or CIDR) in Settings. Auto-detection picks the most
   likely physical LAN interface and de-prioritises VPN/virtual interfaces.
2. **Discover hosts** — prefer `nmap` host discovery when installed; otherwise
   fall back to `arp-scan`, `fping`, pure-Python TCP connect probes and the OS
   ARP/neighbour cache. Duplicate MACs reported on multiple IPs are merged.
3. **Recognise** — normalise MAC addresses, look up vendors from bundled/local
   OUI tables, resolve hostnames when enabled, infer device type/OS and probe
   common TCP ports.
4. **Reconcile** — match existing devices by MAC (or IP when no MAC is
   available), create new ones, mark missing devices offline and emit
   arrival/departure/risk events. A device goes offline after three missed
   scans. The first scan is a baseline with one summary alert, and more than
   three joins or departures in one scan are also combined.
5. **Monitor** — the scheduler enforces parental schedules, probes connectivity
   for outages, runs periodic scans/audits/camera/speed tests and prunes old
   history according to `retention_days`.

## Local API & MCP

Open **Settings → Local API & MCP** and press `t` (or the Start API button).
The server binds to `127.0.0.1` only (default port `8765`) and requires the
configured bearer token on every `/api/*` and `/mcp` request:

```bash
curl -H "Authorization: Bearer $FINGTUI_TOKEN" http://127.0.0.1:8765/api/status
```

The token is masked in Settings; press **Show** to reveal and copy it. The server
can also start automatically when `api_enabled` is on.

REST endpoints:

```text
GET  /api/status
GET  /api/devices?network_id=&status=&search=
GET  /api/events?limit=&network_id=
GET  /api/alerts?limit=&network_id=&unread=1
GET  /api/networks
GET  /api/reports
GET  /api/speedtests
GET  /api/audits
GET  /api/outages

POST /api/scan            {"network_id": 1}
POST /api/block           {"device": "aa:bb:cc:dd:ee:ff"}
POST /api/unblock         {"device": "aa:bb:cc:dd:ee:ff"}
POST /api/report          {"kind": "markdown", "network_id": 1}
POST /api/alerts/read     {"id": 3}            (omit id = mark all read)
POST /api/speedtest       {"network_id": 1}
```

`POST /mcp` speaks JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) with
tools: `get_status`, `list_devices`, `list_networks`, `list_events`,
`list_alerts`, `scan_network`, `block_device`, `unblock_device`,
`generate_report`, `run_speedtest` and `security_audit`. Every request is
logged to the `api_log` table.

## Data and privacy

All state lives in `~/.fingtu` by default (override with `FINGTUI_HOME`, or
the legacy alias `NETALERTZ_HOME`):

| Path | Contents |
| --- | --- |
| `~/.fingtu/fingtu.db` | SQLite database: devices, events, scans, presence, schedules, alerts, reports, block rules, audits, speed tests, settings, API log |
| `~/.fingtu/fingtu.log` | Rotating application log |
| `~/.fingtu/exports/` | Generated reports and CSV exports |

On first run, devices from a NetAlertZ 1.x database at
`~/.netalertz/netalertz.db` are imported; the old file is not changed. Back up FingTUI by
copying `fingtu.db`; there is no external service to restore.

No telemetry leaves the machine unless you configure webhook, Telegram or
SMTP notifications. The API binds to loopback only.

## Themes

Cycle with `F2`; the choice is saved in Settings. Palettes are dark, flat and
high-contrast. CRT phosphor: `crt-amber` (default) and `crt-green`; plus Omarchy
palettes `tokyo-night`, `matte-black`, `gruvbox`, `catppuccin`, `nord`,
`everforest`, `kanagawa`, `rose-pine`, `hackerman`, `afterglow`. For a true CRT
look (glow, curvature, bitmap font) run `./run.sh` inside cool-retro-term; the
font and glow come from the terminal, not the app.

## Blocking a device off the internet (router)

A local firewall only filters traffic through this computer. To cut a device off
the **whole** network, FingTUI can drive the router's own web interface. Turn on
**Block via router** in Settings -> Access control. It then:

1. Detects the router brand from the gateway's vendor (override with
   **Router brand**: `tp-link`, `xiaomi`, `tenda`, `d-link`).
2. Tries the brand's default admin login first; if that fails it asks once for
   the admin password and stores it locally (database is `0600`).
3. Applies the block through the router — on Xiaomi/Redmi it removes only WAN
   access, so the device stays visible but loses the internet.

If the brand is unknown, the login fails, or the device has no real MAC yet, the
action fails with a clear message instead of pretending.

> **Status:** the login and block flows are reverse-engineered from community
> clients, not vendor APIs, and are **validated only against a mock server**, not
> live hardware. Xiaomi/Redmi and TP-Link are the most grounded; Tenda and
> D-Link are scaffolds that likely need per-model endpoint tweaks in
> `netalertz/routers.py`. Only use this on networks you own.

## Privileges & platform notes

- **Linux** — blocking uses the `FINGTU` iptables chain via `sudo -n iptables`
  (or root). Enable passwordless sudo for `iptables` or run as root; otherwise
  the block fails with a clear permission message. Discovery needs no root for
  nmap/ping/TCP probes; ARP/MAC quality improves with `nmap`/`arp-scan`.
- **macOS** — blocking uses `pfctl` anchors and needs the line
  `anchor "fingtu/*"` in `/etc/pf.conf`, otherwise the block is refused; `pfctl` requires root
  (run with `sudo` or configure sudoers). Discovery uses `nmap`/ARP/ping.
- **Windows** — blocking uses `netsh advfirewall` rules named `fingtu-<mac>`
  and requires an Administrator terminal. Discovery uses `ping`, ARP cache
  and optional `nmap`.
- **Unsupported or unprivileged** — actions fail transparently in the UI/API;
  the device is not marked blocked. Use `--demo` to explore block/unblock
  behaviour safely.

## Project layout

```text
netalertz/
├── __init__.py         # FingTUI branding and version
├── cli.py              # argparse entry point
├── config.py           # paths, defaults, setting metadata
├── db.py               # SQLite schema, migrations and legacy backup
├── engine.py           # discovery pipeline, monitoring, alerts, tools, reports, scheduler
├── lan_names.py        # mDNS and SSDP device names
├── scanner.py          # nmap / arp-scan / fping / ARP / TCP discovery backends
├── diagnostics.py      # ping, traceroute, DNS, TCP port scan, speed test
├── access.py           # cross-platform block/unblock firewall adapters
├── notifications.py    # in-app, desktop, webhook, Telegram, SMTP delivery
├── api.py              # local REST API and MCP JSON-RPC server
├── demo.py             # demo dataset
├── utils.py            # networking, formatting, subprocess helpers
└── tui/
    ├── app.py          # shell, navigation, workers, timers, themes
    ├── theme.tcss      # all layout and styling
    ├── themes.py       # colour palettes
    ├── detail.py       # device detail screen
    ├── modals.py       # forms and confirmations
    ├── widgets.py      # sidebar, top bar, cards, footer
    └── views/          # dashboard, devices, timeline, people, security,
                        # tools, control, reports, networks, settings, help
```

## Troubleshooting

**"No network configured" / no scan target** — add or activate a network in
`9 Networks`, or set `Scan target` in Settings. A VPN-only connection may have
no LAN to discover.

**No hosts found** — check that `nmap`, `arp-scan` or `fping` is installed and
on `PATH`. The pure-Python TCP sweep and ARP cache still work without them.

**MAC addresses or vendors are missing** — non-root ARP discovery may not
expose layer-2 data on some platforms. Devices are still tracked by IP, and
`nmap` or an elevated ARP scan improves recognition.

**Block/unblock says permission denied** — see Privileges above. FingTUI will
not silently pretend the rule exists. Demo mode simulates it instead.

**The UI looks cramped** — the layout is responsive: below wide sizes the
sidebar collapses to a compact rail, and narrow/short terminals hide optional
columns and panels. A terminal around 100×30 or larger is recommended.

**Textual import errors** — use the project virtualenv (`.venv/bin/python`) or
run `./run.sh`, which installs the pinned Textual version.

**Reset everything** — stop the app and delete `~/.fingtu/fingtu.db`, or use
`--reset-demo` to restore the demo dataset.

## Development

```bash
python3 -m compileall -q netalertz
.venv/bin/python -m unittest discover -s tests
python3 -m netalertz --demo --no-scan
```

The backend is split into data/engine modules (`engine`, `scanner`,
`diagnostics`, `access`, `api`, `db`, `config`) and presentation under
`netalertz/tui`. Views subclass `BaseView` and implement `refresh_data()`;
`tui/app.py` handles navigation, workers, periodic refresh and theming.
