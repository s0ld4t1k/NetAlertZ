"""Regression tests. Run: python -m unittest discover -s tests

Nothing here scans the network or touches the firewall.
"""

import os
import signal
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

os.environ["FINGTUI_HOME"] = tempfile.mkdtemp(prefix="fingtui-test-")

from netalertz import access, cli, diagnostics, lan_names, scanner  # noqa: E402
from netalertz.config import SETTING_META  # noqa: E402
from netalertz.demo import seed_demo  # noqa: E402
from netalertz.engine import Engine  # noqa: E402
from netalertz.utils import now  # noqa: E402

LAN = {"iface": "en0", "ip": "192.168.1.2", "prefix": 24, "cidr": "192.168.1.0/24",
       "gateway": "192.168.1.1", "mac": "", "ssid": ""}


def host(n, **extra):
    return {"ip": f"192.168.1.{n}", "mac": f"aa:bb:cc:00:00:{n:02x}", "name": f"dev{n}",
            "device_type": "unknown", "ports": {}, **extra}


def clock(minutes):
    return (now() + timedelta(minutes=minutes)).strftime("%H:%M")


class EngineCase(unittest.TestCase):
    def setUp(self):
        for target in ("netalertz.engine.primary_network", "netalertz.scanner.primary_network"):
            patcher = mock.patch(target, return_value=dict(LAN))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.path = Path(tempfile.mkdtemp(dir=os.environ["FINGTUI_HOME"])) / "t.db"
        self.engine = self.open()

    def open(self):
        engine = Engine(self.path)
        engine.settings.set("demo_mode", True)
        self.addCleanup(engine.close)
        return engine

    def scan(self, *records):
        self.engine._reconcile(self.engine.active_network(), list(records), 1)

    def device(self, n=5):
        return self.engine.find_device(f"aa:bb:cc:00:00:{n:02x}")


class Recognition(unittest.TestCase):
    def kind(self, **kwargs):
        return scanner.identify_device(kwargs.pop("ip", "192.168.1.9"), **kwargs)["device_type"]

    def test_types(self):
        self.assertEqual(self.kind(hostname="Johns-iPhone"), "phone")
        self.assertEqual(self.kind(ports={9100: "jetdirect"}), "printer")
        self.assertEqual(self.kind(vendor="Sonos"), "speaker")
        self.assertEqual(self.kind(vendor="Hikvision"), "camera")
        self.assertEqual(self.kind(hostname="cam-front"), "camera")
        self.assertEqual(self.kind(model="AppleTV11,1"), "tv")
        self.assertEqual(self.kind(ip="192.168.1.1", gateway="192.168.1.1", vendor="Huawei"), "router")

    def test_words_inside_words(self):
        self.assertNotEqual(self.kind(vendor="Murata Manufacturing"), "camera")
        self.assertNotEqual(self.kind(hostname="anastasia-pc"), "nas")
        device = {"vendor": "Murata Manufacturing", "device_type": "unknown"}
        self.assertFalse(Engine._is_camera(device)[0])
        self.assertTrue(Engine._is_camera({"vendor": "Ring LLC"})[0])


class Reconcile(EngineCase):
    def test_user_edits_and_deep_ports_survive(self):
        self.scan(host(5))
        self.engine.update_device(self.device()["id"], device_type="laptop", name="Unknown device 7")
        with mock.patch.object(diagnostics, "scan_ports", return_value={5432: "postgres"}):
            self.assertTrue(self.engine.scan_device_ports(self.device()["id"])["ok"])
        self.scan(host(5, device_type="phone", name="other", ports={"22": "ssh"}))
        device = self.device()
        self.assertEqual((device["device_type"], device["name"]), ("laptop", "Unknown device 7"))
        self.assertEqual(device["open_ports"], [22, 5432])
        self.scan(host(5))
        self.assertEqual(self.device()["open_ports"], [5432])  # 22 was checked and is closed

    def test_offline_only_after_three_misses(self):
        self.scan(host(5))
        for expected in ("online", "online", "offline"):
            self.scan()
            self.assertEqual(self.device()["status"], expected)
        self.scan(host(5))
        self.scan()
        self.assertEqual(self.device()["status"], "online")

    def test_alerts_are_batched(self):
        sent = []
        self.engine.notifier.send = lambda alert, settings: sent.append(alert["title"]) or []
        self.scan(*(host(n) for n in range(1, 31)))
        self.assertEqual(len(sent), 1)
        for _ in range(3):
            self.scan()
        self.assertEqual(len(sent), 2)
        self.scan(host(40))
        self.assertEqual(sent[-1], "New device joined: dev40")

    def test_auto_block_spares_baseline_and_router(self):
        self.engine.settings.set("auto_block_unknown", True)
        self.scan(host(5))
        self.scan(host(5), host(6), host(1, is_gateway=True))
        self.assertEqual([self.device(n)["is_blocked"] for n in (5, 6, 1)], [0, 1, 0])

    def test_no_duplicates_without_mac(self):
        self.engine.add_device("NAS", ip="192.168.1.5", device_type="nas")
        self.scan(host(5))
        self.scan(host(5, mac="ip:192.168.1.5"))
        devices = self.engine.list_devices()
        self.assertEqual([(d["name"], d["mac"], d["device_type"]) for d in devices], [("NAS", "aa:bb:cc:00:00:05", "nas")])

    def test_block_follows_address(self):
        self.scan(host(5))
        self.engine.block_device(self.device()["id"])
        self.scan(host(5, ip="192.168.1.77"))
        self.assertEqual(self.engine.block_rules()[0]["ip"], "192.168.1.77")


class Schedules(EngineCase):
    def start(self, device_id):
        _, _, sid = self.engine.add_schedule("kid", "pause", clock(-5), clock(5), device_id=device_id)
        self.engine._enforce_schedules()
        return sid

    def test_delete_and_disable_release(self):
        self.scan(host(5))
        for finish in (self.engine.delete_schedule, self.engine.toggle_schedule):
            sid = self.start(self.device()["id"])
            self.assertEqual(self.device()["is_blocked"], 1)
            finish(sid)
            self.engine._enforce_schedules()
            self.assertEqual(self.device()["is_blocked"], 0)

    def test_restart_releases(self):
        self.scan(host(5))
        self.start(self.device()["id"])
        self.engine.db.x("UPDATE schedules SET start_time=?, end_time=?", (clock(-9), clock(-3)))
        self.engine.close()
        self.engine = self.open()
        self.engine._enforce_schedules()
        self.assertEqual(self.device()["is_blocked"], 0)

    def test_whole_network(self):
        self.scan(host(1), host(5), host(6))
        self.start(0)
        self.assertEqual([self.device(n)["is_blocked"] for n in (1, 5, 6)], [0, 1, 1])
        self.engine.unblock_device(self.device(5)["id"])  # a manual decision sticks
        self.scan(host(1), host(5), host(6), host(7))
        self.engine._enforce_schedules()
        self.assertEqual([self.device(n)["is_blocked"] for n in (5, 7)], [0, 1])

    def test_manual_block_is_not_released(self):
        self.scan(host(5))
        self.engine.block_device(self.device()["id"])
        self.engine._enforce_schedules()
        self.assertEqual(self.device()["is_blocked"], 1)


class Monitoring(EngineCase):
    def test_bootstrap_and_failed_scan_interval(self):
        self.engine._check_outages = lambda: None
        self.engine.settings.set("security_schedule", "off")
        self.engine.scanner.discover = mock.Mock(side_effect=RuntimeError("no network"))
        with self.assertLogs("netalertz", "ERROR"):
            for _ in range(3):
                self.engine._scheduler_tick()
        self.assertEqual(self.engine.scanner.discover.call_count, 1)

    def test_single_scheduler(self):
        self.engine._scheduler_tick = lambda: None
        other = self.open()
        other._scheduler_tick = lambda: None
        self.assertTrue(self.engine.start_scheduler())
        self.assertFalse(other.start_scheduler())
        self.engine.stop_scheduler()
        self.assertTrue(other.start_scheduler())

    def test_audit_detects_gateway(self):
        self.engine.db.x("UPDATE networks SET gateway=''")
        with mock.patch("netalertz.engine.default_gateway", return_value=("192.168.1.1", "en0")), \
                mock.patch.object(diagnostics, "probe_gateway", return_value={}) as probe:
            self.engine.run_security_audit()
        probe.assert_called_once_with("192.168.1.1")


class Persistence(EngineCase):
    def test_api_restarts_and_reset_keeps_token(self):
        with mock.patch("netalertz.api._Server") as server:
            server.return_value.serve_forever = lambda **_: None
            self.assertTrue(self.engine.start_api(18765)[0])
            token = self.engine.settings.get("api_token")
            self.engine.close()
        self.engine = self.open()
        self.assertTrue(self.engine.settings.get("api_enabled"))
        self.engine.reset_settings()
        self.assertEqual(self.engine.settings.get("api_token"), token)

    def test_database_is_private(self):
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_old_schema_is_upgraded(self):
        self.scan(host(5))
        for column in ("custom_fields", "missed_scans"):
            self.engine.db.x(f"ALTER TABLE devices DROP COLUMN {column}")
        self.engine.close()
        self.engine = self.open()
        self.assertEqual(self.device()["custom_fields"], "")

    def test_demo_never_enters_a_real_database(self):
        self.scan(host(5))
        self.assertFalse(seed_demo(self.engine))
        self.assertEqual(len(self.engine.list_devices()), 1)

    def test_legacy_import(self):
        legacy = self.path.with_name("old.db")
        with sqlite3.connect(legacy) as conn:
            conn.execute("CREATE TABLE devices (mac, name, name_source, type, ip, owner)")
            conn.execute("INSERT INTO devices VALUES ('AA:BB:CC:00:00:05','Mine','user','Laptop','192.168.1.5','Ann')")
        conn.close()
        self.assertEqual(self.engine.import_legacy(legacy), 1)
        self.scan(host(5, device_type="phone"))
        self.assertEqual((self.device()["name"], self.device()["device_type"]), ("Mine", "laptop"))

    def test_settings_are_reachable(self):
        hidden = {key for key, meta in SETTING_META.items() if meta.get("internal")}
        self.assertEqual(hidden, {"api_token", "theme", "workspace_role"})


class Headless(EngineCase):
    def test_runs_until_sigterm(self):
        for key in ("scheduled_scans", "monitor_enabled"):
            self.engine.settings.set(key, False)
        for key in ("security_schedule", "camera_schedule"):
            self.engine.settings.set(key, "off")
        self.engine.close()
        proc = subprocess.Popen(
            [sys.executable, "-m", "netalertz", "--headless", "--db", str(self.path)],
            stdout=subprocess.PIPE, text=True, cwd=Path(__file__).parent.parent,
        )
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.kill)
        self.assertIn("monitoring", proc.stdout.readline())
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(10), 0)


class MacFirewall(EngineCase):
    def block(self, rules):
        calls = []

        def run(args, **kwargs):
            calls.append(args)
            return 0, rules if args[-2:] == ["-s", "rules"] else "", ""

        self.engine.settings.set("demo_mode", False)
        self.scan(host(5))
        with mock.patch.multiple(access, WINDOWS=False, MACOS=True, run_command=run, which=lambda name: name):
            return self.engine.block_device(self.device()["id"]), calls

    def test_inactive_anchor_is_not_reported_as_blocked(self):
        result, calls = self.block("block drop all")
        self.assertFalse(result["ok"])
        self.assertFalse(any("-f" in call for call in calls))
        self.assertEqual(self.device()["is_blocked"], 0)

    def test_active_anchor(self):
        result, calls = self.block('anchor "fingtu/*" all')
        self.assertTrue(result["ok"], result)
        self.assertTrue(any("fingtu/aa-bb-cc-00-00-05" in call for call in calls))


class LanNames(unittest.TestCase):
    @staticmethod
    def name(*labels):
        return b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0"

    def record(self, owner, rtype, data):
        return owner + struct.pack("!2HIH", rtype, 1, 60, len(data)) + data

    def test_mdns(self):
        service = self.name("_googlecast", "_tcp", "local")
        instance = b"\x04Cast\xc0\x0c"  # compressed: points at the service name
        txt = b"".join(bytes([len(x)]) + x for x in (b"fn=Living\x1b Room", b"md=Chromecast"))
        packet = struct.pack("!6H", 0, 0x8400, 0, 2, 0, 0)
        packet += self.record(service, 12, instance) + self.record(instance, 16, txt)
        expected = {"name": "Living Room", "model": "Chromecast", "kind": "tv"}
        self.assertEqual(lan_names.parse_mdns(packet), expected)
        for cut in range(len(packet)):
            lan_names.parse_mdns(packet[:cut])  # must not raise

    def test_mdns_compression_loop(self):
        self.assertEqual(lan_names.parse_mdns(struct.pack("!6H", 0, 0, 0, 1, 0, 0) + b"\xc0\x0c"), {})

    def test_upnp(self):
        xml = "<deviceType>x:InternetGatewayDevice:1</deviceType><friendlyName>A &amp; B</friendlyName>"
        self.assertEqual(lan_names.parse_upnp(xml), {"name": "A & B", "kind": "router"})
        with mock.patch("http.client.HTTPConnection") as conn:
            lan_names._fetch_upnp("192.168.1.5", b"LOCATION: http://10.0.0.1/x\r\n")
        conn.assert_not_called()


class Interface(unittest.IsolatedAsyncioTestCase):
    async def test_every_view_with_hostile_names(self):
        from textual.widgets import Input

        from netalertz.tui.app import NAV_IDS, FingTUIApp
        from netalertz.tui.detail import DeviceDetailScreen
        from netalertz.tui.themes import VIEW_COLORS

        path = Path(tempfile.mkdtemp(dir=os.environ["FINGTUI_HOME"])) / "ui.db"
        with Engine(path) as engine:
            seed_demo(engine)
            for table, column in (("devices", "name"), ("events", "title"), ("alerts", "title"), ("networks", "name")):
                engine.db.x(f"UPDATE {table} SET {column}='[/x] [bold'")
        app = FingTUIApp(path, allow_scan=False, demo=True, interval=20)
        async with app.run_test(size=(140, 45)) as pilot:
            for size in ((140, 45), (80, 24)):
                await pilot.resize_terminal(*size)
                for view in NAV_IDS:
                    app.switch_view(view)
                    await pilot.pause()
            app.switch_view("devices")
            await pilot.pause(0.3)
            self.assertGreaterEqual(app.query_one("#dev-search").size.width, 14)

            for theme in ("crt-green", "gruvbox"):  # no view keeps Tokyo Night colours
                app.apply_theme(theme)
                for view in NAV_IDS:
                    app.switch_view(view)
                    await pilot.pause(0.1)
                    svg = app.export_screenshot().lower()
                    self.assertEqual([c for c in VIEW_COLORS if c in svg], [], (theme, view))

            app.switch_view("tools")
            app.query_one("#tools-target", Input).value = "[/x]"
            app.query_one("#view-tools").action_wol()
            await pilot.pause()

            app.switch_view("control")
            await pilot.pause()
            control = app.query_one("#view-control")
            before = len(control._blocks)
            control.action_unblock_device()
            await pilot.pause()
            self.assertEqual(len(control._blocks), before - 1)

            device = app.engine.list_devices()[0]
            app.push_screen(DeviceDetailScreen(app.engine, device["id"]))
            await pilot.pause()
        with Engine(path) as engine:
            self.assertEqual(engine.settings.get("scan_interval"), 300)  # --interval is per session


class FakeBlocker:
    """Stand-in for a router session; records what it was told to do."""

    def __init__(self):
        self.blocked, self.unblocked = [], []

    def block(self, mac):
        self.blocked.append(mac)

    def unblock(self, mac):
        self.unblocked.append(mac)


class RouterUnit(unittest.TestCase):
    def test_self_test(self):
        from netalertz import routers
        routers._demo()  # mock-server login/block + RSA round-trip

    def test_brand_detection(self):
        from netalertz import routers
        self.assertEqual(routers.detect_brand("Xiaomi Communications"), "xiaomi")
        self.assertEqual(routers.detect_brand("TP-LINK Technologies Co."), "tp-link")
        self.assertIsNone(routers.detect_brand("Netgear Inc"))


class Routers(EngineCase):
    def setUp(self):
        super().setUp()
        self.engine.settings.set("demo_mode", False)  # router path is live-only
        self.engine.settings.set("router_block", True)
        self.engine.settings.set("router_brand", "xiaomi")
        self.engine.settings.set("router_host", "10.0.0.1")
        self.fake = FakeBlocker()
        patcher = mock.patch("netalertz.routers.connect", return_value=self.fake)
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)

    def test_block_goes_through_router(self):
        self.scan(host(5))
        result = self.engine.block_device(self.device()["id"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["backend"], "router:xiaomi")
        self.assertIn("no internet", result["message"])
        self.assertEqual(self.fake.blocked, ["aa:bb:cc:00:00:05"])
        self.assertEqual(self.device()["is_blocked"], 1)
        self.engine.unblock_device(self.device()["id"])
        self.assertEqual(self.fake.unblocked, ["aa:bb:cc:00:00:05"])
        self.assertEqual(self.device()["is_blocked"], 0)

    def test_auth_failure_asks_for_password(self):
        from netalertz import routers
        self.connect.side_effect = routers.RouterAuthError("bad password")
        self.scan(host(5))
        result = self.engine.block_device(self.device()["id"])
        self.assertFalse(result["ok"])
        self.assertTrue(result.get("needs_password"))
        self.assertEqual(result.get("brand"), "xiaomi")
        self.assertEqual(self.device()["is_blocked"], 0)

    def test_default_credentials_tried_before_asking(self):
        from netalertz import routers
        self.assertIn("xiaomi", routers.DEFAULT_CREDENTIALS)
        # No password set, but connect() must still be attempted (defaults).
        self.scan(host(5))
        self.engine.block_device(self.device()["id"])
        self.assertEqual(self.connect.call_args.kwargs.get("password"), "")

    def test_gateway_is_never_blocked_via_router(self):
        self.scan(host(1, is_gateway=True))
        # Falls through to the OS adapter instead of the router; connect untouched.
        self.engine.block_device(self.device(1)["id"])
        self.connect.assert_not_called()

    def test_placeholder_mac_cannot_use_router(self):
        self.engine.add_device("Printer", ip="192.168.1.9", device_type="printer")
        result = self.engine.block_device(self.engine.find_device("192.168.1.9")["id"])
        self.assertFalse(result["ok"])
        self.assertIn("real MAC", result["message"])


class Progress(unittest.TestCase):
    def test_scan_fraction_advances_by_phase(self):
        from netalertz.tui.views.dashboard import scan_fraction
        order = ["Starting discovery", "Discovering hosts", "Pinging addresses",
                 "Probing common ports", "Asking devices for their names",
                 "Resolving hostnames", "Probing common ports on 24 host(s)"]
        values = [scan_fraction(text) for text in order]
        self.assertEqual(values, sorted(values))  # never goes backwards
        self.assertTrue(0 < values[0] < values[-1] <= 1)
        self.assertEqual(scan_fraction("something unknown"), 0.5)


class CommandLine(unittest.TestCase):
    def test_demo_uses_its_own_database(self):
        with mock.patch("netalertz.tui.app.FingTUIApp") as app:
            self.assertEqual(cli.main(["--demo"]), 0)
        self.assertEqual(app.call_args.args[0].name, "demo.db")
        self.assertFalse((Path(os.environ["FINGTUI_HOME"]) / "fingtu.db").exists())


if __name__ == "__main__":
    unittest.main()
