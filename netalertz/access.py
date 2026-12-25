"""Device access control: block/unblock via OS firewall adapters.

A terminal app usually runs on a workstation rather than on the router, so a
local firewall rule only stops traffic that traverses this machine (useful on
a shared hotspot, a Linux gateway, or when combined with router ACLs). Fing's
cloud/router integration is replaced with honest OS adapters plus a demo mode
that simulates the operation. Every failure is reported with the exact
permission or tool requirement instead of failing silently.
"""

from __future__ import annotations

import os
import platform
import re
from typing import Any

from .utils import (
    MACOS,
    WINDOWS,
    normalize_mac,
    now_str,
    run_command,
    which,
)


def _rule_name(mac: str) -> str:
    cleaned = re.sub(r"[^0-9a-zA-Z]+", "-", str(mac or "device").lower()).strip("-")
    return f"fingtu-{cleaned[:48] or 'device'}"


def _pf_anchor(mac: str) -> str:
    return _rule_name(mac).replace("-", "/", 1)


def _admin_shell() -> tuple[list[str], str]:
    """Return a command prefix that runs privileged commands without a prompt."""
    if not WINDOWS:
        try:
            if os.geteuid() == 0:
                return [], ""
        except AttributeError:
            pass
        if which("sudo"):
            return ["sudo", "-n"], "Administrator privileges are required. Enable passwordless sudo for the firewall tool or run FingTUI as root."
        return [], "Administrator privileges are required, but sudo was not found."
    return [], "Administrator privileges are required. Run the terminal as Administrator."


def admin_prefix() -> list[str]:
    """Command prefix for privileged tools; never prompts for a password."""
    return _admin_shell()[0]


PF_ANCHOR_LINE = 'anchor "fingtu/*"'
LOCAL_ONLY = "Only traffic with this computer is blocked; use the router to cut a device off the internet."


class AccessControl:
    """Cross-platform block/unblock adapter with clear capability reporting."""

    def __init__(self, engine) -> None:
        self.engine = engine

    # -------------------------------------------------------------- capability
    def demo_mode(self) -> bool:
        """Whether privileged actions should be simulated."""
        try:
            return bool(self.engine.settings.get_bool("demo_mode"))
        except Exception:
            return False

    def capabilities(self) -> dict[str, Any]:
        """Describe the active firewall backend and whether blocking can work."""
        if self.demo_mode():
            return {
                "backend": "demo",
                "simulated": True,
                "can_block": True,
                "privileged": True,
                "detail": "Demo mode: block/unblock actions are simulated and recorded in the timeline.",
            }
        if WINDOWS:
            admin = False
            try:
                import ctypes

                admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
            except Exception:
                admin = False
            has_netsh = bool(which("netsh"))
            return {
                "backend": "Windows Firewall (netsh)",
                "simulated": False,
                "can_block": bool(has_netsh and admin),
                "privileged": admin,
                "detail": (
                    f"Windows Defender Firewall rules are managed with netsh. {LOCAL_ONLY}"
                    if admin
                    else _admin_shell()[1]
                )
                if has_netsh
                else "netsh was not found on this system.",
            }
        if MACOS:
            has_pf = bool(which("pfctl") or os.path.exists("/sbin/pfctl"))
            prefix, privilege_msg = _admin_shell()
            privileged = not prefix
            # Probe the tool itself: sudoers may allow pfctl and nothing else.
            if prefix:
                code, _, _ = run_command([*prefix, which("pfctl") or "/sbin/pfctl", "-s", "info"], timeout=5)
                privileged = code == 0
            can_block = bool(has_pf and privileged)
            if not has_pf:
                detail = "pfctl was not found on this system."
            elif not privileged:
                detail = privilege_msg
            else:
                detail = (
                    f'{LOCAL_ONLY} Needs `{PF_ANCHOR_LINE}` in /etc/pf.conf.'
                )
            return {
                "backend": "pfctl anchor",
                "simulated": False,
                "can_block": can_block,
                "privileged": privileged,
                "detail": detail,
            }
        # Linux and other Unix with iptables.
        has_iptables = bool(which("iptables"))
        prefix, privilege_msg = _admin_shell()
        privileged = True
        if prefix and has_iptables:
            code, _, _ = run_command([*prefix, "iptables", "-S", "INPUT"], timeout=5)
            privileged = code == 0
        can_block = bool(has_iptables and privileged)
        if not has_iptables:
            detail = "iptables was not found. Install iptables or manage ACLs on your router."
        elif not privileged:
            detail = privilege_msg
        else:
            detail = (
                "Dedicated iptables chain FINGTU filters traffic from/to blocked "
                f"devices until reboot. {LOCAL_ONLY}"
            )
        return {
            "backend": "iptables chain FINGTU",
            "simulated": False,
            "can_block": can_block,
            "privileged": privileged,
            "detail": detail,
        }

    def summary_line(self) -> str:
        """One-line backend summary for headers and status views."""
        caps = self.capabilities()
        state = "ready" if caps["can_block"] else "limited"
        return f"{caps['backend']} · {state}"

    # ----------------------------------------------------------------- helpers
    def _device_ip(self, device: dict) -> str:
        return str(device.get("ip") or "").strip()

    def _stored_rule(self, mac: str) -> dict[str, Any] | None:
        try:
            return self.engine.db.one("SELECT * FROM block_rules WHERE mac=?", (mac,))
        except Exception:
            return None

    def _record_rule(self, mac: str, ip: str, backend: str, source: str) -> None:
        try:
            self.engine.db.x(
                "INSERT INTO block_rules(mac, ip, backend, source, created_at) VALUES (?,?,?,?,?) "
                "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, backend=excluded.backend, "
                "source=excluded.source, created_at=excluded.created_at",
                (mac, ip, backend, source, now_str()),
            )
        except Exception:
            pass

    def _delete_rule(self, mac: str) -> None:
        try:
            self.engine.db.x("DELETE FROM block_rules WHERE mac=?", (mac,))
        except Exception:
            pass

    @staticmethod
    def _result(ok: bool, message: str, backend: str, simulated: bool = False) -> dict[str, Any]:
        return {"ok": ok, "message": message, "backend": backend, "simulated": simulated}

    # ---------------------------------------------------------------- block API
    def block(self, device: dict, source: str = "manual") -> dict[str, Any]:
        """Block a device's traffic using the platform adapter."""
        mac = normalize_mac(device.get("mac")) or str(device.get("mac") or "")
        ip = self._device_ip(device)
        name = str(device.get("name") or mac or "device")
        if not mac:
            return self._result(False, "Device has no identifier to track a block rule.", "none")
        if not ip:
            return self._result(False, "Device has no IP address; wait for a scan before blocking.", "none")

        if self.demo_mode():
            self._record_rule(mac, ip, "demo", source)
            return self._result(
                True,
                f"[demo] {name} ({ip}) blocked — simulated, no host firewall changes were made.",
                "demo",
                simulated=True,
            )

        routed = self.engine.router_result(device, "block", source)
        if routed is not None:
            return routed

        if WINDOWS:
            return self._block_windows(device, mac, ip, name, source)
        if MACOS:
            return self._block_macos(device, mac, ip, name, source)
        return self._block_linux(device, mac, ip, name, source)

    def unblock(self, device: dict) -> dict[str, Any]:
        """Remove a previously installed block rule."""
        mac = normalize_mac(device.get("mac")) or str(device.get("mac") or "")
        stored = self._stored_rule(mac) if mac else None
        ip = (stored or {}).get("ip") or self._device_ip(device)
        name = str(device.get("name") or mac or "device")
        if not mac:
            return self._result(False, "Device has no identifier.", "none")

        if self.demo_mode():
            self._delete_rule(mac)
            return self._result(
                True,
                f"[demo] {name} unblocked — simulated, no host firewall changes were made.",
                "demo",
                simulated=True,
            )

        routed = self.engine.router_result(device, "unblock", "")
        if routed is not None:
            return routed

        if WINDOWS:
            return self._unblock_windows(device, mac, ip, name)
        if MACOS:
            return self._unblock_macos(device, mac, ip, name)
        return self._unblock_linux(device, mac, ip, name)

    # ------------------------------------------------------------------ Linux
    def _priv(self, args: list[str], *, input_text: str | None = None, timeout: float = 10) -> tuple[int, str, str]:
        prefix, message = _admin_shell()
        if not prefix and not WINDOWS:
            try:
                if os.geteuid() != 0:
                    return 126, "", message
            except AttributeError:
                pass
        return run_command([*prefix, *args], timeout=timeout, input_text=input_text)

    def _ensure_iptables_chain(self) -> tuple[bool, str]:
        if not which("iptables"):
            return False, "iptables was not found. Install iptables or manage ACLs on your router."
        code, out, err = self._priv(["iptables", "-S", "FINGTU"])
        if code != 0:
            code, out2, err2 = self._priv(["iptables", "-N", "FINGTU"])
            if code != 0:
                detail = (err2 or err or out2).strip()
                return False, f"Could not create the FINGTU chain: {detail or 'permission denied'}"
        # Checked every time: a chain nobody jumps to blocks nothing.
        for chain in ("INPUT", "OUTPUT", "FORWARD"):
            c, _, _ = self._priv(["iptables", "-C", chain, "-j", "FINGTU"])
            if c != 0:
                c2, _, e2 = self._priv(["iptables", "-I", chain, "1", "-j", "FINGTU"])
                if c2 != 0:
                    return False, f"Could not attach FINGTU to {chain}: {(e2 or '').strip()}"
        return True, ""

    def _block_linux(self, device: dict, mac: str, ip: str, name: str, source: str) -> dict[str, Any]:
        ok, message = self._ensure_iptables_chain()
        if not ok:
            return self._result(False, message, "iptables", False)
        for direction, flag in (("source", "-s"), ("destination", "-d")):
            c, _, _ = self._priv(["iptables", "-C", "FINGTU", flag, ip, "-j", "DROP"])
            if c != 0:
                c2, _, e2 = self._priv(["iptables", "-A", "FINGTU", flag, ip, "-j", "DROP"])
                if c2 != 0:
                    detail = (e2 or "").strip() or "permission denied"
                    return self._result(
                        False,
                        f"Could not block {name} ({ip}): {detail}",
                        "iptables",
                    )
        self._record_rule(mac, ip, "iptables", source)
        return self._result(
            True,
            f"{name} ({ip}) blocked in iptables chain FINGTU — apply until reboot or until unblocked.",
            "iptables",
        )

    def _unblock_linux(self, device: dict, mac: str, ip: str, name: str) -> dict[str, Any]:
        if not which("iptables"):
            self._delete_rule(mac)
            return self._result(False, "iptables was not found; nothing to remove locally.", "iptables")
        if not ip:
            self._delete_rule(mac)
            return self._result(True, f"No stored IP for {name}; nothing to remove.", "iptables")
        code, _, _ = self._priv(["iptables", "-S", "FINGTU"])
        if code != 0:
            # Chain missing means no local block rule exists.
            self._delete_rule(mac)
            return self._result(True, f"No FINGTU chain exists; {name} is not blocked locally.", "iptables")
        removed = 0
        for flag in ("-s", "-d"):
            for _ in range(10):
                c, _, _ = self._priv(["iptables", "-D", "FINGTU", flag, ip, "-j", "DROP"])
                if c != 0:
                    break
                removed += 1
        self._delete_rule(mac)
        if removed:
            return self._result(True, f"{name} ({ip}) unblocked ({removed} rule(s) removed).", "iptables")
        return self._result(True, f"{name} ({ip}) had no active rules.", "iptables")

    # ------------------------------------------------------------------ macOS
    def _block_macos(self, device: dict, mac: str, ip: str, name: str, source: str) -> dict[str, Any]:
        pfctl = which("pfctl") or "/sbin/pfctl"
        prefix, message = _admin_shell()
        admin_args = prefix
        code, out, _ = run_command([*admin_args, pfctl, "-s", "rules"], timeout=6)
        if code != 0:
            return self._result(False, message, "pfctl", False)
        # Without this line pf loads the rules but never evaluates them.
        if PF_ANCHOR_LINE not in out:
            return self._result(
                False,
                f"Not blocked: add `{PF_ANCHOR_LINE}` to /etc/pf.conf and run `sudo pfctl -f /etc/pf.conf`.",
                "pfctl",
            )
        anchor = _pf_anchor(mac)
        rules = f"block drop quick from {ip} to any\nblock drop quick from any to {ip}\n"
        code, out, err = run_command(
            [*admin_args, pfctl, "-a", anchor, "-f", "-"],
            timeout=10,
            input_text=rules,
        )
        if code != 0:
            detail = (err or out).strip() or "permission denied"
            return self._result(False, f"Could not load pf anchor {anchor}: {detail}", "pfctl")
        # Best-effort enable pf; may already be enabled.
        run_command([*admin_args, pfctl, "-E"], timeout=6)
        self._record_rule(mac, ip, "pfctl", source)
        return self._result(
            True,
            f"{name} ({ip}) blocked in pf anchor {anchor}. {LOCAL_ONLY}",
            "pfctl",
        )

    def _unblock_macos(self, device: dict, mac: str, ip: str, name: str) -> dict[str, Any]:
        pfctl = which("pfctl") or "/sbin/pfctl"
        prefix, message = _admin_shell()
        admin_args = prefix
        if prefix:
            code, _, _ = run_command([*prefix, pfctl, "-s", "info"], timeout=5)
            if code != 0:
                return self._result(
                    False,
                    f"Removing the pf anchor needs admin rights: {message}",
                    "pfctl",
                )
        anchor = _pf_anchor(mac)
        code, out, err = run_command(
            [*admin_args, pfctl, "-a", anchor, "-F", "rules"],
            timeout=10,
        )
        if code != 0:
            detail = (err or out).strip() or "permission denied"
            if "not found" in detail.lower() or "no such" in detail.lower() or "does not exist" in detail.lower():
                self._delete_rule(mac)
                return self._result(True, f"No pf anchor rules for {name}; already unblocked.", "pfctl")
            return self._result(False, f"Could not flush pf anchor {anchor}: {detail}", "pfctl")
        self._delete_rule(mac)
        return self._result(True, f"{name} ({ip}) unblocked in pf anchor {anchor}.", "pfctl")

    # ---------------------------------------------------------------- Windows
    def _is_windows_admin(self) -> bool:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False

    def _block_windows(self, device: dict, mac: str, ip: str, name: str, source: str) -> dict[str, Any]:
        if not which("netsh"):
            return self._result(False, "netsh was not found on this system.", "netsh")
        if not self._is_windows_admin():
            return self._result(
                False,
                _admin_shell()[1] + " Re-open the terminal via 'Run as administrator'.",
                "netsh",
            )
        rule = _rule_name(mac)
        for direction in ("in", "out"):
            code, out, err = run_command(
                [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule}",
                    f"dir={direction}",
                    "action=block",
                    f"remoteip={ip}",
                    "profile=any",
                    "enable=yes",
                ],
                timeout=12,
            )
            if code != 0:
                detail = (err or out).strip() or f"netsh exited {code}"
                return self._result(False, f"Could not create Windows Firewall rule {rule}: {detail}", "netsh")
        self._record_rule(mac, ip, "netsh", source)
        return self._result(
            True,
            f"{name} ({ip}) blocked with Windows Firewall rule {rule} (inbound + outbound).",
            "netsh",
        )

    def _unblock_windows(self, device: dict, mac: str, ip: str, name: str) -> dict[str, Any]:
        if not which("netsh"):
            self._delete_rule(mac)
            return self._result(False, "netsh was not found on this system.", "netsh")
        if not self._is_windows_admin():
            return self._result(
                False,
                _admin_shell()[1] + " Re-open the terminal via 'Run as administrator'.",
                "netsh",
            )
        rule = _rule_name(mac)
        code, out, err = run_command(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"],
            timeout=12,
        )
        if code != 0:
            detail = (err or out).strip() or f"netsh exited {code}"
            if "no rules match" in detail.lower() or "not found" in detail.lower():
                self._delete_rule(mac)
                return self._result(True, f"No Windows Firewall rule named {rule}; already unblocked.", "netsh")
            return self._result(False, f"Could not delete rule {rule}: {detail}", "netsh")
        self._delete_rule(mac)
        return self._result(True, f"{name} ({ip}) unblocked (rule {rule} removed).", "netsh")

    # ---------------------------------------------------------------- guidance
    def platform_guidance(self) -> str:
        """Detailed instructions for manual/router-level blocking."""
        system = platform.system()
        if system == "Windows":
            return (
                "Run FingTUI as Administrator to let netsh manage Windows Defender Firewall rules, "
                "or open your router's admin page and add a parental-control/access block for the device MAC."
            )
        if system == "Darwin":
            return (
                "Grant passwordless sudo for /sbin/pfctl and add `anchor \"fingtu/*\"` to /etc/pf.conf "
                "so the per-device anchors are evaluated; otherwise block the device in your router's admin page."
            )
        return (
            "Run FingTUI as root or allow passwordless sudo for iptables to manage the FINGTU chain, "
            "or block the device's MAC in your router's access-control/parental-control settings."
        )
