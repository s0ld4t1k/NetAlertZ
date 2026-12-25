"""Block a device on the router itself, so it actually loses the internet.

A local firewall (see :mod:`access`) only filters traffic that reaches this
computer. To cut a device off the whole network you have to tell the router,
and every brand speaks its own undocumented HTTP dialect. This module wraps the
few popular ones behind one small interface.

What is grounded and what is not
--------------------------------
The login crypto and endpoints come from reverse-engineered community clients,
not vendor docs, and they vary by firmware:

* Xiaomi / Redmi (MiWiFi): best documented — nonce + nested SHA-1 login, a
  ``stok`` token, and ``set_mac_filter`` that blocks only WAN. Grounded.
* TP-Link: RSA-encrypted password, ``stok`` token, MAC filtering. Login is
  grounded; the block endpoint path differs across the Archer/EAP web UIs.
* Tenda / D-Link: ``/goform`` and HNAP shapes are plausible but **not verified
  on hardware**. Treat as scaffolds; expect to adjust the endpoint per model.

So the self-test exercises the client logic against a mock server (hashing,
token reuse, request shape), which is all that can be checked without a real
router. Each adapter is marked with a ``ponytail:`` note where it needs a live
device to confirm. Nothing here runs unless the user turns on router blocking
and supplies (or the default table matches) the admin password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookiejar
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

TIMEOUT = 6.0


class RouterError(Exception):
    """Base class for router control failures."""


class RouterUnsupported(RouterError):
    """The router's brand/model is not handled by any adapter."""


class RouterAuthError(RouterError):
    """Login failed — usually a wrong or changed admin password."""


# Brand → ordered default admin logins to try before asking the user. Modern
# firmware forces a password change at setup, so these rarely match; they only
# save a prompt on a freshly reset or never-configured router.
DEFAULT_CREDENTIALS: dict[str, list[tuple[str, str]]] = {
    "tp-link": [("admin", "admin")],
    "xiaomi": [("admin", "admin")],
    "tenda": [("admin", "admin")],
    "d-link": [("admin", ""), ("admin", "admin"), ("Admin", "")],
}

# Vendor/hostname substrings → brand key. Matched case-insensitively.
_BRAND_HINTS = {
    "tp-link": "tp-link",
    "tplink": "tp-link",
    "mercusys": "tp-link",
    "archer": "tp-link",
    "xiaomi": "xiaomi",
    "redmi": "xiaomi",
    "miwifi": "xiaomi",
    "tenda": "tenda",
    "d-link": "d-link",
    "dlink": "d-link",
}


def detect_brand(*hints: str) -> str | None:
    """Return a brand key from vendor/hostname strings, or None if unknown."""
    blob = " ".join(str(h or "") for h in hints).lower()
    for needle, brand in _BRAND_HINTS.items():
        if needle in blob:
            return brand
    return None


def _http(timeout: float) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    """A urllib opener with its own cookie jar (no shared global state)."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "FingTUI-router/1.0")]
    return opener, jar


# --------------------------------------------------------------------- crypto
def _rsa_pkcs1(message: bytes, n: int, e: int) -> str:
    """RSA encrypt one short message with PKCS#1 v1.5 padding → hex."""
    k = (n.bit_length() + 7) // 8
    if len(message) > k - 11:
        raise RouterError("password too long for the router's RSA key")
    pad = bytearray()
    while len(pad) < k - len(message) - 3:
        byte = secrets.token_bytes(1)
        if byte != b"\x00":
            pad += byte
    block = b"\x00\x02" + bytes(pad) + b"\x00" + message
    cipher = pow(int.from_bytes(block, "big"), e, n)
    return cipher.to_bytes(k, "big").hex()


def _rsa_nopad(message: bytes, n: int, e: int) -> str:
    """RSA encrypt with leading-zero padding, as some TP-Link firmwares expect."""
    k = (n.bit_length() + 7) // 8
    block = message.rjust(k, b"\x00")
    cipher = pow(int.from_bytes(block, "big"), e, n)
    return cipher.to_bytes(k, "big").hex()


# --------------------------------------------------------------------- base
class RouterBlocker:
    """One router session. Subclasses implement login/block/unblock."""

    brand = "generic"

    def __init__(self, host: str, username: str, password: str, timeout: float = TIMEOUT) -> None:
        self.host = str(host).strip()
        self.username = username or "admin"
        self.password = password or ""
        self.timeout = timeout
        self.opener, self.jar = _http(timeout)

    def _url(self, path: str) -> str:
        return f"http://{self.host}{path}"

    def _request(self, path: str, data: Any = None, headers: dict | None = None, raw: bool = False) -> str:
        """GET or POST and return the body text. Raises RouterError on transport failure."""
        body = None
        if data is not None:
            body = data if raw else urllib.parse.urlencode(data).encode()
            if isinstance(body, str):
                body = body.encode()
        req = urllib.request.Request(self._url(path), data=body, headers=headers or {})
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            raise RouterError(f"cannot reach {self.host}: {exc}") from exc

    # Subclass contract -----------------------------------------------------
    def login(self) -> None:
        raise NotImplementedError

    def block(self, mac: str) -> None:
        raise NotImplementedError

    def unblock(self, mac: str) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def __enter__(self) -> "RouterBlocker":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# --------------------------------------------------------------------- Xiaomi
class XiaomiBlocker(RouterBlocker):
    """Xiaomi / Redmi (MiWiFi). Blocks WAN access only; device stays on the LAN.

    Login: nonce + SHA1(nonce + SHA1(password + key)); the response carries a
    ``stok`` token reused in every later URL. Grounded in community clients.
    """

    brand = "xiaomi"
    _KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"  # public MiWiFi web key

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.stok = ""

    def _api(self, path: str, params: dict | None = None) -> dict:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        text = self._request(f"/cgi-bin/luci/;stok={self.stok}/api/{path}{query}")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise RouterError(f"unexpected reply from router: {text[:120]}") from exc

    def login(self) -> None:
        info = self._request("/cgi-bin/luci/api/xqsystem/init_info")
        match = re.search(r'"id"\s*:\s*"?([0-9a-fA-F]+)"?', info)
        device_id = match.group(1) if match else "0"
        nonce = f"0_{device_id}_{int(time.time())}_{secrets.randbelow(9000) + 1000}"
        inner = hashlib.sha1((self.password + self._KEY).encode()).hexdigest()
        signed = hashlib.sha1((nonce + inner).encode()).hexdigest()
        text = self._request(
            "/cgi-bin/luci/api/xqsystem/login",
            {"username": self.username, "logtype": "2", "password": signed, "nonce": nonce},
        )
        try:
            self.stok = json.loads(text)["token"]
        except (json.JSONDecodeError, KeyError) as exc:
            raise RouterAuthError("MiWiFi rejected the admin password") from exc

    def _set_wan(self, mac: str, allowed: int) -> None:
        # wan=0 cuts internet, wan=1 restores it; the device keeps its LAN link.
        reply = self._api("xqnetwork/set_mac_filter", {"mac": mac, "wan": allowed})
        if int(reply.get("code", -1)) != 0:
            raise RouterError(f"router refused the change: {reply}")

    def block(self, mac: str) -> None:
        self._set_wan(mac, 0)

    def unblock(self, mac: str) -> None:
        self._set_wan(mac, 1)


# --------------------------------------------------------------------- TP-Link
class TPLinkBlocker(RouterBlocker):
    """TP-Link / Mercusys Archer web UI: RSA login + ``stok`` + MAC filtering.

    ponytail: login is grounded, but the MAC-filter form path varies across
    Archer/EAP firmware. Confirm ``_FILTER_FORM`` on a live unit before trusting.
    """

    brand = "tp-link"
    _FILTER_FORM = "/cgi-bin/luci/;stok={stok}/admin/firewall?form=mac_filter"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.stok = ""

    def _keys(self) -> tuple[int, int]:
        text = self._request(
            "/cgi-bin/luci/;stok=/login?form=keys",
            json.dumps({"method": "do", "login": {"keys": True}}),
            {"Content-Type": "application/json"},
            raw=True,
        )
        pair = json.loads(text).get("data", {}).get("key") or json.loads(text).get("key")
        if not pair or len(pair) != 2:
            raise RouterError("could not read the router's RSA key")
        return int(pair[0], 16), int(pair[1], 16)

    def login(self) -> None:
        n, e = self._keys()
        pw = self.password.encode()
        for encrypt in (_rsa_nopad, _rsa_pkcs1):  # firmwares disagree on padding
            enc = encrypt(pw, n, e)
            text = self._request(
                "/cgi-bin/luci/;stok=/login?form=login",
                json.dumps({"method": "do", "login": {"password": enc}}),
                {"Content-Type": "application/json"},
                raw=True,
            )
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            stok = data.get("stok") or data.get("data", {}).get("stok")
            if stok:
                self.stok = stok
                return
        raise RouterAuthError("TP-Link rejected the admin password")

    def _filter(self, mac: str, operation: str) -> None:
        text = self._request(
            self._FILTER_FORM.format(stok=self.stok),
            json.dumps({"method": operation, "mac_filter": {"mac": mac, "state": "deny"}}),
            {"Content-Type": "application/json"},
            raw=True,
        )
        if '"error_code":0' not in text.replace(" ", "") and '"success":true' not in text.replace(" ", ""):
            raise RouterError(f"router refused the change: {text[:120]}")

    def block(self, mac: str) -> None:
        self._filter(mac, "add")

    def unblock(self, mac: str) -> None:
        self._filter(mac, "remove")


# --------------------------------------------------------------------- Tenda
class TendaBlocker(RouterBlocker):
    """Tenda AC-series web UI: cookie login + ``/goform`` MAC blacklist.

    ponytail: NOT verified on hardware. The login hash and the goform endpoint
    differ between AC firmwares; adjust ``_LOGIN``/``_FILTER`` per model.
    """

    brand = "tenda"
    _LOGIN = "/login/Auth"
    _FILTER = "/goform/setMacFilterCfg"

    def login(self) -> None:
        # Tenda AC hashes the password as base64(md5hex(password)).
        digest = hashlib.md5(self.password.encode()).hexdigest()
        secret = base64.b64encode(digest.encode()).decode()
        self._request(self._LOGIN, {"username": self.username, "password": secret})
        if not list(self.jar):
            raise RouterAuthError("Tenda did not return a session cookie")

    def _filter(self, mac: str, enable: int) -> None:
        text = self._request(
            self._FILTER,
            {"macFilterType": "1", "macList": mac, "enable": str(enable)},
        )
        if "error" in text.lower() and "errCode\":0" not in text:
            raise RouterError(f"router refused the change: {text[:120]}")

    def block(self, mac: str) -> None:
        self._filter(mac, 1)

    def unblock(self, mac: str) -> None:
        self._filter(mac, 0)


# --------------------------------------------------------------------- D-Link
class DLinkBlocker(RouterBlocker):
    """D-Link via HNAP (SOAP over /HNAP1/) with HMAC-MD5 auth.

    ponytail: NOT verified on hardware. HNAP actions for per-device blocking
    differ by model (SetClientInfo / MAC filter); confirm the action name.
    """

    brand = "d-link"
    _NS = "http://purenetworks.com/HNAP1/"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.private_key = ""
        self.login_cookie = ""

    def _soap(self, action: str, body: str) -> str:
        auth = ""
        if self.private_key:
            stamp = str(int(time.time()))
            token = hmac.new(self.private_key.encode(), (stamp + f'"{self._NS}{action}"').encode(), hashlib.md5)
            auth = f"{token.hexdigest().upper()} {stamp}"
        headers = {
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": f'"{self._NS}{action}"',
            "HNAP_AUTH": auth,
        }
        if self.login_cookie:
            headers["Cookie"] = f"uid={self.login_cookie}"
        envelope = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            f'<soap:Body><{action} xmlns="{self._NS}">{body}</{action}></soap:Body></soap:Envelope>'
        )
        return self._request("/HNAP1/", envelope, headers, raw=True)

    def login(self) -> None:
        challenge = self._soap(
            "Login",
            f"<Action>request</Action><Username>{self.username}</Username>"
            "<LoginPassword></LoginPassword><Captcha></Captcha>",
        )
        fields = {tag: re.search(rf"<{tag}>(.*?)</{tag}>", challenge) for tag in ("Challenge", "PublicKey", "Cookie")}
        if not all(fields.values()):
            raise RouterAuthError("D-Link did not return an HNAP challenge")
        challenge_v, public, self.login_cookie = (m.group(1) for m in fields.values())
        self.private_key = hmac.new((public + self.password).encode(), challenge_v.encode(), hashlib.md5).hexdigest().upper()
        login_pw = hmac.new(self.private_key.encode(), challenge_v.encode(), hashlib.md5).hexdigest().upper()
        result = self._soap(
            "Login",
            f"<Action>login</Action><Username>{self.username}</Username>"
            f"<LoginPassword>{login_pw}</LoginPassword><Captcha></Captcha>",
        )
        if "<LoginResult>success</LoginResult>" not in result:
            raise RouterAuthError("D-Link rejected the admin password")

    def _filter(self, mac: str, action: str) -> None:
        result = self._soap("SetClientInfo", f"<MacAddress>{mac}</MacAddress><Type>{action}</Type>")
        if "<SetClientInfoResult>OK</SetClientInfoResult>" not in result:
            raise RouterError(f"router refused the change: {result[:120]}")

    def block(self, mac: str) -> None:
        self._filter(mac, "block")

    def unblock(self, mac: str) -> None:
        self._filter(mac, "unblock")


BLOCKERS: dict[str, type[RouterBlocker]] = {
    "xiaomi": XiaomiBlocker,
    "tp-link": TPLinkBlocker,
    "tenda": TendaBlocker,
    "d-link": DLinkBlocker,
}


def connect(
    host: str, brand: str, password: str = "", username: str = "", timeout: float = TIMEOUT,
) -> RouterBlocker:
    """Return a logged-in blocker for ``host``.

    With a password, that one login is tried. Without, the brand's default
    credentials are tried so a fresh router needs no prompt. Raises
    :class:`RouterUnsupported`, or :class:`RouterAuthError` (so the caller can
    ask the user for the password) when every attempt fails.
    """
    cls = BLOCKERS.get(brand)
    if cls is None:
        raise RouterUnsupported(f"no adapter for brand '{brand}'")
    attempts = [(username or "admin", password)] if password else DEFAULT_CREDENTIALS.get(brand, [])
    if not attempts:
        raise RouterAuthError("router password required")
    last: RouterError = RouterAuthError("router password required")
    for user, pw in attempts:
        blocker = cls(host, user, pw, timeout)
        try:
            blocker.login()
            return blocker
        except RouterAuthError as exc:
            last = exc
            blocker.close()
        except RouterError as exc:
            blocker.close()
            raise exc  # transport error: do not keep trying passwords
    raise last


# ------------------------------------------------------------------- self-test
def _demo() -> None:
    """Check the client logic against mock servers; no real router involved."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    # 1) RSA padding round-trips (TP-Link path). Grow two fixed seeds to the next
    # primes, giving a ~512-bit modulus we can decrypt to confirm the padding.
    def _is_prime(num: int) -> bool:
        if num < 2:
            return False
        for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if num % small == 0:
                return num == small
        d0, r = num - 1, 0
        while d0 % 2 == 0:
            d0, r = d0 // 2, r + 1
        for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            x = pow(base, d0, num)
            if x in (1, num - 1):
                continue
            if all((x := x * x % num) != num - 1 for _ in range(r - 1)):
                return False
        return True

    def _next_prime(num: int) -> int:
        num |= 1
        while not _is_prime(num):
            num += 2
        return num

    q1 = _next_prime(0xC9E2E3B2D8E9F1A3B4C5D6E7F8091A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9)
    q2 = _next_prime(0xD5F6A7B8C9D0E1F2A3B4C5D6E7F8A9B0C1D2E3F4A5B6C7D8E9F0A1B2C3D4E5F7)
    n = q1 * q2
    e = 65537
    d = pow(e, -1, (q1 - 1) * (q2 - 1))
    secret = b"hunter2"
    for encrypt in (_rsa_pkcs1, _rsa_nopad):
        cipher = int(encrypt(secret, n, e), 16)
        plain = pow(cipher, d, n).to_bytes((n.bit_length() + 7) // 8, "big")
        assert plain.endswith(secret), encrypt.__name__
    assert detect_brand("TP-LINK Technologies") == "tp-link"
    assert detect_brand("Redmi AX3000") == "xiaomi"
    assert detect_brand("Some NAS") is None

    # 2) Xiaomi login + block against a mock MiWiFi.
    calls: dict[str, Any] = {}

    class Mock(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, text: str) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(text.encode())

        def do_GET(self) -> None:
            if "init_info" in self.path:
                self._send('{"id":"abc123"}')
            elif "set_mac_filter" in self.path:
                query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                calls["wan"] = query["wan"][0]
                calls["stok_used"] = ";stok=TESTTOKEN/" in self.path
                self._send('{"code":0}')
            else:
                self._send("{}")

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            fields = urllib.parse.parse_qs(body)
            # Verify the password was hashed, not sent in the clear.
            calls["hashed"] = fields["password"][0] != "secret" and len(fields["password"][0]) == 40
            self._send('{"token":"TESTTOKEN"}')

    server = HTTPServer(("127.0.0.1", 0), Mock)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{server.server_port}"
    try:
        with connect(host, "xiaomi", password="secret") as router:
            assert router.stok == "TESTTOKEN"
            router.block("AA:BB:CC:DD:EE:FF")
            assert calls["wan"] == "0" and calls["stok_used"] and calls["hashed"], calls
            router.unblock("AA:BB:CC:DD:EE:FF")
            assert calls["wan"] == "1"
        # Wrong-brand host with no adapter.
        try:
            connect(host, "netgear")
        except RouterUnsupported:
            pass
        else:
            raise AssertionError("expected RouterUnsupported")
    finally:
        server.shutdown()
    print("routers self-test ok")


if __name__ == "__main__":
    _demo()
