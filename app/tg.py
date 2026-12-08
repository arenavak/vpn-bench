"""Tiny Telegram sender (stdlib only) with optional socks5:// or http:// proxy, since Telegram is blocked in Iran."""
import base64
import http.client
import json
import socket
import ssl
from urllib.parse import unquote, urlsplit

HOST = "api.telegram.org"


def _socks5(proxy, host, port, timeout):
    s = socket.create_connection((proxy.hostname, proxy.port or 1080), timeout)
    s.settimeout(timeout)
    if proxy.username:  # RFC 1929 username/password
        s.sendall(b"\x05\x01\x02")
        if s.recv(2) != b"\x05\x02":
            raise OSError("socks5 proxy does not accept username/password")
        u, p = unquote(proxy.username).encode(), unquote(proxy.password or "").encode()
        s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        if s.recv(2) != b"\x01\x00":
            raise OSError("socks5 login rejected")
    else:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise OSError("socks5 proxy needs a login: use socks5://user:pass@host:port")
    h = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise OSError(f"socks5 connect failed (code {rep[1] if len(rep) > 1 else '?'})")
    return s


class _Conn(http.client.HTTPSConnection):
    """HTTPS connection whose TCP socket comes from a socks5 proxy."""

    def __init__(self, proxy, timeout):
        super().__init__(HOST, 443, timeout=timeout, context=ssl.create_default_context())
        self._proxy, self._t = proxy, timeout

    def connect(self):
        raw = _socks5(self._proxy, HOST, 443, self._t)
        self.sock = self._context.wrap_socket(raw, server_hostname=HOST)


def _connection(proxy_url, timeout):
    if not proxy_url:
        return http.client.HTTPSConnection(HOST, 443, timeout=timeout)
    p = urlsplit(proxy_url)
    if p.scheme.startswith("socks5"):
        return _Conn(p, timeout)
    c = http.client.HTTPSConnection(p.hostname, p.port or 8080, timeout=timeout)
    hdr = {}
    if p.username:
        cred = f"{unquote(p.username)}:{unquote(p.password or '')}".encode()
        hdr["Proxy-Authorization"] = "Basic " + base64.b64encode(cred).decode()
    c.set_tunnel(HOST, 443, headers=hdr)
    return c


def api(token, method, payload, proxy="", timeout=15):
    c = _connection(proxy, timeout)
    try:
        c.request("POST", f"/bot{token}/{method}", json.dumps(payload), {"Content-Type": "application/json"})
        r = c.getresponse()
        j = json.loads(r.read() or b"{}")
        return bool(j.get("ok")), j.get("description") or f"HTTP {r.status}"
    finally:
        c.close()


def send(token, chat_id, text, proxy=""):
    """Returns (ok, error_text)."""
    if not token or not chat_id:
        return False, "bot token and chat id are required"
    try:
        for i in range(0, len(text), 3900):  # Telegram limit is 4096 chars
            ok, err = api(token, "sendMessage", {"chat_id": chat_id, "text": text[i:i + 3900],
                                                 "disable_web_page_preview": True}, proxy)
            if not ok:
                return False, err
        return True, ""
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"[:200]
