"""Test engine: runs xray per config, HTTP-relay pings, geo lookup, speed tests."""
import http.client
import json
import math
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

def _find_xray():
    if os.environ.get("XRAY_BIN"):
        return os.environ["XRAY_BIN"]
    here = os.path.dirname(os.path.abspath(__file__))
    exe = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else here
    for d in (exe, os.path.join(here, ".."), here, "/usr/local/bin"):
        for n in ("xray", "xray.exe"):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return os.path.abspath(p)
    return "xray"


XRAY = _find_xray()
_CTX = ssl.create_default_context()


class Stopped(Exception):
    pass


# ---------- xray process ----------
def dns_list(o):
    return [x.strip() for x in (o.get("dns_servers") or "").replace(";", ",").replace(" ", ",").split(",") if x.strip()]


def make_config(outbound, port, o=None):
    """xray config with one local HTTP inbound; `o` carries the panel settings (dns, ip version, tls, log)."""
    o = o or {}
    out = json.loads(json.dumps(outbound))
    out["tag"] = "proxy"
    ss = out.get("streamSettings")
    if o.get("allow_insecure") and ss and ss.get("security") == "tls":
        ss["tlsSettings"]["allowInsecure"] = True
    dns = dns_list(o)
    ipv4 = o.get("ip_version") == "ipv4"
    cfg = {"log": {"loglevel": o.get("xray_loglevel", "warning")},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http",
                         "settings": {"allowTransparent": False}}],
           "outbounds": [out]}
    if dns or ipv4:
        # resolve the server's own domain through xray's DNS client (UseIP) instead of the system resolver
        out.setdefault("streamSettings", {}).setdefault("sockopt", {})["domainStrategy"] = "UseIPv4" if ipv4 else "UseIP"
    if dns:
        cfg["dns"] = {"servers": [{"address": d} for d in dns], "tag": "dns_in",
                      "queryStrategy": "UseIPv4" if ipv4 else "UseIP"}
        # DNS queries must not go through the proxy under test, or its own domain could never resolve
        cfg["outbounds"].append({"tag": "direct", "protocol": "freedom"})
        cfg["routing"] = {"rules": [{"type": "field", "inboundTag": ["dns_in"], "outboundTag": "direct"}]}
    return cfg


class Xray:
    def __init__(self, outbound, port, opts=None):
        self.port = port
        self.cfg = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(make_config(outbound, port, opts), self.cfg)
        self.cfg.close()
        self.log = tempfile.NamedTemporaryFile("w+", suffix=".log", delete=False)
        self.proc = None

    def __enter__(self):
        self.proc = subprocess.Popen([XRAY, "run", "-c", self.cfg.name], stdout=self.log, stderr=subprocess.STDOUT)
        end = time.time() + 8
        while time.time() < end:
            if self.proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.3).close()
                return self
            except OSError:
                time.sleep(0.1)
        err = self._log()
        self.__exit__()
        raise RuntimeError("xray failed to start: " + (err[-200:] or "timeout"))

    def _log(self):
        try:
            self.log.flush()
            with open(self.log.name, errors="replace") as f:
                return " ".join(f.read().split())
        except Exception:
            return ""

    def __exit__(self, *a):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        for f in (self.cfg.name, self.log.name):
            try:
                os.unlink(f)
            except OSError:
                pass


# ---------- helpers ----------
def _v4(host):
    # A-record only: the default getaddrinfo also asks for AAAA, and resolvers that drop AAAA queries add a
    # fixed ~5 s stall to every fresh connection, which would be misreported as network latency
    return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]


class _Direct4(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.create_connection((_v4(self.host), self.port), self.timeout)


class _Direct4S(http.client.HTTPSConnection):
    def connect(self):
        raw = socket.create_connection((_v4(self.host), self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def open_conn(port, url, timeout):
    """Connection that goes through the local xray HTTP proxy; returns (conn, request_target).
    port=None means no proxy at all: a direct connection, used to measure the host's own network."""
    u = urlsplit(url)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    if port is None:
        if u.scheme == "https":
            return _Direct4S(u.hostname, u.port or 443, timeout=timeout, context=_CTX), path
        return _Direct4(u.hostname, u.port or 80, timeout=timeout), path
    if u.scheme == "https":
        c = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=_CTX)
        c.set_tunnel(u.hostname, u.port or 443)
        return c, (u.path or "/") + ("?" + u.query if u.query else "")
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    return c, url


def BROWSER_HEADERS(url):
    u = urlsplit(url)
    origin = f"{u.scheme}://{u.netloc}"
    return {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36",
            "Referer": origin + "/", "Origin": origin, "Accept": "*/*"}


def percentile(sv, p):
    if not sv:
        return None
    k = (len(sv) - 1) * p / 100
    f, c = math.floor(k), math.ceil(k)
    return sv[f] + (sv[c] - sv[f]) * (k - f)


def summarize(samples, sent):
    ok = sorted(s for s in samples if s is not None)
    r = lambda v: None if v is None else round(v, 1)
    st = {"sent": sent, "ok": len(ok), "loss": round(100 * (sent - len(ok)) / sent, 1) if sent else 100.0}
    if ok:
        mean = sum(ok) / len(ok)
        st.update(min=r(ok[0]), avg=r(mean), p50=r(percentile(ok, 50)), p90=r(percentile(ok, 90)),
                  p95=r(percentile(ok, 95)), p99=r(percentile(ok, 99)), max=r(ok[-1]),
                  jitter=r(math.sqrt(sum((x - mean) ** 2 for x in ok) / len(ok))))
    return st


def flag(cc):
    if cc and len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())
    return ""


# ---------- tests ----------
def ping_once(port, url, timeout):
    conn, target = open_conn(port, url, timeout)
    try:
        t = time.perf_counter()
        conn.request("GET", target, headers={"Connection": "close", "User-Agent": "vpn-bench"})
        r = conn.getresponse()
        r.read(256)
        dt = (time.perf_counter() - t) * 1000
        if r.status not in (200, 204):
            raise RuntimeError(f"HTTP {r.status}")
        return dt
    finally:
        conn.close()


def run_pings(port, p, stop, on_progress):
    samples, last_err = [], ""
    for i in range(p["pings"]):
        if stop.is_set():
            raise Stopped()
        try:
            samples.append(ping_once(port, p["ping_url"], p["timeout"]))
        except Exception as e:
            samples.append(None)
            last_err = f"{type(e).__name__}: {e}"[:100]
        on_progress(i + 1)
        if i + 1 == min(p.get("dead_after", 6), p["pings"]) and all(s is None for s in samples):
            break  # dead config: don't burn 100 timeouts
        if p["interval"] > 0:
            time.sleep(p["interval"] / 1000)
    return samples, last_err


def geo_lookup(port):
    for url, fn in (("http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,isp,query", "ipapi"),
                    ("https://www.cloudflare.com/cdn-cgi/trace", "cf")):
        try:
            conn, target = open_conn(port, url, 8)
            conn.request("GET", target, headers={"Connection": "close", "User-Agent": "curl/8"})
            body = conn.getresponse().read(4096).decode("utf-8", "replace")
            conn.close()
            if fn == "ipapi":
                j = json.loads(body)
                if j.get("status") == "success":
                    return {"ip": j["query"], "cc": j["countryCode"], "country": j["country"],
                            "city": j.get("city", ""), "region": j.get("regionName", ""), "isp": j.get("isp", "")}
            else:
                d = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
                return {"ip": d.get("ip", ""), "cc": d.get("loc", ""), "country": d.get("loc", ""),
                        "city": d.get("colo", ""), "region": "", "isp": ""}
        except Exception:
            continue
    return None


def speed_download(port, p, stop):
    deadline = time.perf_counter() + p["dl_seconds"]
    lock = threading.Lock()
    st = {"bytes": 0, "t0": None, "t1": None, "err": ""}

    def worker():
        while time.perf_counter() < deadline and not stop.is_set():
            conn = None
            try:
                conn, target = open_conn(port, p["dl_url"], 10)
                conn.request("GET", target, headers=BROWSER_HEADERS(p["dl_url"]))
                r = conn.getresponse()
                if r.status != 200:
                    raise RuntimeError(f"HTTP {r.status}")
                while time.perf_counter() < deadline and not stop.is_set():
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    now = time.perf_counter()
                    with lock:
                        st["bytes"] += len(chunk)
                        st["t0"] = st["t0"] or now
                        st["t1"] = now
            except Exception as e:
                st["err"] = f"{type(e).__name__}: {e}"[:100]
                time.sleep(0.3)
            finally:
                if conn:
                    conn.close()

    ts = [threading.Thread(target=worker, daemon=True) for _ in range(p["streams"])]
    [t.start() for t in ts]
    [t.join() for t in ts]
    if stop.is_set():
        raise Stopped()
    if not st["t0"] or not st["t1"] or st["t1"] - st["t0"] < 0.2:
        return None, st["err"]
    return round(st["bytes"] * 8 / (st["t1"] - st["t0"]) / 1e6, 2), ""


def speed_upload(port, p, stop):
    deadline = time.perf_counter() + p["ul_seconds"]
    lock = threading.Lock()
    st = {"bytes": 0, "t0": None, "t1": None, "err": ""}
    body = os.urandom(512 * 1024)
    t_begin = time.perf_counter()
    st["t0"] = t_begin

    def worker():
        # count only bodies the server acknowledged, so socket buffers can't inflate the number
        while time.perf_counter() < deadline and not stop.is_set():
            conn = None
            try:
                conn, target = open_conn(port, p["ul_url"], 15)
                conn.request("POST", target, body=body, headers={
                    "Content-Type": "application/octet-stream", **BROWSER_HEADERS(p["ul_url"])})
                r = conn.getresponse()
                r.read(256)
                if r.status >= 300:
                    raise RuntimeError(f"HTTP {r.status}")
                with lock:
                    st["bytes"] += len(body)
                    st["t1"] = time.perf_counter()
            except Exception as e:
                st["err"] = f"{type(e).__name__}: {e}"[:100]
                time.sleep(0.3)
            finally:
                if conn:
                    conn.close()

    n = max(1, p["streams"] // 2)
    ts = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    if stop.is_set():
        raise Stopped()
    if not st["t0"] or not st["t1"] or st["t1"] - st["t0"] < 0.2:
        return None, st["err"]
    return round(st["bytes"] * 8 / (st["t1"] - st["t0"]) / 1e6, 2), ""


# ---------- scoring ----------
def _clamp(x):
    return max(0.0, min(1.0, x))


def score(it, w=None):
    """0-100 score from ping + speed results; components that were not measured are left out.
    `w` = panel scoring settings (weights and the values that earn full / zero marks)."""
    w = w or {}
    W = lambda k, d: float(w.get(k, d))
    pg = it.get("ping")
    if not pg:
        return None
    if not pg.get("ok"):
        return {"n": 0, "verdict": "Dead", "notes": ["no successful pings"], "partial": False}
    lz, lat0 = W("loss_zero_pct", 40), W("lat_zero_ms", 800)
    parts = [("reliability", W("w_loss", 35) * _clamp(1 - pg["loss"] / lz), W("w_loss", 35)),
             ("latency", W("w_lat", 20) * _clamp((lat0 - pg["p50"]) / max(lat0 - 100, 1)), W("w_lat", 20))]
    ratio = pg["p95"] / pg["p50"] if pg["p50"] else 9
    parts.append(("stability", W("w_stab", 10) * _clamp((3 - ratio) / 1.7), W("w_stab", 10)))
    notes = []
    if pg["loss"] >= 10:
        notes.append(f"lossy ({pg['loss']}%)")
    if pg["p50"] >= 500:
        notes.append("high latency")
    if ratio >= 2.5:
        notes.append("unstable (P95 >> P50)")
    if "down" in it:
        d = it["down"] or 0
        parts.append(("download", W("w_down", 25) * _clamp(math.log1p(d) / math.log(1 + W("down_full_mbps", 60))),
                      W("w_down", 25)))
        if d < 5:
            notes.append("slow download" if d else "download failed")
    if "up" in it:
        u = it["up"] or 0
        parts.append(("upload", W("w_up", 10) * _clamp(math.log1p(u) / math.log(1 + W("up_full_mbps", 20))),
                      W("w_up", 10)))
        if u < 2:
            notes.append("slow upload" if u else "upload failed")
    total = sum(p[2] for p in parts)
    n = round(100 * sum(p[1] for p in parts) / total) if total else 0
    verdict = ("Excellent" if n >= 85 else "Good" if n >= 70 else "Fair" if n >= 50 else "Poor" if n >= 30 else "Bad")
    return {"n": n, "verdict": verdict, "notes": notes, "partial": "down" not in it and "up" not in it,
            "parts": {k: round(v, 1) for k, v, _ in parts}}


# ---------- server (entry) location ----------
def dns_query(name, server, qtype=1, timeout=3):
    """Minimal DNS lookup over UDP/53 (stdlib cannot pick a resolver). qtype 1=A, 28=AAAA.
    Returns {"rcode": int, "answers": [str], "ms": float}; raises OSError on timeout."""
    import ipaddress
    import random
    import struct
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode("idna") for p in name.rstrip(".").split(".")) + b"\0"
    q += struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.sendto(q, (server, 53))
        d = s.recv(4096)
    finally:
        s.close()
    ms = (time.perf_counter() - t0) * 1000
    rcode = struct.unpack(">H", d[2:4])[0] & 0xF
    pos = 12
    while d[pos]:
        pos += d[pos] + 1
    pos += 5
    answers = []
    for _ in range(struct.unpack(">H", d[6:8])[0]):
        if d[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while d[pos]:
                pos += d[pos] + 1
            pos += 1
        t, _c, _ttl, ln = struct.unpack(">HHIH", d[pos:pos + 10])
        pos += 10
        if t == 1 and ln == 4:
            answers.append(".".join(str(x) for x in d[pos:pos + 4]))
        elif t == 28 and ln == 16:
            answers.append(str(ipaddress.IPv6Address(d[pos:pos + 16])))
        pos += ln
    return {"rcode": rcode, "answers": answers, "ms": round(ms, 1)}


def resolve_ip(addr, dns=None):
    import ipaddress
    try:
        ipaddress.ip_address(addr)
        return addr
    except ValueError:
        pass
    for srv in dns or []:  # plain-IP resolvers only (DoH entries are for xray itself)
        try:
            ipaddress.ip_address(srv)
            r = dns_query(addr, srv)
            if r["answers"]:
                return r["answers"][0]
        except Exception:
            continue
    try:
        return socket.getaddrinfo(addr, None, socket.AF_INET)[0][4][0]
    except OSError:
        return None


def tcp_ping(ip, port=443, tries=3, timeout=3):
    """Average TCP connect time in ms, None if every attempt failed."""
    ts = []
    for _ in range(tries):
        t0 = time.perf_counter()
        try:
            socket.create_connection((ip, port), timeout).close()
            ts.append((time.perf_counter() - t0) * 1000)
        except OSError:
            pass
    return round(sum(ts) / len(ts), 1) if ts else None


def is_private(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


def geo_single(ip):
    """Fallback chain for one IP (direct, not proxied). Returns geo dict or None."""
    import urllib.request
    if is_private(ip):
        return {"ip": ip, "cc": "", "country": "Local / private", "city": "", "region": "", "isp": ""}
    ua = {"User-Agent": "Mozilla/5.0 vpn-bench"}

    def get(url):
        return json.load(urllib.request.urlopen(urllib.request.Request(url, headers=ua), timeout=10))

    for fn in (
        lambda: (lambda j: {"ip": ip, "cc": j["countryCode"], "country": j["country"], "city": j.get("city", ""),
                            "region": j.get("regionName", ""), "isp": j.get("isp", "")}
                 if j.get("status") == "success" else None)(
            get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp")),
        lambda: (lambda j: {"ip": ip, "cc": j["country_code"], "country": j["country"], "city": j.get("city", ""),
                            "region": j.get("region", ""), "isp": (j.get("connection") or {}).get("isp", "")}
                 if j.get("success") else None)(get(f"https://ipwho.is/{ip}")),
        lambda: (lambda j: {"ip": ip, "cc": j["country"], "country": j["country"], "city": j.get("city", ""),
                            "region": j.get("region", ""), "isp": j.get("org", "")} if j.get("country") else None)(
            get(f"https://ipinfo.io/{ip}/json")),
        lambda: (lambda j: {"ip": ip, "cc": j["country"], "country": j["country"], "city": "", "region": "",
                            "isp": ""} if j.get("country") else None)(get(f"https://api.country.is/{ip}")),
    ):
        try:
            g = fn()
            if g:
                return g
        except Exception:
            continue
    return None


# ---------- app reachability through a config ----------
def _fetch(port, url, timeout, want_body=False):
    conn, target = open_conn(port, url, timeout)
    try:
        t0 = time.perf_counter()
        conn.request("GET", target, headers=BROWSER_HEADERS(url))
        r = conn.getresponse()
        body = r.read(4096).decode("utf-8", "replace") if want_body else ""
        return r.status, round((time.perf_counter() - t0) * 1000), body
    finally:
        conn.close()


def _chk_simple(url, ok_status):
    def f(port, timeout):
        st, ms, _ = _fetch(port, url, timeout)
        return st in ok_status, ms, f"HTTP {st}"
    return f


def _chk_chatgpt(port, timeout):
    st, ms, body = _fetch(port, "https://api.openai.com/v1/models", timeout, True)
    if "unsupported_country" in body or st == 403:
        return False, ms, "region blocked"
    return st == 401, ms, f"HTTP {st}"


def _chk_netflix(port, timeout):
    full, ms0, _ = _fetch(port, "https://www.netflix.com/title/81280792", timeout)
    orig, ms1, _ = _fetch(port, "https://www.netflix.com/title/80018499", timeout)
    good = lambda s: s == 200 or 300 <= s < 400
    if good(full):
        return True, ms0, "full catalog"
    if good(orig):
        return True, ms1, "originals only"
    return False, ms0, f"blocked (HTTP {full}/{orig})"


APPS = {
    "telegram": ("TG", "Telegram", _chk_simple("https://api.telegram.org/", (200, 301, 302, 404))),
    "youtube": ("YT", "YouTube", _chk_simple("https://www.youtube.com/generate_204", (204, 200))),
    "instagram": ("IG", "Instagram", _chk_simple("https://www.instagram.com/", (200, 301, 302))),
    "chatgpt": ("AI", "ChatGPT", _chk_chatgpt),
    "netflix": ("NF", "Netflix", _chk_netflix),
    "google": ("GO", "Google", _chk_simple("https://www.google.com/generate_204", (204, 200))),
}


def app_checks(port, targets, timeout):
    """Run the selected reachability checks in parallel through the local proxy -> {app: {ok, ms, note}}."""
    from concurrent.futures import ThreadPoolExecutor
    names = [t for t in targets if t in APPS]

    def one(n):
        try:
            ok, ms, note = APPS[n][2](port, timeout)
            return n, {"ok": bool(ok), "ms": ms, "note": note}
        except Exception as e:
            return n, {"ok": False, "ms": None, "note": f"{type(e).__name__}"[:40]}

    with ThreadPoolExecutor(max(1, len(names))) as ex:
        return dict(ex.map(one, names))
