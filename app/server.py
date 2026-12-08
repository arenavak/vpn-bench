"""VPN bench: web panel + JSON API (panel and /api/v1 for outside callers), saved subscriptions, test runs."""
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import queue
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

import bench
import nettools
import tg
from sublinks import fetch_subscription, parse_subscription, split_links

VERSION = "0.6"
MINE = "mine"  # id of the manual "My configs" collection
MASK = "********"
FROZEN = getattr(sys, "frozen", False)  # packaged vpn-bench.exe (PyInstaller)
ROOT = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("DATA_DIR") or ("/data" if os.path.isdir("/data") else os.path.join(ROOT, "data"))
BIND = os.environ.get("BIND", "0.0.0.0")
SUBDIR = os.path.join(DATA, "subs")
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
ENV_USER, ENV_PASS = os.environ.get("PANEL_USER", "admin"), os.environ.get("PANEL_PASS", "")
os.makedirs(SUBDIR, exist_ok=True)

# ---------------------------------------------------------------- settings
DEFAULTS = {
    # test defaults
    "pings": 100, "interval": 50, "timeout": 6, "workers": 4, "dead_after": 6,
    "speed_down": True, "speed_up": True, "dl_seconds": 8, "ul_seconds": 6, "streams": 4,
    "ping_url": "http://www.gstatic.com/generate_204",
    "dl_url": "https://speed.cloudflare.com/__down?bytes=100000000",
    "ul_url": "https://speed.cloudflare.com/__up",
    # network / dns
    "dns_servers": "", "ip_version": "auto", "xray_loglevel": "warning", "allow_insecure": False,
    "geo_dest": True, "geo_server": True,
    # scoring
    "w_loss": 35, "w_lat": 20, "w_stab": 10, "w_down": 25, "w_up": 10,
    "lat_zero_ms": 800, "loss_zero_pct": 40, "down_full_mbps": 60, "up_full_mbps": 20,
    # api
    "api_enabled": True, "api_job_ttl_hours": 24, "api_max_links": 300, "api_max_pings": 200,
    "api_allow_speed": True,
    # app reachability checks
    "app_checks": False, "app_targets": "telegram,youtube,instagram,chatgpt,netflix,google",
    # scheduled tests
    "baseline": True, "sched_baseline": True,
    "sched_enabled": False, "sched_every_min": 360, "sched_subs": "*", "sched_pings": 30, "sched_speed": False,
    # telegram alerts
    "tg_enabled": False, "tg_token": "", "tg_chat": "", "tg_proxy": "",
    "alert_dead": True, "alert_recover": True, "alert_score_below": 0, "alert_summary": True,
    # https
    "https_enabled": False, "https_cert": "", "https_key": "", "https_port": 8766, "https_keep_http": True,
    # panel
    "panel_title": "VPN Bench", "github_url": "https://github.com/arenavak/vpn-bench","about_text": "",
}
BOUNDS = {"pings": (1, 2000), "interval": (0, 5000), "timeout": (1, 60), "workers": (1, 16), "dead_after": (1, 50),
          "dl_seconds": (2, 60), "ul_seconds": (2, 60), "streams": (1, 16), "w_loss": (0, 100), "w_lat": (0, 100),
          "w_stab": (0, 100), "w_down": (0, 100), "w_up": (0, 100), "lat_zero_ms": (150, 10000),
          "loss_zero_pct": (1, 100), "down_full_mbps": (1, 10000), "up_full_mbps": (1, 10000),
          "api_job_ttl_hours": (1, 720), "api_max_links": (1, 2000), "api_max_pings": (1, 2000),
          "sched_every_min": (5, 10080), "sched_pings": (1, 500), "alert_score_below": (0, 100),
          "https_port": (1, 65535)}
CHOICES = {"ip_version": ("auto", "ipv4"), "xray_loglevel": ("none", "error", "warning", "info", "debug")}
RUN_KEYS = ("pings", "interval", "timeout", "workers", "speed_down", "speed_up", "dl_seconds", "ul_seconds", "streams",
            "app_checks", "baseline")
SECRET_KEYS = ("tg_token",)
PORT_BASE = 21000
RESULT_SKIP = {"idx", "name", "proto", "net", "sec", "address", "port", "key", "outbound"}


def coerce(k, v):
    d = DEFAULTS[k]
    if isinstance(d, bool):
        return v in (True, "true", "1", 1, "on", "yes")
    if isinstance(d, int):
        v = int(float(v))
        lo, hi = BOUNDS.get(k, (None, None))
        return v if lo is None else max(lo, min(hi, v))
    v = str(v).strip()
    if k in CHOICES and v not in CHOICES[k]:
        return d
    return v


def load_settings():
    s = dict(DEFAULTS)
    try:
        with open(os.path.join(DATA, "settings.json")) as f:
            for k, v in json.load(f).items():
                if k in DEFAULTS:
                    try:
                        s[k] = coerce(k, v)
                    except (TypeError, ValueError):
                        pass
    except Exception:
        pass
    return s


def _write(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


SET = load_settings()


def save_settings(raw):
    global SET
    new = dict(SET)
    for k, v in raw.items():
        if k in DEFAULTS:
            if k in SECRET_KEYS and v == MASK:
                continue  # the panel only ever sees a masked token; keep the stored one
            try:
                new[k] = coerce(k, v)
            except (TypeError, ValueError):
                raise RuntimeError(f"invalid value for {k}")
    if new["https_enabled"]:
        tls_info(new["https_cert"], new["https_key"])  # refuse a config that would lock you out
    _write(os.path.join(DATA, "settings.json"), new)
    SET = new


def public_settings():
    s = {**SET, "_version": VERSION, "_user": panel_user()}
    for k in SECRET_KEYS:
        if s.get(k):
            s[k] = MASK
    s["_sched"] = dict(SCHED)
    s["_https_active"] = HTTPS_ACTIVE
    return s


def run_params(raw, api=False):
    """Settings overlaid with the per-run overrides the caller sent."""
    p = dict(SET)
    for k in RUN_KEYS:
        if k in raw and raw[k] not in (None, ""):
            p[k] = coerce(k, raw[k])
    if api:
        p["baseline"] = False  # API callers opt in with "baseline": true
        p["pings"] = min(p["pings"], SET["api_max_pings"])
        p["workers"] = min(p["workers"], 4)
        p["timeout"] = min(p["timeout"], 15)
        p["dl_seconds"], p["ul_seconds"] = min(p["dl_seconds"], 20), min(p["ul_seconds"], 20)
        if not SET["api_allow_speed"]:
            p["speed_down"] = p["speed_up"] = False
    return p


# ---------------------------------------------------------------- auth + api keys
AUTH_FILE = os.path.join(DATA, "auth.json")
KEYS_FILE = os.path.join(DATA, "apikeys.json")


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


AUTH = _load(AUTH_FILE, None)
KEYS = _load(KEYS_FILE, [])


def _hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100000).hex()


def check_creds(u, pw):
    if AUTH:
        return hmac.compare_digest(u, AUTH["user"]) & hmac.compare_digest(_hash_pw(pw, AUTH["salt"]), AUTH["hash"])
    if not ENV_PASS:
        return True
    return hmac.compare_digest(u, ENV_USER) & hmac.compare_digest(pw, ENV_PASS)


def panel_user():
    return AUTH["user"] if AUTH else ENV_USER


def change_password(body):
    global AUTH
    if not check_creds(panel_user(), body.get("current", "")):
        raise RuntimeError("current password is wrong")
    user, new = (body.get("user") or panel_user()).strip(), body.get("new") or ""
    if len(new) < 6:
        raise RuntimeError("new password must be at least 6 characters")
    salt = secrets.token_hex(8)
    AUTH = {"user": user, "salt": salt, "hash": _hash_pw(new, salt)}
    _write(AUTH_FILE, AUTH)


def key_hash(k):
    return hashlib.sha256(k.encode()).hexdigest()


def find_key(token):
    h = key_hash(token)
    for k in KEYS:
        if hmac.compare_digest(k["hash"], h):
            return k
    return None


def create_key(label):
    token = "vb_" + secrets.token_urlsafe(24)
    k = {"id": secrets.token_hex(4), "label": (label or "key").strip()[:40], "hash": key_hash(token),
         "prefix": token[:7], "created": time.time(), "last_used": None, "jobs": 0}
    KEYS.append(k)
    _write(KEYS_FILE, KEYS)
    return token, k


def delete_key(kid):
    KEYS[:] = [k for k in KEYS if k["id"] != kid]
    _write(KEYS_FILE, KEYS)


# ---------------------------------------------------------------- subscription store
SUBS = {}
SLOCK = threading.RLock()
GEO_RUNNING = set()
RUN_BY_SUB = {}
ACTIVE = ("queued", "fetching", "baseline", "ping", "speed")
EXEC_LOCK = threading.Lock()  # one test run at a time, panel or API, so speed tests never compete


def save_sub(s):
    with SLOCK:
        _write(os.path.join(SUBDIR, s["id"] + ".json"), s)


def load_subs():
    for f in os.listdir(SUBDIR):
        if f.endswith(".json"):
            try:
                with open(os.path.join(SUBDIR, f)) as fh:
                    s = json.load(fh)
                SUBS[s["id"]] = s
            except Exception:
                pass


def label_for(source, n):
    if source.lower().startswith(("http://", "https://")) and "\n" not in source:
        return urlsplit(source).netloc
    return f"pasted ({n} links)"


def import_sub(source):
    source = source.strip()
    if not source:
        raise RuntimeError("subscription URL or links required")
    is_url = source.lower().startswith(("http://", "https://")) and "\n" not in source
    links = split_links(fetch_subscription(source) if is_url else source)
    if not links:
        raise RuntimeError("no configs found in subscription")
    sid = hashlib.sha1(source.encode()).hexdigest()[:10]
    now = time.time()
    with SLOCK:
        s = SUBS.get(sid) or {"id": sid, "created": now, "results": {}, "servers": {}}
        s.update(source=source, links=links, updated=now, label=label_for(source, len(links)))
        keys = {it["key"] for it in parse_subscription("\n".join(links))}
        s["results"] = {k: v for k, v in s["results"].items() if k in keys}
        for v in s["servers"].values():  # a manual refresh retries failed location lookups right away
            if not v.get("cc") and not v.get("country"):
                v["t"] = 0
        SUBS[sid] = s
        save_sub(s)
    ensure_server_geo(sid)
    return sid


def _fill_servers(sid, todo):
    s = SUBS[sid]
    dns = bench.dns_list(SET)
    with ThreadPoolExecutor(8) as ex:
        ips = dict(zip(todo, ex.map(lambda a: bench.resolve_ip(a, dns), todo)))
    real = sorted({i for i in ips.values() if i and not bench.is_private(i)})
    with ThreadPoolExecutor(4) as ex:  # per-IP lookups; the batch endpoint is unreliable from this line
        cache = {ip: g for ip, g in zip(real, ex.map(bench.geo_single, real)) if g}
    with SLOCK:
        for a in todo:
            ip = ips[a]
            g = cache.get(ip) if ip else None
            if ip and bench.is_private(ip):
                g = bench.geo_single(ip)
            s["servers"][a] = ({**g, "flag": bench.flag(g["cc"])} if g else {"ip": ip or "", "cc": "", "t": time.time()})
        save_sub(s)


def _geo_todo(sid):
    s = SUBS[sid]
    addrs = {it["address"] for it in parse_subscription("\n".join(s["links"])) if it.get("address")}
    now = time.time()
    # failed lookups (no country, not private) are retried every 5 minutes instead of being cached forever
    return sorted(a for a in addrs if a not in s["servers"] or
                  (not s["servers"][a].get("cc") and not s["servers"][a].get("country")
                   and now - s["servers"][a].get("t", 0) > 300))


def ensure_server_geo(sid, wait=False):
    if not SET["geo_server"]:
        return
    todo = _geo_todo(sid)
    if not todo or sid in GEO_RUNNING:
        return
    GEO_RUNNING.add(sid)

    def work():
        try:
            _fill_servers(sid, todo)
        finally:
            GEO_RUNNING.discard(sid)

    if wait:
        work()
    else:
        threading.Thread(target=work, daemon=True).start()


def view_sub(sid):
    s = SUBS.get(sid)
    if not s:
        return None
    ensure_server_geo(sid)
    items = parse_subscription("\n".join(s["links"]))
    run = RUN_BY_SUB.get(sid)
    live = {it["key"]: it for it in run.items if it["status"] != "skipped"} if run else {}
    for i, it in enumerate(items, 1):
        it.pop("outbound", None)
        it["idx"] = i
        res = live.get(it["key"]) or s["results"].get(it["key"])
        it["in_run"] = it["key"] in live
        if res:
            it.update({k: v for k, v in res.items() if k not in RESULT_SKIP})
        elif it["status"] == "queued":
            it["status"] = "untested"
        srv = s["servers"].get(it["address"])
        if srv:
            it["server"] = srv
        it["score"] = bench.score(it, SET) if it.get("ping") else None
    base = (run.baseline if run and run.baseline else None) or s.get("baseline")
    if base:
        base = {**base, "score": bench.score(base, SET) if base.get("ping") and base["ping"].get("ok") else None}
    return {"id": sid, "label": s["label"], "mine": bool(s.get("mine")), "updated": s["updated"],
            "baseline": base, "geo_pending": sid in GEO_RUNNING,
            "items": items, "run": run_state(run), "global": global_state()}


def list_subs():
    return [{"id": s["id"], "label": s["label"], "updated": s["updated"], "n": len(s["links"]),
             "tested": len(s["results"]), "mine": bool(s.get("mine"))}
            for s in sorted(SUBS.values(), key=lambda x: (not x.get("mine"), -x["updated"])) if not s.get("hidden")]


# ---- "My configs": a manual collection of single configs
def ensure_mine():
    if MINE not in SUBS:
        now = time.time()
        SUBS[MINE] = {"id": MINE, "created": now, "updated": now, "source": "mine", "links": [], "results": {},
                      "servers": {}, "label": "★ My configs", "mine": True}
        save_sub(SUBS[MINE])


def _keyed_links(links):
    return [(parse_subscription(l)[0]["key"], l) for l in links]


def mine_add(text):
    ensure_mine()
    new = split_links(text)
    if not new:
        raise RuntimeError("no config links found (vless:// vmess:// trojan:// ss://)")
    added = 0
    with SLOCK:
        s = SUBS[MINE]
        have = {k for k, _ in _keyed_links(s["links"])}
        for k, l in _keyed_links(new):
            if k not in have:
                s["links"].append(l)
                have.add(k)
                added += 1
        s["updated"] = time.time()
        save_sub(s)
    ensure_server_geo(MINE)
    return added


def mine_copy(sub_id, keys):
    src = SUBS.get(sub_id)
    if not src:
        raise RuntimeError("unknown subscription")
    want = set(keys)
    links = [l for k, l in _keyed_links(src["links"]) if k in want]
    if not links:
        raise RuntimeError("config not found")
    return mine_add("\n".join(links))


def mine_remove(keys):
    want = set(keys)
    with SLOCK:
        s = SUBS[MINE]
        s["links"] = [l for k, l in _keyed_links(s["links"]) if k not in want]
        s["results"] = {k: v for k, v in s["results"].items() if k not in want}
        save_sub(s)


# ---------------------------------------------------------------- runs
class Run:
    def __init__(self, sub_id, params, only, job=False):
        self.sub_id, self.params, self.only, self.job = sub_id, params, only, job
        self.id = sub_id if job else time.strftime("%Y%m%d-%H%M%S")
        self.state = "queued"
        self.message = ""
        self.started = time.time()
        self.finished = None
        self.items = []
        self.out = {}
        self.baseline = None
        self.stop = threading.Event()
        self._saved = 0

    def save(self, force=False):
        if not force and time.time() - self._saved < 5:
            return
        self._saved = time.time()
        with SLOCK:
            s = SUBS.get(self.sub_id)
            if not s:
                return
            for it in self.items:
                if it["status"] in ("alive", "dead", "error"):
                    s["results"][it["key"]] = {k: v for k, v in it.items() if k not in RESULT_SKIP}
            if self.baseline and self.baseline["status"] in ("alive", "dead"):
                s["baseline"] = self.baseline
            save_sub(s)

    def execute(self):
        try:
            with EXEC_LOCK:
                if self.stop.is_set():
                    raise bench.Stopped()
                self.state = "fetching"
                self._execute()
        except bench.Stopped:
            self.state = "stopped"
        except Exception as e:
            self.state = "error"
            self.message = f"{type(e).__name__}: {e}"[:300]
        self.finished = time.time()
        for it in self.items:
            if it["status"] in ("queued", "testing"):
                it["status"] = "skipped"
                it["phase"] = ""
        self.save(True)

    def _execute(self):
        p = self.params
        if self.job:
            ensure_server_geo(self.sub_id, wait=True)  # API callers get the server location in the result
        items = parse_subscription("\n".join(SUBS[self.sub_id]["links"]))
        items = [it for it in items if it["status"] == "queued" and (not self.only or it["key"] in self.only)]
        if not items:
            raise RuntimeError("nothing to test")
        for it in items:
            it["phase"] = ""
            self.out[it["key"]] = it.pop("outbound")
        self.items = items
        if p["baseline"] and not self.only:
            self.state = "baseline"
            self._baseline()
        self.state = "ping"

        ports = queue.Queue()
        for i in range(p["workers"]):
            ports.put(PORT_BASE + i)

        def ping_job(it):
            if self.stop.is_set():
                return
            port = ports.get()
            try:
                self._ping_item(it, port)
            finally:
                ports.put(port)
                self.save()

        with ThreadPoolExecutor(p["workers"]) as ex:
            list(ex.map(ping_job, items))
        if self.stop.is_set():
            raise bench.Stopped()

        if p["speed_down"] or p["speed_up"]:
            self.state = "speed"
            for it in items:
                if it["status"] == "alive":
                    if self.stop.is_set():
                        raise bench.Stopped()
                    self._speed_item(it, PORT_BASE)
                    self.save()
        self.state = "done"

    def _baseline(self):
        """The same tests as for a config, but with no proxy: the limits of this host's own connection."""
        p = self.params
        b = self.baseline = {"status": "testing", "phase": "geo", "started": time.time()}
        if p["geo_dest"]:
            g = bench.geo_lookup(None)
            if g:
                b["geo"], b["flag"] = g, bench.flag(g["cc"])
        samples, err = bench.run_pings(None, p, self.stop,
                                       lambda n: b.__setitem__("phase", f"ping {n}/{p['pings']}"))
        b["samples"] = [None if s is None else round(s, 1) for s in samples]
        b["ping"] = bench.summarize(samples, len(samples))
        if b["ping"]["ok"] == 0:
            b["status"], b["error"], b["phase"] = "dead", err or "no connectivity", ""
            return
        if p["app_checks"]:
            b["phase"] = "apps"
            b["apps"] = bench.app_checks(None, [t.strip() for t in p["app_targets"].split(",")], max(p["timeout"], 8))
        if p["speed_down"]:
            b["phase"] = "download"
            b["down"], e = bench.speed_download(None, p, self.stop)
            if e and b["down"] is None:
                b["error"] = "dl: " + e
        if p["speed_up"]:
            b["phase"] = "upload"
            b["up"], e = bench.speed_upload(None, p, self.stop)
            if e and b["up"] is None:
                b["error"] = "ul: " + e
        b["status"], b["phase"] = "alive", ""

    def _ping_item(self, it, port):
        p = self.params
        it["status"] = "testing"
        try:
            with bench.Xray(self.out[it["key"]], port, p):
                if p["geo_dest"]:
                    it["phase"] = "geo"
                    g = bench.geo_lookup(port)
                    if g:
                        it["geo"] = g
                        it["flag"] = bench.flag(g["cc"])
                samples, err = bench.run_pings(
                    port, p, self.stop, lambda n: it.__setitem__("phase", f"ping {n}/{p['pings']}"))
                if p["app_checks"] and any(s is not None for s in samples):
                    it["phase"] = "apps"
                    it["apps"] = bench.app_checks(
                        port, [t.strip() for t in p["app_targets"].split(",")], max(p["timeout"], 8))
        except bench.Stopped:
            it["status"] = "queued"
            return
        except Exception as e:
            it["status"] = "error"
            it["error"] = str(e)[:200]
            it["phase"] = ""
            return
        it["samples"] = [None if s is None else round(s, 1) for s in samples]
        it["ping"] = bench.summarize(samples, len(samples))
        it["phase"] = ""
        if it["ping"]["ok"] == 0:
            it["status"] = "dead"
            it["error"] = err
        else:
            it["status"] = "alive"
            if err:
                it["error"] = err

    def _speed_item(self, it, port):
        p = self.params
        it["status"] = "testing"
        try:
            with bench.Xray(self.out[it["key"]], port, p):
                if p["speed_down"]:
                    it["phase"] = "download"
                    it["down"], e = bench.speed_download(port, p, self.stop)
                    if e and it["down"] is None:
                        it["error"] = "dl: " + e
                if p["speed_up"]:
                    it["phase"] = "upload"
                    it["up"], e = bench.speed_upload(port, p, self.stop)
                    if e and it["up"] is None:
                        it["error"] = "ul: " + e
        except bench.Stopped:
            it["status"] = "alive"
            it["phase"] = ""
            raise
        except Exception as e:
            it["error"] = str(e)[:200]
        it["status"] = "alive"
        it["phase"] = ""


CUR_LOCK = threading.Lock()


def active_runs():
    return [r for r in list(RUN_BY_SUB.values()) if r.state in ACTIVE]


def run_state(r):
    if not r:
        return None
    return {"id": r.id, "sub_id": r.sub_id, "state": r.state, "message": r.message, "started": r.started,
            "finished": r.finished, "single": bool(r.only and len(r.only) == 1), "busy": r.state in ACTIVE}


def global_state():
    act = active_runs()
    return {"busy": bool(act), "api_job": any(r.job for r in act),
            "queued": sum(1 for r in act if r.state == "queued")}


def start_run(body):
    with CUR_LOCK:
        if active_runs():
            raise RuntimeError("a run is already in progress")
        sid = body.get("sub_id")
        if not sid:
            sid = import_sub(body.get("sub", ""))
        if sid not in SUBS:
            raise RuntimeError("unknown subscription")
        run = Run(sid, run_params(body), set(body.get("only") or []))
        RUN_BY_SUB[sid] = run
        threading.Thread(target=run.execute, daemon=True).start()
        return sid


# ---------------------------------------------------------------- exports
def to_csv(v):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["#", "name", "proto", "net", "security", "address", "port", "status", "score", "verdict",
                "server_cc", "server_city", "server_ip", "server_isp", "dest_cc", "dest_city", "dest_ip",
                "dest_isp", "sent", "ok", "loss%", "min", "avg", "p50", "p90", "p95", "p99", "max", "jitter",
                "down_mbps", "up_mbps", "apps_ok", "error"])
    for i in v["items"]:
        pg, g, sv, sc = i.get("ping", {}), i.get("geo", {}), i.get("server", {}), i.get("score") or {}
        w.writerow([i["idx"], i["name"], i["proto"], i["net"], i["sec"], i["address"], i["port"], i["status"],
                    sc.get("n", ""), sc.get("verdict", ""),
                    sv.get("cc", ""), sv.get("city", ""), sv.get("ip", ""), sv.get("isp", ""),
                    g.get("cc", ""), g.get("city", ""), g.get("ip", ""), g.get("isp", ""),
                    pg.get("sent", ""), pg.get("ok", ""), pg.get("loss", ""), pg.get("min", ""), pg.get("avg", ""),
                    pg.get("p50", ""), pg.get("p90", ""), pg.get("p95", ""), pg.get("p99", ""), pg.get("max", ""),
                    pg.get("jitter", ""), i.get("down", ""), i.get("up", ""),
                    " ".join(n for n, a in (i.get("apps") or {}).items() if a["ok"]), i.get("error", "")])
    return buf.getvalue()


def _ascii(s, width):
    """Fold to plain ASCII so every character is one column wide, then clip to `width`."""
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode()
    s = " ".join(s.replace("|", "/").split())
    return s if len(s) <= width else s[:width - 1] + "~"


def to_txt(v):
    """Fixed-width report. Table cells are ASCII-only and clipped, so columns always line up in any monospace
    viewer; the full (unicode) names, IPs and ISPs go in the per-config list below the table."""
    items = v["items"]
    num = lambda x, d=1: "-" if x is None or x == "" else (f"{x:.{d}f}" if isinstance(x, float) else str(x))
    cols = [("#", "r"), ("Name", "l"), ("Transport", "l"), ("Server loc", "l"), ("Dest loc", "l"), ("Status", "l"),
            ("Loss%", "r"), ("Min", "r"), ("P50", "r"), ("Avg", "r"), ("P90", "r"), ("P95", "r"), ("P99", "r"),
            ("Max", "r"), ("Jitter", "r"), ("Down", "r"), ("Up", "r"), ("Apps", "l"), ("Score", "r"), ("Verdict", "l")]

    def apps_cell(i):
        a = i.get("apps")
        return "-" if not a else " ".join(bench.APPS[n][0] if v["ok"] else "--" for n, v in a.items() if n in bench.APPS)

    def loc(g):
        g = g or {}
        if g.get("country") == "Local / private":
            return "local"
        return _ascii(" ".join(x for x in (g.get("cc") or ("--" if g.get("ip") else ""), g.get("city")) if x), 20) or "-"

    rows = []
    for i in items:
        pg, sc = i.get("ping") or {}, i.get("score") or {}
        rows.append([str(i["idx"]), _ascii(i["name"], 30) or f"config-{i['idx']}",
                     _ascii(f"{i['proto']}/{i['net']}/{i['sec']}", 22), loc(i.get("server")), loc(i.get("geo")),
                     i["status"], num(pg.get("loss")), num(pg.get("min")), num(pg.get("p50")), num(pg.get("avg")),
                     num(pg.get("p90")), num(pg.get("p95")), num(pg.get("p99")), num(pg.get("max")),
                     num(pg.get("jitter")), num(i.get("down"), 2), num(i.get("up"), 2), apps_cell(i),
                     str(sc["n"]) if sc else "-", (sc.get("verdict", "-") + ("*" if sc.get("partial") else ""))])
    w = [max(len(c[0]), *(len(r[n]) for r in rows)) if rows else len(c[0]) for n, c in enumerate(cols)]
    rule = "+" + "+".join("-" * (x + 2) for x in w) + "+"
    fmt = lambda cells: "|" + "|".join(
        " " + (c.rjust(w[n]) if cols[n][1] == "r" else c.ljust(w[n])) + " " for n, c in enumerate(cells)) + "|"
    alive = [i for i in items if i["status"] == "alive" and i.get("ping")]
    p50s = sorted(i["ping"]["p50"] for i in alive)
    b, base_lines = v.get("baseline"), []
    if b:
        bp, bg = b.get("ping") or {}, b.get("geo") or {}
        base_lines = ["Own network, no VPN: " + b["status"] +
                      (f"  loss {bp.get('loss')}%  P50 {bp.get('p50', '-')} ms  P95 {bp.get('p95', '-')} ms  "
                       f"jitter {bp.get('jitter', '-')} ms" if bp else ""),
                      f"    speed: down {num(b.get('down'), 2)} / up {num(b.get('up'), 2)} Mbit/s   exit {bg.get('ip', '?')} "
                      f"{bg.get('country', '')} {bg.get('city', '')}  {bg.get('isp', '')}".rstrip()]
        if b.get("apps"):
            base_lines.append("    apps: " + ", ".join(f"{bench.APPS[n][1]} {'OK' if a['ok'] else 'FAIL'}"
                                                      for n, a in b["apps"].items() if n in bench.APPS))
    out = [f"{SET['panel_title']} report - {v['label']}",
           f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}   Configs: {len(items)}   Alive: {len(alive)}   "
           f"Dead/failed: {sum(1 for i in items if i['status'] in ('dead', 'error'))}   "
           f"Untested: {sum(1 for i in items if i['status'] == 'untested')}",
           "Latency in ms (HTTP relay ping, new connection each), speeds in Mbit/s. Score 0-100 (* = ping-only).",
           f"Median P50: {p50s[len(p50s) // 2]} ms" if p50s else "Median P50: -", *base_lines, "",
           rule, fmt([c[0] for c in cols]), rule, *[fmt(r) for r in rows], rule, "", "DETAILS", "=" * 7]
    for i in items:
        pg, sc, sv, g = i.get("ping"), i.get("score"), i.get("server") or {}, i.get("geo") or {}
        place = lambda x: ", ".join(p for p in (x.get("country"), x.get("region"), x.get("city")) if p) or "unknown"
        out += ["", f"[{i['idx']}] {i['name']}", f"    endpoint : {i['address']}:{i['port']}  ({i['proto']}/{i['net']}/{i['sec']})",
                f"    server   : {sv.get('ip', '?')}  {place(sv)}  {sv.get('isp', '')}".rstrip(),
                f"    dest     : {g.get('ip', '?')}  {place(g)}  {g.get('isp', '')}".rstrip()]
        if pg:
            out.append(f"    ping     : {pg['ok']}/{pg['sent']} ok, loss {pg['loss']}%, p50 {pg.get('p50', '-')} ms, "
                       f"p95 {pg.get('p95', '-')} ms")
        if i.get("apps"):
            out.append("    apps     : " + ", ".join(f"{bench.APPS[n][1]} {'OK' if v['ok'] else 'FAIL'} ({v['note']})"
                                                   for n, v in i["apps"].items() if n in bench.APPS))
        if sc:
            out.append(f"    score    : {sc['n']} {sc['verdict']}" + (f" - {', '.join(sc['notes'])}" if sc["notes"] else ""))
        if i.get("error"):
            out.append(f"    error    : {i['error']}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- public API (/api/v1)
def api_status(r):
    return "running" if r.state in ("fetching", "baseline", "ping", "speed") else r.state


def api_item(i, samples=False):
    pg, g, sv, sc = i.get("ping"), i.get("geo"), i.get("server"), i.get("score")
    loc = lambda x: None if not x else {"ip": x.get("ip"), "country_code": x.get("cc"), "country": x.get("country"),
                                        "region": x.get("region"), "city": x.get("city"), "isp": x.get("isp")}
    o = {"index": i["idx"], "name": i["name"], "protocol": i["proto"], "transport": i["net"], "security": i["sec"],
         "address": i["address"], "port": i["port"], "status": i["status"], "server": loc(sv), "destination": loc(g),
         "ping": {k: v for k, v in pg.items()} if pg else None, "download_mbps": i.get("down"),
         "upload_mbps": i.get("up"), "apps": i.get("apps"), "score": sc, "error": i.get("error")}
    if samples and i.get("samples"):
        o["ping_samples_ms"] = i["samples"]
    return o


def api_job_view(sid, samples=False, full=True):
    s, run = SUBS[sid], RUN_BY_SUB.get(sid)
    v = view_sub(sid)
    items = v["items"]
    ri = [i for i in items if i.get("in_run")]
    done = sum(1 for i in ri if i["status"] in ("alive", "dead", "error"))
    alive = sorted((i for i in items if i["status"] == "alive" and i.get("ping")), key=lambda i: i["ping"]["p50"])
    best = max((i for i in alive if i.get("score")), key=lambda i: i["score"]["n"], default=None)
    out = {"id": sid, "status": api_status(run) if run else "done", "message": run.message if run else "",
           "created": s["created"], "finished": run.finished if run else None,
           "progress": {"done": done, "total": len(ri) or len(items)},
           "summary": {"configs": len(items), "alive": len(alive),
                       "dead": sum(1 for i in items if i["status"] in ("dead", "error")),
                       "median_p50_ms": alive[len(alive) // 2]["ping"]["p50"] if alive else None,
                       "best": {"name": best["name"], "score": best["score"]["n"]} if best else None}}
    if full:
        out["results"] = [api_item(i, samples) for i in items]
    b = v.get("baseline")
    if b:
        out["baseline"] = {k: b.get(k) for k in ("status", "ping", "geo", "down", "up", "apps", "score", "error")}
        if out["baseline"]["geo"]:
            g = out["baseline"]["geo"]
            out["baseline"]["geo"] = {"ip": g.get("ip"), "country_code": g.get("cc"), "country": g.get("country"),
                                      "city": g.get("city"), "isp": g.get("isp")}
    return out


def _public_host(url):
    host = urlsplit(url).hostname or ""
    ip = bench.resolve_ip(host, bench.dns_list(SET))
    if not ip or bench.is_private(ip):
        raise RuntimeError("subscription URL must point to a public host")


def create_job(principal, body):
    mine = [r for r in active_runs() if r.job and SUBS.get(r.sub_id, {}).get("api", {}).get("key_id") == principal["id"]]
    if len(mine) >= 3:
        raise RuntimeError("too many active jobs for this key (max 3)")
    if sum(1 for r in active_runs() if r.job) >= 20:
        raise RuntimeError("server queue is full, try again later")
    links = body.get("links")
    if isinstance(links, list):
        text = "\n".join(str(x) for x in links)
    elif body.get("config"):
        text = str(body["config"])
    elif body.get("subscription"):
        url = str(body["subscription"]).strip()
        if not url.lower().startswith(("http://", "https://")):
            raise RuntimeError("subscription must be an http(s) URL")
        _public_host(url)
        text = fetch_subscription(url)
    else:
        raise RuntimeError('send "links" (list), "config" (text) or "subscription" (URL)')
    links = split_links(text)
    if not links:
        raise RuntimeError("no configs found")
    if len(links) > SET["api_max_links"]:
        raise RuntimeError(f"too many configs (max {SET['api_max_links']})")
    if not any(it["status"] == "queued" for it in parse_subscription("\n".join(links))):
        raise RuntimeError("none of the configs is supported")
    sid = "api-" + secrets.token_hex(5)
    now = time.time()
    s = {"id": sid, "hidden": True, "created": now, "updated": now, "source": "api", "links": links, "results": {},
         "servers": {}, "label": str(body.get("label") or "API job")[:60],
         "api": {"key_id": principal["id"], "key_label": principal["label"]}}
    with SLOCK:
        SUBS[sid] = s
        save_sub(s)
    for k in KEYS:
        if k["id"] == principal["id"]:
            k["jobs"] += 1
    _write(KEYS_FILE, KEYS)
    run = Run(sid, run_params(body, api=True), set(), job=True)
    if "speed" in body and SET["api_allow_speed"]:
        run.params["speed_down"] = run.params["speed_up"] = bool(body["speed"])
    if "apps" in body:
        run.params["app_checks"] = bool(body["apps"])
    if body.get("baseline"):
        run.params["baseline"] = True
    RUN_BY_SUB[sid] = run
    threading.Thread(target=run.execute, daemon=True).start()
    return sid


def prune_jobs():
    ttl = SET["api_job_ttl_hours"] * 3600
    with SLOCK:
        for sid, s in list(SUBS.items()):
            r = RUN_BY_SUB.get(sid)
            if s.get("hidden") and time.time() - s["created"] > ttl and not (r and r.state in ACTIVE):
                SUBS.pop(sid, None)
                RUN_BY_SUB.pop(sid, None)
                try:
                    os.unlink(os.path.join(SUBDIR, sid + ".json"))
                except OSError:
                    pass


def prune_loop():
    while True:
        time.sleep(600)
        try:
            prune_jobs()
        except Exception:
            pass


def delete_sub(sid):
    r = RUN_BY_SUB.get(sid)
    if r and r.state in ACTIVE:
        raise RuntimeError("a run is in progress on this subscription")
    with SLOCK:
        SUBS.pop(sid, None)
        RUN_BY_SUB.pop(sid, None)
        try:
            os.unlink(os.path.join(SUBDIR, sid + ".json"))
        except OSError:
            pass


def list_jobs():
    out = []
    for s in sorted(SUBS.values(), key=lambda x: -x["created"]):
        if s.get("hidden"):
            r = RUN_BY_SUB.get(s["id"])
            out.append({"id": s["id"], "label": s["label"], "key": s["api"]["key_label"], "created": s["created"],
                        "n": len(s["links"]), "status": api_status(r) if r else "done",
                        "alive": sum(1 for v in s["results"].values() if v.get("status") == "alive")})
    return out


# ---------------------------------------------------------------- scheduler + telegram alerts
SCHED_FILE = os.path.join(DATA, "sched.json")
SCHED = _load(SCHED_FILE, {"last": None, "next": 0, "last_msg": ""})
SCHED["running"] = False
SCHED_NOW = threading.Event()


def sched_save():
    _write(SCHED_FILE, {k: v for k, v in SCHED.items() if k != "running"})


def send_alert(text):
    if not (SET["tg_enabled"] and SET["tg_token"] and SET["tg_chat"]):
        return False, "Telegram alerts are off or not configured"
    return tg.send(SET["tg_token"], SET["tg_chat"], text, SET["tg_proxy"])


def _snap(sid):
    return {i["key"]: (i["status"], i["score"]["n"] if i.get("score") else None, i["name"])
            for i in view_sub(sid)["items"] if i["status"] in ("alive", "dead", "error")}


def scheduled_subs():
    ids = [s["id"] for s in list_subs()]
    want = SET["sched_subs"].strip()
    if want in ("", "*"):
        return ids
    keep = {x.strip() for x in want.split(",")}
    return [i for i in ids if i in keep]


def run_scheduled():
    SCHED["running"] = True
    down, up, drops, lines = [], [], [], []
    thr = SET["alert_score_below"]
    try:
        for sid in scheduled_subs():
            prev = _snap(sid)
            params = run_params({"pings": SET["sched_pings"], "speed_down": SET["sched_speed"],
                                 "speed_up": SET["sched_speed"], "baseline": SET["sched_baseline"]})
            run = Run(sid, params, set())
            RUN_BY_SUB[sid] = run
            run.execute()
            cur, label = _snap(sid), SUBS[sid]["label"]
            net_down = bool(run.baseline and run.baseline["status"] == "dead")
            if net_down:  # the host itself is offline: every config would look dead, so don't blame them
                lines.append(f"{label}: own network looks DOWN, config changes ignored")
                continue
            for k, (st, sc, nm) in cur.items():
                p = prev.get(k)
                if not p:
                    continue
                if p[0] == "alive" and st != "alive":
                    down.append(f"{label}: {nm}")
                elif p[0] != "alive" and st == "alive":
                    up.append(f"{label}: {nm}")
                if thr and p[1] is not None and sc is not None and p[1] >= thr > sc:
                    drops.append(f"{label}: {nm} ({p[1]} -> {sc})")
            alive = [v for v in cur.values() if v[0] == "alive"]
            best = max((v for v in alive if v[1] is not None), key=lambda v: v[1], default=None)
            lines.append(f"{label}: {len(alive)}/{len(cur)} alive" + (f", best {best[2]} ({best[1]})" if best else ""))
    finally:
        SCHED["running"] = False
        SCHED["last"] = time.time()
        SCHED["next"] = SCHED["last"] + SET["sched_every_min"] * 60
        SCHED["last_msg"] = " | ".join(lines) or "no subscriptions"
        sched_save()
    cap = lambda xs: "\n".join("• " + x for x in xs[:15]) + (f"\n… +{len(xs) - 15} more" if len(xs) > 15 else "")
    parts = []
    if SET["alert_dead"] and down:
        parts.append(f"🔴 Went down ({len(down)}):\n{cap(down)}")
    if SET["alert_recover"] and up:
        parts.append(f"🟢 Recovered ({len(up)}):\n{cap(up)}")
    if thr and drops:
        parts.append(f"📉 Score dropped below {thr} ({len(drops)}):\n{cap(drops)}")
    if SET["alert_summary"]:
        parts.append("📊 " + "\n".join(lines))
    if parts:
        send_alert(f"{SET['panel_title']} - scheduled test\n\n" + "\n\n".join(parts))


def sched_loop():
    while True:
        forced = SCHED_NOW.wait(20)
        SCHED_NOW.clear()
        try:
            if not forced and not SET["sched_enabled"]:
                continue
            if not forced and SCHED["next"] == 0:  # just enabled: first run after one interval
                SCHED["next"] = time.time() + SET["sched_every_min"] * 60
                sched_save()
                continue
            if not forced and time.time() < SCHED["next"]:
                continue
            if active_runs():
                if forced:
                    SCHED_NOW.set()
                continue
            run_scheduled()
        except Exception as e:
            SCHED["running"] = False
            SCHED["last_msg"] = f"error: {type(e).__name__}: {e}"[:200]


# ---------------------------------------------------------------- dns tool
def dns_resolve(body):
    import ipaddress
    domains = [d.strip().lower().rstrip(".") for d in str(body.get("domains", "")).replace(",", " ").split()][:30]
    servers = [str(s).strip() for s in (body.get("servers") or [])][:6] or ["system"]
    if not domains:
        raise RuntimeError("enter at least one domain")
    for s in servers:
        if s != "system":
            ipaddress.ip_address(s)  # plain IPv4 resolvers only
    qtype = 28 if body.get("type") == "AAAA" else 1
    tcp_port = max(1, min(int(body.get("port") or 443), 65535))

    def one(job):
        d, s = job
        row = {"domain": d, "server": s, "status": "ok", "ms": None, "answers": [], "tcp_ms": None}
        try:
            if len(d) > 253:
                raise ValueError("name too long")
            if s == "system":
                t0 = time.perf_counter()
                infos = socket.getaddrinfo(d, None, socket.AF_INET6 if qtype == 28 else socket.AF_INET)
                row["ms"] = round((time.perf_counter() - t0) * 1000, 1)
                row["answers"] = sorted({i[4][0] for i in infos})
            else:
                r = bench.dns_query(d, s, qtype)
                row["ms"], row["answers"] = r["ms"], r["answers"]
                if r["rcode"]:
                    row["status"] = {2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(r["rcode"], f"rcode {r['rcode']}")
                elif not r["answers"]:
                    row["status"] = "no answer"
        except socket.gaierror:
            row["status"] = "NXDOMAIN"
        except (socket.timeout, TimeoutError):
            row["status"] = "timeout"
        except Exception as e:
            row["status"] = f"error: {type(e).__name__}"
        if body.get("tcp") and row["answers"]:
            row["tcp_ms"] = bench.tcp_ping(row["answers"][0], tcp_port)
        return row

    with ThreadPoolExecutor(12) as ex:
        return list(ex.map(one, [(d, s) for d in domains for s in servers]))


# ---------------------------------------------------------------- https
HTTPS_ACTIVE = False
TLS_DIR = os.path.join(DATA, "tls")


def tls_info(cert, key):
    if not cert or not key:
        raise RuntimeError("certificate and key paths are required")
    for f in (cert, key):
        if not os.path.isfile(f):
            raise RuntimeError(f"{f} not found inside the container (mount the folder, e.g. ./certs -> /certs)")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    except (ssl.SSLError, OSError) as e:
        raise RuntimeError(f"certificate/key rejected: {e}")
    info = {"ok": True}
    try:
        d = ssl._ssl._test_decode_cert(cert)
        info["expires"] = d.get("notAfter")
        info["names"] = [v for _, v in d.get("subjectAltName", [])]
    except Exception:
        pass
    return info


def tls_upload(cert_pem, key_pem):
    os.makedirs(TLS_DIR, exist_ok=True)
    c, k = os.path.join(TLS_DIR, "cert.pem"), os.path.join(TLS_DIR, "key.pem")
    with open(c, "w") as f:
        f.write(cert_pem.strip() + "\n")
    with open(k, "w") as f:
        f.write(key_pem.strip() + "\n")
    os.chmod(k, 0o600)
    try:
        info = tls_info(c, k)
    except RuntimeError:
        os.unlink(c)
        os.unlink(k)
        raise
    save_settings({"https_cert": c, "https_key": k})
    return info


class TLSServer(ThreadingHTTPServer):
    ctx = None

    def get_request(self):
        sock, addr = self.socket.accept()
        # handshake happens lazily in the worker thread, so a slow client cannot block the accept loop
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr


class Redirect(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _go(self):
        host = (self.headers.get("Host") or "localhost").rsplit(":", 1)[0]
        self.send_response(301)
        self.send_header("Location", f"https://{host}:{SET['https_port']}{self.path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_DELETE = _go


def start_https():
    global HTTPS_ACTIVE
    if not SET["https_enabled"]:
        return
    try:
        tls_info(SET["https_cert"], SET["https_key"])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(SET["https_cert"], SET["https_key"])
        TLSServer.ctx = ctx
        srv = TLSServer((BIND, SET["https_port"]), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        HTTPS_ACTIVE = True
        print(f"https listening on :{SET['https_port']}", flush=True)
    except Exception as e:
        print(f"https NOT started: {e}", flush=True)


# ---------------------------------------------------------------- http
def restart_process():
    if FROZEN:
        subprocess.Popen([sys.executable], env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"})
    os._exit(0)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)) or body is None:
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _basic(self):
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                u, _, pw = base64.b64decode(h[6:]).decode().partition(":")
                return check_creds(u, pw)
            except Exception:
                pass
        return False

    def _auth(self):
        if (not ENV_PASS and not AUTH) or self._basic():
            return True
        self._send(401, "auth required", "text/plain", {"WWW-Authenticate": 'Basic realm="vpn-bench"'})
        return False

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    # ---- /api/v1
    def _principal(self):
        tok = self.headers.get("X-API-Key", "")
        h = self.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            tok = h[7:].strip()
        if tok:
            k = find_key(tok)
            if k:
                k["last_used"] = time.time()
                return {"id": k["id"], "label": k["label"]}
        elif self._basic() or (not ENV_PASS and not AUTH):
            return {"id": "admin", "label": "panel"}
        return None

    def _v1(self, method, path, q):
        if not SET["api_enabled"]:
            return self._send(403, {"error": "API is disabled in settings"})
        pr = self._principal()
        if not pr:
            return self._send(401, {"error": "missing or invalid API key (Authorization: Bearer <key>)"},
                              extra={"WWW-Authenticate": "Bearer"})
        parts = [x for x in path[len("/api/v1/"):].split("/") if x]
        try:
            if parts == ["health"] and method == "GET":
                g = global_state()
                return self._send(200, {"ok": True, "version": VERSION, "busy": g["busy"], "queued": g["queued"]})
            if parts[:1] == ["tests"]:
                if len(parts) == 1 and method == "POST":
                    body = self._body()
                    sid = create_job(pr, body)
                    wait = max(0, min(int(body.get("wait") or 0), 120))
                    end = time.time() + wait
                    while wait and time.time() < end and RUN_BY_SUB[sid].state in ACTIVE:
                        time.sleep(0.5)
                    done = RUN_BY_SUB[sid].state not in ACTIVE
                    return self._send(200 if done else 202, api_job_view(sid, bool(body.get("samples"))))
                if len(parts) == 1 and method == "GET":
                    jobs = [j for j in list_jobs() if pr["id"] == "admin" or SUBS[j["id"]]["api"]["key_id"] == pr["id"]]
                    return self._send(200, {"jobs": [api_job_view(j["id"], full=False) for j in jobs[:50]]})
                sid = parts[1] if len(parts) > 1 else ""
                s = SUBS.get(sid)
                if not s or not s.get("hidden") or (pr["id"] != "admin" and s["api"]["key_id"] != pr["id"]):
                    return self._send(404, {"error": "job not found"})
                if len(parts) == 2 and method == "GET":
                    fmt = q.get("format", "json")
                    if fmt in ("txt", "csv"):
                        v = view_sub(sid)
                        return self._send(200, to_txt(v) if fmt == "txt" else to_csv(v),
                                          "text/plain; charset=utf-8" if fmt == "txt" else "text/csv")
                    return self._send(200, api_job_view(sid, q.get("samples") == "1"))
                if len(parts) == 2 and method == "DELETE":
                    delete_sub(sid)
                    return self._send(200, {"ok": True})
                if parts[2:] == ["stop"] and method == "POST":
                    r = RUN_BY_SUB.get(sid)
                    if r:
                        r.stop.set()
                    return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(400, {"error": str(e)})

    # ---- routing
    def _route(self, method):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path.startswith("/api/v1/"):
            return self._v1(method, u.path, q)
        if not self._auth():
            return
        try:
            if method == "GET":
                return self._get(u.path, q)
            return self._post(u.path)
        except Exception as e:
            self._send(400 if method == "POST" else 500, {"error": str(e)})

    do_GET = lambda self: self._route("GET")
    do_POST = lambda self: self._route("POST")
    do_DELETE = lambda self: self._route("DELETE")

    def _get(self, path, q):
        if path == "/":
            self._send(200, open(os.path.join(STATIC, "index.html"), "rb").read(), "text/html; charset=utf-8")
        elif path == "/flags.woff2":
            self._send(200, open(os.path.join(STATIC, "flags.woff2"), "rb").read(), "font/woff2")
        elif path == "/api/settings":
            self._send(200, public_settings())
        elif path == "/api/subs":
            self._send(200, {"subs": list_subs(), "global": global_state()})
        elif path == "/api/sub":
            self._send(200, view_sub(q.get("id")))
        elif path == "/api/nettool":
            self._send(200, nettools.view(q.get("id")))
        elif path == "/api/keys":
            self._send(200, [{k: v for k, v in x.items() if k != "hash"} for x in KEYS])
        elif path == "/api/jobs":
            self._send(200, list_jobs())
        elif path == "/api/export":
            v = view_sub(q.get("id"))
            name = f'bench-{v["id"]}'
            if q.get("fmt") == "json":
                self._send(200, v, extra={"Content-Disposition": f'attachment; filename="{name}.json"'})
            elif q.get("fmt") == "txt":
                self._send(200, to_txt(v), "text/plain; charset=utf-8",
                           {"Content-Disposition": f'attachment; filename="{name}.txt"'})
            else:
                self._send(200, to_csv(v), "text/csv", {"Content-Disposition": f'attachment; filename="{name}.csv"'})
        else:
            self._send(404, {"error": "not found"})

    def _post(self, path):
        body = self._body()
        if path == "/api/import":
            if body.get("id") == MINE:
                raise RuntimeError("My configs has no URL to refresh")
            src = body.get("sub") or SUBS[body["id"]]["source"]
            self._send(200, {"id": import_sub(src)})
        elif path == "/api/mine/add":
            self._send(200, {"added": mine_add(body.get("text", ""))})
        elif path == "/api/mine/copy":
            self._send(200, {"added": mine_copy(body["sub_id"], body.get("keys") or [])})
        elif path == "/api/mine/remove":
            mine_remove(body.get("keys") or [])
            self._send(200, {"ok": True})
        elif path == "/api/sched/run":
            if not SCHED["running"]:
                SCHED_NOW.set()
            self._send(200, {"ok": True})
        elif path == "/api/tg/test":
            tok = body.get("tg_token")
            ok, err = tg.send(SET["tg_token"] if tok in (None, "", MASK) else tok, body.get("tg_chat") or SET["tg_chat"],
                              f"✅ {SET['panel_title']}: test message. Alerts are working.",
                              body["tg_proxy"] if "tg_proxy" in body else SET["tg_proxy"])
            self._send(200, {"ok": ok, "error": err})
        elif path == "/api/dns":
            self._send(200, {"rows": dns_resolve(body)})
        elif path == "/api/nettool/start":
            dns = bench.dns_list(SET)
            start = nettools.start_ping if body.get("tool") == "ping" else nettools.start_trace
            self._send(200, {"id": start(body, dns)})
        elif path == "/api/nettool/stop":
            nettools.stop(body.get("id"))
            self._send(200, {"ok": True})
        elif path == "/api/tls/check":
            self._send(200, tls_info(body.get("cert", ""), body.get("key", "")))
        elif path == "/api/tls/upload":
            self._send(200, tls_upload(body.get("cert_pem", ""), body.get("key_pem", "")))
        elif path == "/api/restart":
            self._send(200, {"ok": True})
            threading.Timer(0.6, restart_process).start()  # docker / run.sh / run.bat bring it back; the exe relaunches itself
        elif path == "/api/start":
            self._send(200, {"id": start_run(body)})
        elif path == "/api/stop":
            print(f"stop requested by {self.client_address[0]} ua={self.headers.get('User-Agent', '')[:40]}", flush=True)
            for r in active_runs():
                r.stop.set()
            self._send(200, {"ok": True})
        elif path == "/api/delete":
            if body["id"] == MINE:
                raise RuntimeError("My configs can't be deleted; remove configs with the ✕ button")
            delete_sub(body["id"])
            self._send(200, {"ok": True})
        elif path == "/api/settings":
            save_settings(body)
            self._send(200, public_settings())
        elif path == "/api/settings/reset":
            save_settings(DEFAULTS)
            self._send(200, public_settings())
        elif path == "/api/password":
            change_password(body)
            self._send(200, {"ok": True})
        elif path == "/api/keys":
            token, k = create_key(body.get("label"))
            self._send(200, {"key": token, "id": k["id"]})
        elif path == "/api/keys/delete":
            delete_key(body["id"])
            self._send(200, {"ok": True})
        elif path == "/api/jobs/purge":
            for j in list_jobs():
                if j["status"] not in ("queued", "running"):
                    delete_sub(j["id"])
            self._send(200, {"ok": True})
        elif path == "/api/purge-results":
            with SLOCK:
                for s in SUBS.values():
                    if not s.get("hidden"):
                        s["results"] = {}
                        save_sub(s)
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})


if __name__ == "__main__":
    load_subs()
    ensure_mine()
    prune_jobs()
    threading.Thread(target=prune_loop, daemon=True).start()
    threading.Thread(target=sched_loop, daemon=True).start()
    start_https()
    port = int(os.environ.get("PORT", "8765"))
    print(f"vpn-bench {VERSION} listening on {BIND}:{port} auth={'on' if (ENV_PASS or AUTH) else 'OFF'} subs={len(SUBS)} "
          f"keys={len(KEYS)} https={HTTPS_ACTIVE}", flush=True)
    if FROZEN and BIND in ("127.0.0.1", "localhost"):
        import webbrowser
        threading.Timer(1.5, lambda: webbrowser.open(f"http://127.0.0.1:{port}/")).start()
    # with "keep HTTP" off, the plain port only redirects to https
    ThreadingHTTPServer((BIND, port), Redirect if HTTPS_ACTIVE and not SET["https_keep_http"] else H).serve_forever()
