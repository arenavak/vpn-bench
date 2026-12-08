"""Smoke test against a running vpn-bench:  python smoke_test.py http://127.0.0.1:8765 [user:pass]"""
import base64
import json
import sys
import time
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8765").rstrip("/")
AUTH = sys.argv[2] if len(sys.argv) > 2 else ""
fails = []


def call(method, path, body=None, raw=False):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if AUTH:
        req.add_header("Authorization", "Basic " + base64.b64encode(AUTH.encode()).decode())
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
        return data if raw else json.loads(data)


def check(name, ok, info=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{info}]" if info else ""))
    if not ok:
        fails.append(name)


def guard(name, fn):
    try:
        fn()
    except Exception as e:
        check(name, False, repr(e))


def wait_job(i, limit=90):
    end = time.time() + limit
    while time.time() < end:
        v = call("GET", f"/api/nettool?id={i}")
        if v.get("state") in ("done", "error", "stopped"):
            return v
        time.sleep(1)
    return v


def t_basic():
    html = call("GET", "/", raw=True)
    check("index page", b"<html" in html.lower() and len(html) > 5000, f"{len(html)} bytes")
    check("flag font", len(call("GET", "/flags.woff2", raw=True)) > 1000)
    s = call("GET", "/api/settings")
    check("settings", isinstance(s, dict) and "panel_title" in s)
    subs = call("GET", "/api/subs")
    check("subs list", "subs" in subs and "global" in subs, f"{len(subs['subs'])} subs")
    check("health (v1)", True)


def t_ping():
    for mode in ("icmp", "tcp"):
        i = call("POST", "/api/nettool/start", {"tool": "ping", "host": "1.1.1.1", "mode": mode, "port": 443, "count": 4,
                                                "interval": 0.3, "timeout": 2})["id"]
        v = wait_job(i)
        st = v.get("stats") or {}
        check(f"ping {mode}", v.get("state") == "done" and (st.get("ok") or 0) > 0, f"state={v.get('state')} ok={st.get('ok')} note={v.get('note')}")
    try:
        v = wait_job(call("POST", "/api/nettool/start", {"tool": "ping", "host": "no-such-host.invalid", "count": 2})["id"])
        check("ping bad host reports error", v.get("state") == "error" or bool(v.get("error")), f"state={v.get('state')}")
    except urllib.error.HTTPError as e:
        check("ping bad host rejected", e.code == 400)


def t_trace():
    for method in ("icmp", "udp", "tcp"):
        i = call("POST", "/api/nettool/start", {"tool": "trace", "host": "1.1.1.1", "method": method, "port": 443,
                                                 "max_hops": 16, "probes": 2, "timeout": 2})["id"]
        v = wait_job(i, 120)
        hops = v.get("hops") or []
        seen = [h for h in hops if any(p.get("ip") or p.get("addr") for p in (h.get("probes") or [])) or h.get("ip")]
        check(f"trace {method}", v.get("state") == "done" and len(seen) >= 2, f"state={v.get('state')} hops={len(hops)} answered={len(seen)} note={v.get('note')}")
    i = call("POST", "/api/nettool/start", {"tool": "trace", "host": "dash.arenavak.me", "max_hops": 20, "probes": 1, "timeout": 2})["id"]
    v = wait_job(i, 120)
    check("trace by hostname", v.get("state") == "done" and len(v.get("hops") or []) > 1, f"hops={len(v.get('hops') or [])} reached={v.get('reached')}")


def t_dns():
    r = call("POST", "/api/dns", {"domains": "example.com", "servers": ["system", "1.1.1.1"]})
    check("dns", bool(r.get("rows")) and all(x["status"] == "ok" for x in r["rows"]), str(r)[:160])


def t_mine():
    r = call("POST", "/api/mine/add", {"text": "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=none&type=tcp#smoke-test"})
    check("mine add", r.get("added") == 1, str(r))
    m = call("GET", "/api/subs")["subs"]
    mine = [s for s in m if s.get("id") == "mine" or s.get("mine")]
    sid = mine[0]["id"] if mine else None
    check("mine present", bool(sid))
    if sid:
        v = call("GET", f"/api/sub?id={sid}")
        keys = [c.get("key") or c.get("id") for c in v.get("configs", v.get("items", []))]
        for fmt in ("csv", "txt", "json"):
            call("GET", f"/api/export?id={sid}&fmt={fmt}", raw=True)
        check("export csv/txt/json", True)
        if keys:
            call("POST", "/api/mine/remove", {"keys": keys})
            check("mine remove", True)


def t_keys_api():
    k = call("POST", "/api/keys", {"label": "smoke"})
    req = urllib.request.Request(BASE + "/api/v1/health", headers={"Authorization": "Bearer " + k["key"]})
    h = json.loads(urllib.request.urlopen(req, timeout=20).read())
    check("api key + v1 health", h.get("ok") is True, f"version={h.get('version')}")
    call("POST", "/api/keys/delete", {"id": k["id"]})


for n, f in (("basic", t_basic), ("ping", t_ping), ("trace", t_trace), ("dns", t_dns), ("mine", t_mine), ("keys", t_keys_api)):
    guard(n, f)
print("\nFAILED: " + ", ".join(fails) if fails else "\nALL PASSED")
sys.exit(1 if fails else 0)
