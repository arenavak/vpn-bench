"""Subscription fetching and share-link -> xray outbound conversion (vless/vmess/trojan/ss)."""
import base64
import hashlib
import json
import urllib.request
from urllib.parse import urlsplit, parse_qs, unquote


def fetch_subscription(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayN/7.0 vpn-bench"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


def split_links(text):
    text = text.strip()
    first = text.splitlines()[0] if text else ""
    if "://" not in first:
        try:
            text = _b64("".join(text.split()))
        except Exception:
            pass
    return [ln.strip() for ln in text.splitlines() if "://" in ln]


def _stream(net, sec, q, address):
    g = lambda k, d="": (q.get(k) or [d])[0]
    net = {"raw": "tcp", "splithttp": "xhttp"}.get(net, net) or "tcp"
    ss = {"network": net}
    host = g("host")
    path = g("path", "/")
    sni = g("sni") or host or address
    if sec == "tls":
        tls = {"serverName": sni}
        if g("fp"):
            tls["fingerprint"] = g("fp")
        if g("alpn"):
            tls["alpn"] = g("alpn").split(",")
        if g("allowInsecure") in ("1", "true") or g("insecure") in ("1", "true"):
            tls["allowInsecure"] = True
        ss["security"] = "tls"
        ss["tlsSettings"] = tls
    elif sec == "reality":
        r = {"serverName": g("sni"), "fingerprint": g("fp") or "chrome",
             "publicKey": g("pbk"), "shortId": g("sid"), "spiderX": g("spx")}
        if g("pqv"):
            r["mldsa65Verify"] = g("pqv")
        ss["security"] = "reality"
        ss["realitySettings"] = r
    else:
        ss["security"] = "none"

    if net == "ws":
        ws = {"path": unquote(path)}
        if host:
            ws["headers"] = {"Host": host}
        ss["wsSettings"] = ws
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": unquote(g("serviceName") or g("path")),
                              "multiMode": g("mode") == "multi", "authority": g("authority")}
    elif net == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": unquote(path), "host": host}
    elif net == "xhttp":
        x = {"path": unquote(path), "host": host}
        if g("mode"):
            x["mode"] = g("mode")
        if g("extra"):
            try:
                x["extra"] = json.loads(unquote(g("extra")))
            except Exception:
                pass
        ss["xhttpSettings"] = x
    elif net == "kcp":
        ss["kcpSettings"] = {"header": {"type": g("headerType", "none")}, "seed": g("seed")}
    elif net == "tcp" and g("headerType") == "http":
        ss["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [unquote(path)], "headers": {"Host": [h for h in host.split(",") if h]}}}}
    return ss


def parse_link(link):
    """Returns dict(name, proto, net, sec, address, port, outbound) or raises ValueError."""
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vmess":
        j = json.loads(_b64(link.split("://", 1)[1].split("#")[0]))
        addr, port = j["add"], int(j["port"])
        q = {k: [str(v)] for k, v in j.items() if v not in (None, "")}
        q["sni"] = [j.get("sni") or j.get("host") or ""]
        q["headerType"] = [j.get("type", "")]
        sec = "tls" if j.get("tls") in ("tls", "reality") else "none"
        net = j.get("net", "tcp")
        out = {"protocol": "vmess", "settings": {"vnext": [{"address": addr, "port": port, "users": [
            {"id": j["id"], "alterId": int(j.get("aid") or 0), "security": j.get("scy") or "auto"}]}]},
            "streamSettings": _stream(net, sec, q, addr)}
        return dict(name=j.get("ps") or addr, proto="vmess", net=net, sec=sec, address=addr, port=port, outbound=out)

    u = urlsplit(link)
    name = unquote(u.fragment) or u.hostname or "?"
    q = parse_qs(u.query)
    g = lambda k, d="": (q.get(k) or [d])[0]

    if scheme == "ss":
        body = link.split("://", 1)[1].split("#")[0].split("?")[0]
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            try:
                userinfo = _b64(userinfo)
            except Exception:
                userinfo = unquote(userinfo)
        else:
            dec = _b64(body)
            userinfo, hostport = dec.rsplit("@", 1)
        method, password = userinfo.split(":", 1)
        addr, port = hostport.rsplit(":", 1)
        addr = addr.strip("[]")
        if g("plugin"):
            raise ValueError("ss plugin not supported")
        out = {"protocol": "shadowsocks", "settings": {"servers": [
            {"address": addr, "port": int(port), "method": method, "password": password}]}}
        return dict(name=name, proto="ss", net="tcp", sec="none", address=addr, port=int(port), outbound=out)

    if scheme in ("vless", "trojan"):
        addr, port = u.hostname, u.port
        if not addr or not port:
            raise ValueError("no host/port")
        net = g("type", "tcp")
        sec = g("security", "tls" if scheme == "trojan" else "none")
        stream = _stream(net, sec, q, addr)
        if scheme == "vless":
            user = {"id": unquote(u.username or ""), "encryption": g("encryption", "none")}
            if g("flow"):
                user["flow"] = g("flow")
            out = {"protocol": "vless", "settings": {"vnext": [{"address": addr, "port": port, "users": [user]}]},
                   "streamSettings": stream}
        else:
            out = {"protocol": "trojan", "settings": {"servers": [
                {"address": addr, "port": port, "password": unquote(u.username or "")}]},
                "streamSettings": stream}
        return dict(name=name, proto=scheme, net=stream["network"], sec=stream["security"],
                    address=addr, port=port, outbound=out)

    raise ValueError(f"unsupported scheme {scheme}")


def parse_subscription(text):
    items = []
    for ln in split_links(text):
        try:
            it = parse_link(ln)
            it["status"] = "queued"
            it["key"] = hashlib.sha1(json.dumps(it["outbound"], sort_keys=True).encode()).hexdigest()[:12]
        except Exception as e:
            scheme = ln.split("://", 1)[0]
            frag = unquote(ln.split("#", 1)[1]) if "#" in ln else scheme
            it = dict(name=frag, proto=scheme, net="", sec="", address="", port=0, outbound=None,
                      status="unsupported", error=str(e)[:120],
                      key=hashlib.sha1(ln.encode()).hexdigest()[:12])
        items.append(it)
    return items
