"""Ping and traceroute run from the panel's own network (stdlib only, raw ICMP sockets).

Jobs run in a background thread and are polled, so the UI shows hops / replies as they arrive.
Raw sockets need CAP_NET_RAW (docker's default, also set explicitly in docker-compose.yml).
"""
import errno
import ipaddress
import os
import random
import re
import select
import shutil
import subprocess
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import bench

JOBS = {}
_LOCK = threading.Lock()
HOP_GEO = {}  # ip -> {"cc","country","city","isp","ptr"}
_POOL = ThreadPoolExecutor(6)
MAX_JOBS = 40


def _cksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _echo(ident, seq, size):
    data = (b"vpn-bench-" * 8)[:max(size, 0)]
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, _cksum(hdr + data), ident, seq) + data


def _raw():
    return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)


def raw_ok():
    try:
        _raw().close()
        return True
    except OSError:
        return False


def _parse(pkt):
    """Raw IPv4 datagram -> (src_ip, icmp_type, icmp_code, icmp_body)."""
    ihl = (pkt[0] & 0x0F) * 4
    if len(pkt) < ihl + 8:
        return None
    t, c = pkt[ihl], pkt[ihl + 1]
    return socket.inet_ntoa(pkt[12:16]), t, c, pkt[ihl:]


def _new_job(kind, target):
    with _LOCK:
        if len(JOBS) >= MAX_JOBS:  # drop the oldest finished ones
            for k in sorted(JOBS, key=lambda k: JOBS[k]["t0"]):
                if JOBS[k]["state"] != "running":
                    JOBS.pop(k)
                if len(JOBS) < MAX_JOBS:
                    break
        jid = os.urandom(5).hex()
        JOBS[jid] = {"id": jid, "kind": kind, "target": target, "state": "running", "t0": time.time(),
                     "error": "", "stop": threading.Event()}
        return JOBS[jid]


def view(jid):
    j = JOBS.get(jid)
    if not j:
        raise RuntimeError("unknown job")
    return {k: v for k, v in j.items() if k != "stop"}


def stop(jid):
    j = JOBS.get(jid)
    if j:
        j["stop"].set()


def _target(host, dns, want_ip=True):
    host = (host or "").strip()
    if not host or len(host) > 253 or any(c in host for c in " /\\@"):
        raise RuntimeError("enter a hostname or IP address")
    ip = bench.resolve_ip(host, dns)
    if not ip:
        raise RuntimeError(f"cannot resolve {host}")
    return ip


# ------------------------------------------------------------------ geo for hops
def hop_info(ip):
    """Flag + location + reverse DNS for a hop (cached)."""
    if ip in HOP_GEO:
        return HOP_GEO[ip]
    a = ipaddress.ip_address(ip)
    if not a.is_global:
        kind = "CGNAT / shared" if ip.startswith("100.") else "Local / private"
        info = {"cc": "", "country": kind, "city": "", "isp": "", "local": True}
    else:
        g = bench.geo_single(ip) or {}
        info = {"cc": g.get("cc", ""), "country": g.get("country", ""), "city": g.get("city", ""),
                "isp": g.get("isp", ""), "local": False}
    try:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(3)
        try:
            info["ptr"] = socket.gethostbyaddr(ip)[0]
        finally:
            socket.setdefaulttimeout(old)
    except Exception:
        info["ptr"] = ""
    if info["cc"] or info["local"] or info["country"]:
        HOP_GEO[ip] = info
    return info


# ------------------------------------------------------------------ ping
def start_ping(body, dns):
    mode = body.get("mode") if body.get("mode") in ("icmp", "tcp") else "icmp"
    count = max(1, min(int(body.get("count") or 10), 200))
    interval = max(0.05, min(float(body.get("interval") or 0.5), 5))
    timeout = max(0.3, min(float(body.get("timeout") or 2), 10))
    size = max(0, min(int(body.get("size") or 56), 1400))
    port = max(1, min(int(body.get("port") or 443), 65535))
    host = (body.get("host") or "").strip()
    ip = _target(host, dns)
    note = ""
    if mode == "icmp" and not raw_ok():  # no root / NET_RAW: use the system ping, else TCP
        if shutil.which("ping"):
            mode, note = "sys", "using the system ping command (no raw-socket permission)"
        else:
            mode, note = "tcp", f"ICMP needs root/administrator (or NET_RAW in Docker); used TCP connect to port {port} instead"
    j = _new_job("ping", host)
    j.update(ip=ip, mode=mode, count=count, samples=[], stats={}, info=None, note=note)
    threading.Thread(target=_ping_job, args=(j, ip, mode, count, interval, timeout, size, port), daemon=True).start()
    _POOL.submit(lambda: j.__setitem__("info", hop_info(ip)))
    return j["id"]


def _ping_job(j, ip, mode, count, interval, timeout, size, port):
    try:
        ident = random.randrange(1, 65535)
        s = _raw() if mode == "icmp" else None
        sysping = mode == "sys"
        try:
            for seq in range(1, count + 1):
                if j["stop"].is_set():
                    break
                t0 = time.perf_counter()
                rtt = (_icmp_once(s, ip, ident, seq, size, timeout) if s else
                       _sys_ping(ip, timeout, size) if sysping else _tcp_once(ip, port, timeout))
                j["samples"].append(rtt)
                j["stats"] = bench.summarize(j["samples"], len(j["samples"]))
                rest = interval - (time.perf_counter() - t0)
                if seq < count and rest > 0:
                    j["stop"].wait(rest)
        finally:
            if s:
                s.close()
        j["state"] = "stopped" if j["stop"].is_set() else "done"
    except Exception as e:
        j["error"], j["state"] = f"{type(e).__name__}: {e}"[:200], "error"


def _icmp_once(s, ip, ident, seq, size, timeout):
    s.sendto(_echo(ident, seq, size), (ip, 0))
    t0 = time.perf_counter()
    end = t0 + timeout
    while True:
        left = end - time.perf_counter()
        if left <= 0:
            return None
        if not select.select([s], [], [], left)[0]:
            return None
        pkt, _ = s.recvfrom(2048)
        r = _parse(pkt)
        if not r:
            continue
        src, t, _c, body = r
        if t == 0 and src == ip and struct.unpack("!HH", body[4:8]) == (ident, seq):
            return round((time.perf_counter() - t0) * 1000, 2)
        if t == 3 and len(body) >= 36:  # destination unreachable for our packet
            inner = body[8:]
            ihl = (inner[0] & 0x0F) * 4
            if struct.unpack("!HH", inner[ihl + 4:ihl + 8]) == (ident, seq):
                return None


_NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _sys_ping(ip, timeout, size):
    """One echo through the OS ping command (works without privileges). Returns ms or None."""
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), "-l", str(size), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), "-s", str(size), ip]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout + 3, creationflags=_NOWIN).stdout
    except Exception:
        return None
    for line in out.decode("utf-8", "replace").splitlines():
        if re.search(r"ttl", line, re.I):  # a real reply line (errors from routers have no TTL)
            m = re.search(r"[=<]\s*([\d.]+)\s*ms", line, re.I)
            if m:
                return float(m.group(1)) if "<" not in line.split("ms")[0][-6:] else 0.5
    return None


def _tcp_once(ip, port, timeout):
    t0 = time.perf_counter()
    try:
        socket.create_connection((ip, port), timeout).close()
    except ConnectionRefusedError:
        pass  # a RST is still a round trip
    except OSError:
        return None
    return round((time.perf_counter() - t0) * 1000, 2)


# ------------------------------------------------------------------ traceroute
def start_trace(body, dns):
    method = body.get("method") if body.get("method") in ("icmp", "udp", "tcp") else "icmp"
    max_hops = max(1, min(int(body.get("max_hops") or 30), 64))
    queries = max(1, min(int(body.get("queries") or 3), 5))
    timeout = max(0.3, min(float(body.get("timeout") or 1.5), 10))
    port = max(1, min(int(body.get("port") or (443 if method == "tcp" else 33434)), 65535))
    host = (body.get("host") or "").strip()
    ip = _target(host, dns)
    sys_tool = None
    if os.name == "nt" or not raw_ok():  # Windows raw sockets never see "TTL exceeded": use tracert
        sys_tool = shutil.which("tracert" if os.name == "nt" else "traceroute")
        if not sys_tool:
            raise RuntimeError("traceroute needs raw sockets: run as root/administrator (Docker: NET_RAW)")
    j = _new_job("trace", host)
    j.update(ip=ip, method="icmp" if sys_tool else method, hops=[], max_hops=max_hops, info=None)
    if sys_tool:
        j["note"] = "using the system " + os.path.basename(sys_tool) + " (ICMP only)"
        threading.Thread(target=_sys_trace_job, args=(j, sys_tool, ip, max_hops, timeout), daemon=True).start()
        _POOL.submit(lambda: j.__setitem__("info", hop_info(ip)))
        return j["id"]
    threading.Thread(target=_trace_job, args=(j, ip, method, max_hops, queries, timeout, port), daemon=True).start()
    _POOL.submit(lambda: j.__setitem__("info", hop_info(ip)))
    return j["id"]


def _trace_job(j, dst, method, max_hops, queries, timeout, port):
    try:
        rs = _raw()
        ident = random.randrange(1, 65535)
        try:
            for ttl in range(1, max_hops + 1):
                if j["stop"].is_set():
                    break
                hop = {"ttl": ttl, "probes": [], "ip": "", "info": None, "reached": False}
                j["hops"].append(hop)
                _hop(rs, hop, dst, method, ttl, queries, timeout, port, ident)
                ips = [p["ip"] for p in hop["probes"] if p["ip"]]
                if ips:
                    hop["ip"] = max(set(ips), key=ips.count)
                    hop["ips"] = sorted(set(ips), key=ips.index)
                    _POOL.submit(_fill_hop, hop)
                if hop["reached"]:
                    break
        finally:
            rs.close()
        for h in j["hops"]:  # wait for the geo lookups so the final state is complete
            for _ in range(150):
                if h.get("info") is not None or not h["ip"]:
                    break
                time.sleep(0.2)
        j["state"] = "stopped" if j["stop"].is_set() else "done"
        j["reached"] = any(h["reached"] for h in j["hops"])
    except Exception as e:
        j["error"], j["state"] = f"{type(e).__name__}: {e}"[:200], "error"


def _sys_trace_job(j, tool, dst, max_hops, timeout):
    """Parse the OS tracert/traceroute output line by line (language independent: digits, 'ms', '*', IPv4)."""
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    if os.name == "nt":
        cmd = [tool, "-d", "-w", str(int(timeout * 1000)), "-h", str(max_hops), dst]
    else:
        cmd = [tool, "-n", "-w", str(max(1, int(timeout))), "-m", str(max_hops), dst]
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=_NOWIN)
        seen = []
        for raw in p.stdout:
            if j["stop"].is_set():
                p.kill()
                break
            line = raw.decode("utf-8", "replace").rstrip()
            seen.append(line)
            m = re.match(r"\s*(\d+)\s+(.*)$", line)
            if not m:
                continue
            ttl, rest = int(m.group(1)), m.group(2)
            ips = ip_re.findall(rest)
            rest_nums = ip_re.sub(" ", rest)
            rtts = []
            for tok in re.finditer(r"(<?\s*[\d.]+)\s*ms|(\*)", rest_nums):
                rtts.append(None if tok.group(2) else (0.5 if "<" in tok.group(1) else float(tok.group(1).replace("<", ""))))
            ip = ips[-1] if ips else ""
            hop = {"ttl": ttl, "ip": ip, "info": None, "reached": ip == dst, "ips": sorted(set(ips), key=ips.index),
                   "probes": [{"ip": ip if r is not None else "", "rtt": r} for r in rtts[:3]] or [{"ip": "", "rtt": None}]}
            j["hops"].append(hop)
            if ip:
                _POOL.submit(_fill_hop, hop)
        p.wait(timeout=5)
        if not j["hops"] and not j["stop"].is_set():  # tool died / printed nothing parseable: say why instead of an empty "done"
            raise RuntimeError(f"{os.path.basename(tool)} exited {p.returncode} without hops: " + " | ".join(x.strip() for x in seen if x.strip())[:160])
        for h in j["hops"]:
            for _ in range(150):
                if h.get("info") is not None or not h["ip"]:
                    break
                time.sleep(0.2)
        j["reached"] = any(h["reached"] for h in j["hops"])
        j["state"] = "stopped" if j["stop"].is_set() else "done"
    except Exception as e:
        j["error"], j["state"] = f"{type(e).__name__}: {e}"[:200], "error"


def _fill_hop(hop):
    try:
        hop["info"] = hop_info(hop["ip"])
    except Exception:
        hop["info"] = {"cc": "", "country": "", "city": "", "isp": "", "ptr": "", "local": False}


def _hop(rs, hop, dst, method, ttl, queries, timeout, port, ident):
    """Send `queries` probes with this TTL, then collect ICMP answers until all arrived or timeout."""
    pending = {}  # key -> (probe dict, send time, extra socket)
    socks = []
    try:
        for q in range(queries):
            seq = ttl * 8 + q  # unique per probe; also used as udp/tcp port offsets
            p = {"ip": "", "rtt": None}
            hop["probes"].append(p)
            t0 = time.perf_counter()
            if method == "icmp":
                rs.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                rs.sendto(_echo(ident, seq, 32), (dst, 0))
                pending[("icmp", seq)] = (p, t0)
            elif method == "udp":
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                dport = port + seq
                u.sendto(b"vpn-bench", (dst, dport))
                socks.append(u)
                pending[("udp", dport)] = (p, t0)
            else:
                c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                c.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                c.setblocking(False)
                try:
                    c.connect((dst, port))
                except OSError as e:
                    if e.errno not in (errno.EINPROGRESS, errno.EWOULDBLOCK, 10035):
                        raise
                socks.append(c)
                pending[("tcp", c.getsockname()[1])] = (p, t0, c)
        end = time.perf_counter() + timeout
        while pending:
            left = end - time.perf_counter()
            if left <= 0:
                break
            tcp_socks = [v[2] for v in pending.values() if len(v) == 3]
            r, w, _ = select.select([rs], tcp_socks, [], min(left, 0.2))
            now = time.perf_counter()
            for c in w:  # connect finished: open or refused => the destination answered
                err = c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                for k, v in list(pending.items()):
                    if len(v) == 3 and v[2] is c:
                        if err in (0, errno.ECONNREFUSED):
                            v[0].update(ip=dst, rtt=round((now - v[1]) * 1000, 1))
                            hop["reached"] = True
                            pending.pop(k)
                        else:  # failed because of an ICMP error (TTL exceeded...): the raw socket names the router
                            pending[k] = v[:2]
            if r:
                pkt, _a = rs.recvfrom(2048)
                x = _parse(pkt)
                if not x:
                    continue
                src, t, code, body = x
                if method == "icmp" and t == 0 and src == dst:
                    i, sq = struct.unpack("!HH", body[4:8])
                    v = pending.pop(("icmp", sq), None) if i == ident else None
                    if v:
                        v[0].update(ip=src, rtt=round((now - v[1]) * 1000, 1))
                        hop["reached"] = True
                elif t in (11, 3) and len(body) >= 36:
                    inner = body[8:]
                    ihl = (inner[0] & 0x0F) * 4
                    proto = inner[9]
                    key = None
                    if proto == 1 and method == "icmp":
                        i, sq = struct.unpack("!HH", inner[ihl + 4:ihl + 8])
                        key = ("icmp", sq) if i == ident else None
                    elif proto == 17 and method == "udp":
                        key = ("udp", struct.unpack("!H", inner[ihl + 2:ihl + 4])[0])
                    elif proto == 6 and method == "tcp":
                        key = ("tcp", struct.unpack("!H", inner[ihl:ihl + 2])[0])
                    v = pending.pop(key, None) if key else None
                    if v:
                        v[0].update(ip=src, rtt=round((now - v[1]) * 1000, 1))
                        if t == 3:  # unreachable from the destination itself (udp port closed) = arrived
                            hop["reached"] = hop["reached"] or src == dst or code == 3
                            if code in (0, 1, 9, 10, 13):
                                v[0]["note"] = "!" + str(code)
    finally:
        for c in socks:
            c.close()
