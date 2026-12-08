"""Builds release zips: vpn-bench-<version>-{linux-amd64,linux-arm64,windows-amd64}.zip into ./dist.

Each zip holds the app, the launcher, docs and the matching xray-core binary (downloaded from XTLS/Xray-core).
Run:  python package.py
"""
import io
import os
import re
import stat
import urllib.request
import zipfile

XRAY_VERSION = "v26.11.9"
TARGETS = {  # zip name -> (xray release asset, binary inside it, launcher)
    "linux-amd64": ("Xray-linux-64.zip", "xray", "run.sh"),
    "linux-arm64": ("Xray-linux-arm64-v8a.zip", "xray", "run.sh"),
    "windows-amd64": ("Xray-windows-64.zip", "xray.exe", "run.bat"),
}
HERE = os.path.dirname(os.path.abspath(__file__))
version = re.search(r'VERSION = "([^"]+)"', open(os.path.join(HERE, "app", "server.py"), encoding="utf-8").read()).group(1)
os.makedirs(os.path.join(HERE, "dist"), exist_ok=True)


def add(z, path, arc, mode=0o644, data=None):
    info = zipfile.ZipInfo(arc, (2026, 1, 1, 0, 0, 0))
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    if data is None:
        data = open(path, "rb").read()
        if arc.endswith(".bat"):
            data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        elif arc.endswith((".sh", ".py", ".md")):
            data = data.replace(b"\r\n", b"\n")
    z.writestr(info, data)


for name, (asset, binary, launcher) in TARGETS.items():
    url = f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/{asset}"
    print("fetch", url)
    xz = zipfile.ZipFile(io.BytesIO(urllib.request.urlopen(url, timeout=120).read()))
    root = f"vpn-bench-{version}-{name}"
    out = os.path.join(HERE, "dist", root + ".zip")
    with zipfile.ZipFile(out, "w") as z:
        add(z, None, f"{root}/{binary}", 0o755, xz.read(binary))
        add(z, None, f"{root}/XRAY-LICENSE", data=xz.read("LICENSE"))
        add(z, os.path.join(HERE, launcher), f"{root}/{launcher}", 0o755)
        for f in ("README.md", "LICENSE", ".env.example"):
            add(z, os.path.join(HERE, f), f"{root}/{f}")
        for d, _, files in os.walk(os.path.join(HERE, "app")):
            if "__pycache__" in d:
                continue
            for f in files:
                p = os.path.join(d, f)
                add(z, p, f"{root}/" + os.path.relpath(p, HERE).replace(os.sep, "/"))
    print("wrote", out, round(os.path.getsize(out) / 1e6, 1), "MB")
