# VPN Bench

Tests VPN subscriptions the way a real client would. Every config is started in its own
[xray-core](https://github.com/XTLS/Xray-core) instance and measured through a local HTTP relay. Pure Python standard
library, one small web panel, no dependencies to install.

- **Latency**: N HTTP-relay pings per config (new connection each) -> loss, min/avg/P50/P90/P95/P99/max, jitter
- **Speed**: download and upload Mbps through the config
- **Locations**: server location (where the config's IP/domain is) and destination location (where traffic exits), with flags
- **Score**: 0-100 with a verdict, weights configurable
- **Own-network baseline** measured with no VPN before every full test, so you know the ceiling of the line
- **App checks**: Telegram, YouTube, Instagram, ChatGPT, Netflix, Google through each config
- **Saved subscriptions**, a manual **My configs** list, per-config *Test* buttons, CSV / TXT / JSON export
- **Scheduled tests** with Telegram alerts (config down / recovered / score drop)
- **Network tools**: DNS resolve, **ping** (ICMP / TCP) and **traceroute** (ICMP / UDP / TCP) with a country flag per hop
- **HTTPS** with your own certificate
- **Settings**: DNS servers, IP version, URLs, scoring weights, API limits, login
- **REST API** (`/api/v1`) with API keys, so other tools can queue tests

Protocols: vless, vmess, trojan, shadowsocks over tcp / ws / grpc / httpupgrade / xhttp / kcp, TLS and Reality.

## Import a subscription

1. Open the panel and choose **Tests**.
2. Paste your subscription URL (the `https://...` link from your provider; base64 or plain lists both work) into the
   *Subscription* box and click **Import**. You can also paste a single `vless://`, `vmess://`, `trojan://` or `ss://` link
   (or several, one per line) under **My configs**.
3. Every config shows up in the table. Click **Start** to test all of them, or the **Test** button on one row.

Imported subscriptions are saved automatically (pick them from the dropdown, **Refresh** re-downloads the list).

## Download and run

Get the zip for your system from the [Releases](../../releases) page (xray-core is included).

From source, any OS with Python 3.8+: put `xray` / `xray.exe` next to the repo and run `./run.sh` or `run.bat`.

**Linux / macOS-style shell** (`linux-amd64`, `linux-arm64`; needs Python 3.8+):

```sh
unzip vpn-bench-*-linux-amd64.zip && cd vpn-bench-*-linux-amd64
PANEL_USER=admin PANEL_PASS=change-me BIND=0.0.0.0 ./run.sh      # or just ./run.sh for local-only, no login
```

**Windows** (`windows-amd64`; nothing to install, Python is bundled): unzip, keep `vpn-bench.exe` and `xray.exe` in the
same folder and double-click `vpn-bench.exe`. The panel opens in your browser (<http://127.0.0.1:8765/>). Keep the black
window open while you use it. If SmartScreen warns about an unknown publisher, choose *More info -> Run anyway*.

On Windows set the variables in a terminal first (`set PANEL_PASS=...`, then run the exe). Without `PANEL_PASS` the panel has no login and only listens on 127.0.0.1. Set `PANEL_PASS` (and `BIND=0.0.0.0`) before
exposing it. Data (subscriptions, results, settings) lives in `./data`; change it with `DATA_DIR`. Port: `PORT`.

ICMP ping and traceroute need raw sockets: run as root (Linux) or administrator (Windows). Without that, ping falls back
to a TCP connect and traceroute shows a hint.

## Docker

```sh
cp .env.example .env      # set PANEL_PASS
docker compose up -d      # panel on :8765 (https :8766 when enabled)
```

Prebuilt images are on the Releases page (`vpn-bench-0.6-docker-amd64.tar.gz`, `-arm64.tar.gz`), handy when the
host cannot reach Docker Hub:

```sh
gunzip -c vpn-bench-0.6-docker-arm64.tar.gz | docker load     # tags it vpn-bench:0.6
docker compose up -d                                          # uses that image; `docker compose up -d --build` builds from source
```

The image downloads xray-core for the build architecture (`--platform linux/arm64` works without emulation).
For an arm64 image: `docker buildx build --platform linux/arm64 -t vpn-bench .`

## Build the release zips

```sh
python package.py         # -> dist/vpn-bench-<version>-{linux-amd64,linux-arm64,windows-amd64}.zip
```

## Smoke test

With a panel running (any platform, container included), check the whole surface (panel, ping, traceroute, DNS,
configs, API keys):

```sh
python smoke_test.py http://127.0.0.1:8765 [user:pass]
```

Windows has no raw-socket traceroute, so it shows the system `tracert` (ICMP only) and the UDP/TCP methods fall back
to it. Behind some NATs (e.g. Docker on WSL2) a TCP traceroute is answered by the NAT itself and ends at hop 1.

## API in 30 seconds

```sh
curl -s http://HOST:8765/api/v1/tests -H "Authorization: Bearer vb_..." -H "Content-Type: application/json" \
  -d '{"links":["vless://UUID@host:443?type=ws&security=tls#name"],"pings":20,"speed":false,"wait":60}'
```

See the **API & keys** page in the panel for the full reference.

## Notes

Results reflect the network the panel runs on. A lossy or filtered line affects every config equally, which is why the
own-network baseline is measured first: compare configs relative to it and to each other.

MIT licensed. xray-core is MPL-2.0 (its license ships as `XRAY-LICENSE`).
