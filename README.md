<div align="center">
    <img src="https://raw.githubusercontent.com/FreeNetLabs/bugscanx/refs/heads/main/assets/logo.png" width="128" height="128"/>
    <h1>BugScanX-ZL</h1>
    <p><b>All-in-One Tool for Finding SNI Bug Hosts</b></p>
    <p><sub>Community continuation ("ZL") of <a href="https://github.com/FreeNetLabs/bugscanx">BugScanX</a> by Ayan Rajpoot</sub></p>
</div>

<p align="center">
    <img src="https://img.shields.io/badge/version-1.5.1-8ccf7e?labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/badge/python-3.9%2B-67b0e8?labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/badge/license-MIT-f39c12?labelColor=1e2528&style=for-the-badge"/>
</p>

## 🎯 Overview

**BugScanX-ZL** is a bug host discovery tool for finding working SNI/HTTP hosts suitable for tunneling applications. It continues the original BugScanX with scanner fixes, much better subdomain coverage and faster response checks. See [PATCH-NOTES.md](PATCH-NOTES.md) for every change.

## ✨ Features

### 🎯 Host Scanner

- **Direct / DirectNon302**: HTTP/HTTPS checks with any HTTP method. Choose **Auto / HTTP / HTTPS** (Auto uses HTTPS on 443, 8443, 2053, 2083, 2087, 2096, 9443). Only response headers are read, so big or slow pages don't slow the scan.
- **SSL/SNI**: TLS handshake check, with an optional "trusted certificates only" mode.
- **ProxyTest**: Custom payloads (e.g. websocket upgrade); `101` responses are detected even when the connection stays open.
- **ProxyRoute**: Requests through your own HTTP proxy, with optional authentication.
- **Ping**: TCP connectivity check (IPv4 and IPv6).
- **SpeedTest**: Downloads a bounded slice of each host and keeps only the hosts above a minimum real speed (default 2 Mbps), so a big domain list can be trimmed to hosts fast enough to tunnel through.
- **Auto subdomain expansion**: Pick a hosts file and it finds subdomains of each main domain first (each domain once, public-suffix aware), then scans the merged list.
- End-of-scan summary of failed checks (timeouts, refused, DNS, TLS…), so a broken connection never looks like "no results".

### 🔍 Subdomain Finder

- **Sources**: crt.sh, CertSpotter, RapidDNS, HackerTarget, AlienVault, urlscan and the Wayback Machine.
- **Thorough mode**: waits for slow sources such as crt.sh and retries when they're busy, so it finds the most subdomains.
- **Fast mode**: short timeouts and skips Wayback. Much quicker for big lists, but can miss names.
- **Optional DNS check** of ~90 common names (www, api, mail…) to find hosts missing from public records, ignoring DNS-wildcard domains.
- Never overwrites an existing file without asking (Append / Overwrite / Cancel).

> No tool can find every subdomain. Passive sources only know names that appear in public records (certificates, archives, past scans).

### 🌐 IP Lookup, 🚪 Port Scanner, 🔎 DNS & Host Info, 📁 File Toolkit

Reverse-IP lookup and CIDR processing, a port scanner (common ports or all 1–65535), DNS records, host/CDN/TLS details, and file split/merge/dedupe tools.

## ⚡ Installation

Requires **Python 3.9+** (works on Termux).

```bash
# 1. Remove the original package if you have it - both provide the
#    same "bugscanx" module and would conflict
pip uninstall -y bugscan-x

# 2. Install BugScanX-ZL from GitHub
pip install git+https://github.com/x-kevinbro/bugscanx-zl.git@main
```

> ⚠️ Do **not** run `pip install bugscan-x` - that installs the original BugScanX from PyPI and replaces ZL.

From a local clone (for development):

```bash
git clone https://github.com/x-kevinbro/bugscanx-zl.git
cd bugscanx-zl
pip install -e ".[test]"
pytest
```

## 🎮 Usage

```bash
bugscanx      # or: bugscan-x, bx
```

**Updating**: use menu **9 UPDATE**. It updates from this repository only (`git pull` in a clone, otherwise `pip install git+…`). While the repository is private, set `GITHUB_TOKEN` so the version check can read it.

## 🚀 SNI Speed Test (`bugscanx-sni`)

Given a VLESS share URL and a host list, this swaps the tunnel SNI to each host in turn, starts a local Xray client, downloads a test file through the tunnel and keeps only the hosts faster than a minimum speed.

```bash
bugscanx-sni \
  --config "vless://UUID@x.uploadfile.zip:443?encryption=none&security=tls&sni=aka.ms&alpn=h2,http/1.1&fp=chrome&allowInsecure=1&type=tcp&headerType=none#name" \
  --hosts hosts.txt \
  --url http://YOUR_VPS_IP:8080/test.bin \
  --min-mbps 2
```

- `--url` is the file to download through the tunnel. For the most accurate VPS→local reading, host a file on your VPS (for example `dd if=/dev/zero of=test.bin bs=1M count=10` then `python3 -m http.server 8080`), otherwise a public file works too.
- Results: `fast_hosts.txt` (hosts ≥ threshold, fastest first) and `sni_speedtest_results.csv` (all speeds).
- TLS: when the template uses `allowInsecure=1` and the local Xray no longer supports that field, the script automatically fetches the VPS certificate and uses `pinnedPeerCertSha256` instead.
- Requires a local `xray` binary on your `PATH` (point at it with `--xray /path/to/xray.exe`).
- `--template full.json` reuses the **exact full client config exported from v2rayN** (right-click the server → export full config, paste it into a `.json` file) and only swaps the SNI per host. This is the most reliable mode, because nothing about the working app config is re-invented.
- `--debug` shows xray's own logs and keeps the generated config files (paths are printed), which is what you want when a host that works in the app shows 0 Mbps here.
- A host showing `0.00 Mbps` usually means the ISP resets/blocks the tunnel when that SNI is used - exactly what the scan is looking for. Internal-looking hosts (`*.corp.*`, `*.internal.*`) almost always do this. Always sanity-check with a host you know works in the app (e.g. `echo aka.ms > one.txt`) before scanning a big list.

## ⚙️ Environment variables

| Variable | Effect |
|---|---|
| `BUGSCANX_DEBUG=1` | Write full error details to `bugscanx-debug.log` |
| `BUGSCANX_INSECURE_SOURCES=1` | Don't verify TLS certificates of subdomain data sources (only behind a proxy you trust) |
| `GITHUB_TOKEN` | Lets the updater read a private repository |
| `BUGSCANX_ZL_REPO` / `BUGSCANX_ZL_BRANCH` | Update from a different repository or branch |
| `OTX_API_KEY` | Enables the AlienVault OTX subdomain source (free key at otx.alienvault.com - it refuses anonymous queries) |
| `CERTSPOTTER_API_KEY` | Higher CertSpotter quota (anonymous: about 10 searches, then a cooldown) |
| `URLSCAN_API_KEY` | Higher urlscan.io quota (anonymous: 30 searches / minute) |
| `C99_API_KEY` | Adds the C99.nl subdomain finder (paid API key from api.c99.nl - the free web form blocks automated use) |

---

<div align="center">
    <p>
        Original project: <a href="https://github.com/FreeNetLabs/bugscanx">FreeNetLabs/bugscanx</a> •
        <a href="https://github.com/Ayanrajpoot10">👨‍💻 Original developer</a> •
        <a href="https://t.me/BugScanX">💬 Telegram</a>
    </p>
    <p><sub>⚠️ This tool is intended for educational and authorized testing purposes only. Only scan hosts you own or have permission to test. Use responsibly and legally.</sub></p>
</div>