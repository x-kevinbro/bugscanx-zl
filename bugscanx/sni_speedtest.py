"""SNI speed tester over a VLESS tunnel.

Given a VLESS share URL and a host list, this tool swaps the tunnel SNI to
each host in turn, starts a local Xray client, downloads a test file through
the tunnel and keeps only the hosts that are faster than a minimum speed.

Traffic path per host:

    local app -> SOCKS5 (xray) -> TLS (SNI = host) -> VPS (VLESS) -> test URL

The real download throughput on the VPS -> local leg is what this measures,
which is exactly what an ISP throttles based on the SNI host. Only standard
library (no pip deps) is needed, but a local ``xray`` binary is required.

Typical run:

    bugscanx-sni --config "vless://..." --hosts hosts.txt \
        --url http://YOUR_VPS_IP:8080/test.bin
"""

import argparse
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

DEFAULT_SOCKS_PORT = 10808
DEFAULT_MIN_MBPS = 2.0
DEFAULT_MAX_SECONDS = 5.0
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_TEST_URL = "http://speedtest.tele2.net/10MB.zip"
DEFAULT_FAST_FILE = "fast_hosts.txt"
DEFAULT_RESULTS_FILE = "sni_speedtest_results.csv"


def parse_vless_url(url):
    """Turn a vless:// share URL into a small dict of its settings."""
    u = urllib.parse.urlparse(url)
    if u.scheme.lower() != "vless":
        raise ValueError("not a vless:// URL")
    if not u.username or not u.hostname:
        raise ValueError("vless:// URL is missing the uuid or server address")

    q = urllib.parse.parse_qs(u.query)

    def one(key, default=""):
        values = q.get(key)
        return values[0] if values else default

    alpn = [a for a in one("alpn", "").split(",") if a]
    return {
        "id": urllib.parse.unquote(u.username),
        "address": u.hostname,
        "port": int(u.port or 443),
        "encryption": one("encryption", "none"),
        "security": one("security", "none").lower(),
        "sni": one("sni", ""),
        "alpn": alpn,
        "fp": one("fp", ""),
        "allowInsecure": one("allowInsecure", "0") in ("1", "true", "yes", "on"),
        "network": one("type", "tcp").lower(),
        "headerType": one("headerType", "none").lower(),
        "host": one("host", ""),
        "path": one("path", ""),
        "flow": one("flow", ""),
        "name": urllib.parse.unquote(u.fragment or ""),
    }


def build_xray_config(base, host, socks_port, socks_host="127.0.0.1",
                      insecure="verify", cert_pin=None):
    """Build a single-hop Xray client config with `host` as the TLS SNI.

    `insecure` controls how the (spoofed) TLS certificate is accepted:
      - "verify":        default verification (only when the template didn't
                         set allowInsecure)
      - "allowInsecure": old Xray field (matches the template directly)
      - "pin":           pinnedPeerCertSha256 (new Xray's replacement)
    """
    stream = {"network": base["network"]}

    if base["security"] == "tls":
        tls = {"serverName": host or base["sni"]}
        if insecure == "allowInsecure":
            tls["allowInsecure"] = True
        elif insecure == "pin" and cert_pin:
            tls["pinnedPeerCertSha256"] = cert_pin
        if base["alpn"]:
            tls["alpn"] = base["alpn"]
        if base["fp"]:
            tls["fingerprint"] = base["fp"]
        stream["security"] = "tls"
        stream["tlsSettings"] = tls

    if base["network"] == "tcp" and base["headerType"] == "http":
        header = {"type": "http"}
        if base["host"]:
            header["host"] = [base["host"]]
        if base["path"]:
            header["path"] = base["path"]
        stream["tcpSettings"] = {"header": header}

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": socks_host,
                "port": int(socks_port),
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False, "userLevel": 0},
            }
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": base["address"],
                            "port": base["port"],
                            "users": [
                                {
                                    "id": base["id"],
                                    "encryption": base["encryption"],
                                    **({"flow": base["flow"]} if base["flow"] else {}),
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        ],
        "routing": {"domainStrategy": "AsIs", "rules": []},
    }


def load_template(path):
    """Load a full xray client config exported from v2rayN/NekoBox."""
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def build_from_template(template, host, socks_port, socks_host="127.0.0.1"):
    """Patch an exported full xray config: swap only the SNI to `host`.

    The whole point of --template: the app already proved this exact config
    works, so we reuse it verbatim and only replace the TLS/reality
    serverName per host. The local socks inbound is pointed at socks_port.
    """
    cfg = json.loads(json.dumps(template))  # deep copy via json round-trip

    patched = False
    for outbound in cfg.get("outbounds", []):
        if outbound.get("protocol") not in ("vless", "vmess", "trojan"):
            continue
        stream = outbound.get("streamSettings") or {}
        for key in ("tlsSettings", "realitySettings"):
            settings = stream.get(key)
            if isinstance(settings, dict):
                settings["serverName"] = host
                patched = True
    if not patched:
        raise ValueError(
            "template has no vless/vmess/trojan outbound with tlsSettings/realitySettings"
        )

    inbounds = cfg.setdefault("inbounds", [])
    for inbound in inbounds:
        if inbound.get("protocol") == "socks":
            inbound["listen"] = socks_host
            inbound["port"] = int(socks_port)
            break
    else:
        inbounds.insert(0, {
            "tag": "socks-in",
            "listen": socks_host,
            "port": int(socks_port),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False, "userLevel": 0},
        })

    cfg["log"] = {"loglevel": "warning"}
    return cfg


def fetch_cert_pin(host, port, sni=None, timeout=10):
    """Return the SHA256 hex of the server's leaf certificate.

    Used for Xray's `pinnedPeerCertSha256` (the replacement for the removed
    `allowInsecure` field). The VPS serves the same certificate on every SNI,
    so a single pin covers the whole scan.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        tls_sock = ctx.wrap_socket(raw, server_hostname=sni or None)
        der = tls_sock.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError("server did not present a certificate")
    return hashlib.sha256(der).hexdigest()


def xray_supports_allow_insecure(xray_bin, base, socks_port, socks_host="127.0.0.1"):
    """Probe whether this xray still accepts the `allowInsecure` field."""
    cfg = build_xray_config(
        base, base.get("sni") or "invalid.invalid", socks_port,
        socks_host=socks_host, insecure="allowInsecure",
    )
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(cfg, fh)
        path = fh.name
    try:
        proc = subprocess.run(
            [xray_bin, "-test", "-c", path],
            capture_output=True, text=True, timeout=30,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return True
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed during SOCKS5 handshake")
        buf += chunk
    return buf


def _socks_handshake(sock, host, port):
    """Perform a no-auth SOCKS5 CONNECT to host:port over an open socket."""
    sock.sendall(b"\x05\x01\x00")
    if _recv_exact(sock, 2) != b"\x05\x00":
        raise OSError("SOCKS5 proxy refused (auth not accepted)")

    try:
        addr = b"\x01" + socket.inet_aton(host)  # IPv4
    except OSError:
        try:
            addr = b"\x04" + socket.inet_pton(socket.AF_INET6, host)  # IPv6
        except OSError:
            encoded = host.encode("idna")
            if len(encoded) > 255:
                raise ValueError(f"hostname too long: {host}")
            addr = b"\x03" + bytes([len(encoded)]) + encoded  # domain

    sock.sendall(b"\x05\x01\x00" + addr + port.to_bytes(2, "big"))
    head = _recv_exact(sock, 4)
    if head[0] != 0x05 or head[1] != 0x00:
        raise OSError(f"SOCKS5 connect failed (code {head[1]})")

    atyp = head[3]
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0])
    elif atyp == 4:
        _recv_exact(sock, 16)


def download_through(url, socks_host, socks_port, max_bytes, max_seconds, timeout=12):
    """Download `url` through the SOCKS5 tunnel and return (bytes, seconds)."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"unsupported test URL: {url}")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    _socks_handshake(sock, host, port)

    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=host)

    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: bugscanx-sni-speedtest/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode()
    sock.sendall(req)

    start = time.monotonic()
    total = 0
    sock.settimeout(0.5)
    try:
        while total < max_bytes:
            if time.monotonic() - start >= max_seconds:
                break
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                break
            total += len(chunk)
    finally:
        sock.close()
    return total, time.monotonic() - start


def read_hosts(path):
    # PowerShell's `echo > hosts.txt` writes UTF-16, so sniff the encoding.
    with open(path, "rb") as f:
        raw = f.read()
    text = None
    for encoding in ("utf-8-sig", "utf-16"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = raw.decode("utf-8", errors="replace")

    hosts = []
    for line in text.splitlines():
        host = line.strip()
        if host and not host.startswith(("#", "*")):
            hosts.append(host)
    return hosts


def _no_window_flags():
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def _port_in_use(host, port):
    with socket.socket() as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def _pick_free_port(host="127.0.0.1"):
    with socket.socket() as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def _wait_socks(host, port, proc, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("xray exited before the SOCKS port opened")
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"SOCKS port {host}:{port} never opened")


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def format_mbps(mbps):
    return f"{mbps:.2f}"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="SNI speed test over a VLESS tunnel (keeps hosts >= min speed)."
    )
    parser.add_argument("--config", required=True, help="vless:// share URL (the template)")
    parser.add_argument("--template", default="",
                        help="full xray client config (JSON) exported from v2rayN; "
                             "if given, only the SNI is swapped per host - everything "
                             "else stays exactly as the working app config")
    parser.add_argument("--hosts", required=True, help="file with one host per line")
    parser.add_argument("--url", default=DEFAULT_TEST_URL, help="test download URL")
    parser.add_argument("--min-mbps", type=float, default=DEFAULT_MIN_MBPS)
    parser.add_argument("--xray", default="xray", help="path/name of the xray binary")
    parser.add_argument("--debug", action="store_true", help="show xray's own logs (handy when a host fails)")
    parser.add_argument("--pin", default="", help="cert SHA256 for pinnedPeerCertSha256 (auto-fetched if omitted)")
    parser.add_argument("--socks-port", type=int, default=DEFAULT_SOCKS_PORT)
    parser.add_argument("--max-seconds", type=float, default=DEFAULT_MAX_SECONDS)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--fast", default=DEFAULT_FAST_FILE, help="output: hosts >= min speed")
    parser.add_argument("--results", default=DEFAULT_RESULTS_FILE, help="output: full host,speed csv")
    args = parser.parse_args(argv)

    base = parse_vless_url(args.config)
    hosts = read_hosts(args.hosts)
    if not hosts:
        print(f"[!] no hosts in {args.hosts}")
        return 1

    # If the socks port is taken (e.g. v2rayN is already running on 10808),
    # our xray would fail to bind and we'd silently test against the OTHER
    # proxy on that port. Grab a free port instead.
    socks_port = args.socks_port
    if _port_in_use("127.0.0.1", socks_port):
        new_port = _pick_free_port()
        print(f"[!] port {socks_port} already in use (v2rayN running?) - using port {new_port}")
        socks_port = new_port

    # Optional: reuse the exact full config exported from the working app.
    template = None
    if args.template:
        template = load_template(args.template)
        build_from_template(  # sanity check up front, not mid-scan
            template, base["sni"] or "example.com", socks_port
        )

    # Decide how to accept the (spoofed) TLS certificate. Their template uses
    # allowInsecure=1; new Xray builds removed that field, so switch to a
    # pinned cert hash in that case.
    insecure = "verify"
    cert_pin = None
    if template is None and base["security"] == "tls" and base["allowInsecure"]:
        insecure = "allowInsecure"
        if not xray_supports_allow_insecure(args.xray, base, socks_port):
            insecure = "pin"
            cert_pin = (args.pin or "").strip() or None
            if not cert_pin:
                print("[*] this xray dropped allowInsecure - fetching VPS cert once...")
                cert_pin = fetch_cert_pin(
                    base["address"], base["port"], base["sni"] or base["address"]
                )
                print(f"[*] pinnedPeerCertSha256 = {cert_pin}")

    print(f"[*] {len(hosts)} host(s), min {args.min_mbps} Mbps, test URL: {args.url}")
    print(f"[*] server {base['address']}:{base['port']}  (SNI template: {base.get('sni') or '-'})")
    if template is not None:
        print(f"[*] using exported app config as template: {args.template}")

    results = []
    for index, host in enumerate(hosts, 1):
        cfg_path = None
        proc = None
        try:
            if template is not None:
                config = build_from_template(template, host, socks_port)
            else:
                config = build_xray_config(
                    base, host, socks_port, insecure=insecure, cert_pin=cert_pin
                )
            if args.debug:
                config["log"]["loglevel"] = "info"
            with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False, encoding="utf-8", prefix="bugscanx_sni_"
            ) as fh:
                json.dump(config, fh)
                cfg_path = fh.name
            if args.debug:
                print(f"    [debug] xray config: {cfg_path}")

            proc = subprocess.Popen(
                [args.xray, "run", "-c", cfg_path],
                # In debug mode xray must inherit the console, so no
                # CREATE_NO_WINDOW (that flag detaches stdio on Windows).
                stdout=None if args.debug else subprocess.DEVNULL,
                stderr=None if args.debug else subprocess.DEVNULL,
                creationflags=0 if args.debug else _no_window_flags(),
            )
            _wait_socks("127.0.0.1", socks_port, proc)

            total_bytes, elapsed = download_through(
                args.url, "127.0.0.1", socks_port, args.max_bytes, args.max_seconds
            )
        except Exception as exc:  # noqa: BLE001 - report and continue to next host
            print(f"[{index}/{len(hosts)}] {host}  ERROR: {exc}")
            results.append((host, None))
            continue
        finally:
            _stop(proc) if proc else None
            if cfg_path and not args.debug:  # keep configs around in debug mode
                try:
                    os.remove(cfg_path)
                except OSError:
                    pass

        mbps = (total_bytes * 8) / (elapsed if elapsed > 0 else 0.001) / 1_000_000
        status = "KEEP" if mbps >= args.min_mbps else "skip"
        print(f"[{index}/{len(hosts)}] {host}  {format_mbps(mbps)} Mbps  {status}")
        results.append((host, mbps))

    passed = [(h, s) for h, s in results if s is not None and s >= args.min_mbps]
    passed.sort(key=lambda item: -item[1])

    with open(args.fast, "w", encoding="utf-8") as f:
        for host, _ in passed:
            f.write(host + "\n")

    with open(args.results, "w", encoding="utf-8") as f:
        f.write("host,speed_mbps\n")
        for host, speed in sorted(results, key=lambda item: -(item[1] or -1)):
            f.write(f"{host},{'' if speed is None else format_mbps(speed)}\n")

    print(f"\n[*] {len(passed)}/{len(hosts)} host(s) >= {args.min_mbps} Mbps")
    if passed:
        print(f"[*] fast hosts saved -> {args.fast}")
    else:
        print("[!] nothing passed. Check --url (is the test file downloadable?) and --min-mbps.")
    print(f"[*] full speeds saved -> {args.results}")
    return 0


if __name__ == "__main__":
    sys.exit(main())