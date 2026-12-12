"""Tests for SIM-package scanning improvements: ISP redirect filtering &
canary detection, CDN detection, status filters, custom headers/path,
latency, clean hosts output, resume checkpoints, SSL SNI-spoof target_ip,
thread-local ProxyRoute sessions, and IPv6/pooled DNS."""
import os
import socket
import threading
import time

from bugscanx.utils.config import (
    DEFAULT_USER_AGENT,
    detect_cdn,
    is_excluded_location,
)
from bugscanx.utils.domains import resolve_host
from bugscanx.modules.scanners.scanners.base import (
    derive_clean_output_path,
    parse_status_codes,
)
from bugscanx.modules.scanners.scanners.direct import HostDirectScanner
from bugscanx.modules.scanners.scanners.ping import HostPingScanner
from bugscanx.modules.scanners.scanners.proxy_check import HostProxyScanner
from bugscanx.modules.scanners.scanners.proxy_request import HostProxy2Scanner
from bugscanx.modules.scanners.scanners.ssl import HostSSLScanner


def _start_http_server(handler_fn):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)

    def handle(conn):
        try:
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw += chunk
            resp = handler_fn(raw.decode("latin1", errors="replace"))
            if resp:
                conn.sendall(resp)
        except OSError:
            pass
        finally:
            conn.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


# --------------------------------------------------------- config / CDN tests

def test_is_excluded_location_exact_and_patterns():
    assert is_excluded_location("https://jio.com/BalanceExhaust")
    assert is_excluded_location("http://portal.dialog.lk/zero?u=abc")
    assert is_excluded_location("https://isp.example/Zero-Balance/page")
    assert is_excluded_location("https://myisp.net/recharge-now", extra_patterns=None)
    assert is_excluded_location("https://custom-block.lk/denied", extra_patterns=["custom-block.lk"])
    assert not is_excluded_location("https://www.instagram.com/")
    assert not is_excluded_location("")


def test_detect_cdn():
    assert detect_cdn({"CF-Ray": "8a1b2c-CMB", "Server": "cloudflare"}) == "Cloudflare"
    assert detect_cdn({"X-Amz-Cf-Id": "abc123", "Server": "AmazonS3"}) == "CloudFront"
    assert detect_cdn({"Server": "AkamaiGHost"}) == "Akamai"
    assert detect_cdn({"X-Fastly-Request-Id": "xyz"}) == "Fastly"
    assert detect_cdn({"Server": "gws"}) == "Google"
    assert detect_cdn({"Server": "nginx/1.25"}) == "nginx/1.25"
    assert detect_cdn({}, "trickle") == "trickle"


def test_parse_status_codes_and_clean_path():
    assert parse_status_codes("200, 101, 204") == frozenset({200, 101, 204})
    assert parse_status_codes("") is None
    assert parse_status_codes(None) is None
    assert derive_clean_output_path("results.txt") == "results_hosts.txt"
    assert derive_clean_output_path("out") == "out_hosts.txt"


# ---------------------------------------------------------- Direct / Canary

def test_direct_status_filter_custom_headers_cdn_latency_and_clean_output(tmp_path):
    seen_requests = []

    def handler(req_text):
        seen_requests.append(req_text)
        if "/health" in req_text.splitlines()[0]:
            return (
                b"HTTP/1.1 200 OK\r\n"
                b"Server: cloudflare\r\n"
                b"CF-Ray: 12345-CMB\r\n"
                b"Content-Length: 0\r\n\r\n"
            )
        return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"

    srv, port = _start_http_server(handler)
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("127.0.0.1\n")
        out = tmp_path / "results.txt"
        clean = tmp_path / "results_hosts.txt"

        s = HostDirectScanner(
            method_list=["GET", "HEAD"],
            input_file=str(hosts),
            port_list=[str(port)],
            timeout=3,
            output_file=str(out),
            clean_output_file=str(clean),
            status_filter="200,101",
            custom_host="vps.example.com",
            path="/health",
        )
        s.threads = 2
        s.start()
    finally:
        srv.close()

    hits = s.get_success()
    assert len(hits) == 2
    assert all(h["status_code"] == 200 for h in hits)
    assert all(h["server"] == "Cloudflare" for h in hits)
    assert all(isinstance(h["latency_ms"], int) and h["latency_ms"] >= 0 for h in hits)
    assert any("Host: vps.example.com" in r for r in seen_requests)
    assert any(f"User-Agent: {DEFAULT_USER_AGENT}" in r for r in seen_requests)
    # Deduplicated clean hosts output
    assert clean.read_text(encoding="utf-8").splitlines() == ["127.0.0.1"]
    assert "Cloudflare" in out.read_text(encoding="utf-8")


def test_direct_status_filter_drops_non_matching_codes(tmp_path):
    srv, port = _start_http_server(
        lambda _: b"HTTP/1.1 403 Forbidden\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n"
    )
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("127.0.0.1\n")
        s = HostDirectScanner(
            method_list=["GET"],
            input_file=str(hosts),
            port_list=[str(port)],
            status_filter="200,101",
            timeout=3,
        )
        s.threads = 1
        s.start()
    finally:
        srv.close()
    assert s.get_success() == []


def test_direct_canary_auto_detects_isp_redirect(tmp_path):
    srv, port = _start_http_server(
        lambda _: (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://zero.myisp.lk/portal?orig=abc\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
    )
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("127.0.0.1\n")
        s = HostDirectScanner(
            method_list=["GET"],
            input_file=str(hosts),
            port_list=[str(port)],
            timeout=3,
        )
        detected = s.detect_isp_redirect(canary_urls=[f"http://127.0.0.1:{port}/"])
        assert detected == "zero.myisp.lk/portal"
        assert "zero.myisp.lk/portal" in s.exclude_locations

        s.threads = 1
        s.start()
    finally:
        srv.close()
    assert s.get_success() == []


def test_direct_logs_location_on_allowed_redirect(tmp_path):
    srv, port = _start_http_server(
        lambda _: (
            b"HTTP/1.1 301 Moved Permanently\r\n"
            b"Location: https://www.allowed-site.com/\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
    )
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("127.0.0.1\n")
        out = tmp_path / "results.txt"
        s = HostDirectScanner(
            method_list=["GET"],
            input_file=str(hosts),
            port_list=[str(port)],
            output_file=str(out),
            timeout=3,
        )
        s.threads = 1
        s.start()
    finally:
        srv.close()
    assert len(s.get_success()) == 1
    assert "-> https://www.allowed-site.com/" in out.read_text(encoding="utf-8")


def test_resume_checkpoint_skips_done_hosts_and_clears_on_complete(tmp_path):
    srv, port = _start_http_server(
        lambda _: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    )
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("already-done.example\n127.0.0.1\n")
        out = tmp_path / "results.txt"
        ckpt = tmp_path / "results.txt.resume"
        ckpt.write_text("already-done.example\n", encoding="utf-8")

        s = HostDirectScanner(
            method_list=["GET", "HEAD"],
            input_file=str(hosts),
            port_list=[str(port)],
            output_file=str(out),
            resume=True,
            timeout=3,
        )
        assert s._total == 2
        s.threads = 1
        s.start()
    finally:
        srv.close()
    assert {h["method"] for h in s.get_success()} == {"GET", "HEAD"}
    assert all(h["host"] == "127.0.0.1" for h in s.get_success())
    assert not ckpt.exists()


# -------------------------------------------------------- SSL / Ping / Proxy

def test_ssl_multi_port_total_and_target_ip_config(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("a.example\nb.example\n")
    s = HostSSLScanner(
        input_file=str(hosts),
        port_list=["443", "8443"],
        timeout=5,
        target_ip="104.16.132.229",
    )
    assert s._total == 4
    assert s.timeout == 5.0
    assert s.target_ip == "104.16.132.229"
    tasks = list(s.generate_tasks())
    assert tasks == [
        {"host": "a.example", "port": "443"},
        {"host": "a.example", "port": "8443"},
        {"host": "b.example", "port": "443"},
        {"host": "b.example", "port": "8443"},
    ]


def test_proxy_route_uses_thread_local_sessions(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("127.0.0.1\n")
    s = HostProxy2Scanner(
        method_list=["GET"],
        input_file=str(hosts),
        port_list=["80"],
    ).set_proxy("127.0.0.1:8080", "user", "pass")

    session_ids = []

    def grab():
        sess = s._session()
        assert sess.proxies["http"] == "http://127.0.0.1:8080"
        assert sess.auth is not None
        session_ids.append(id(sess))

    t1 = threading.Thread(target=grab)
    t2 = threading.Thread(target=grab)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert len(set(session_ids)) == 2


def test_ping_scanner_records_latency_ip_and_clean_host(tmp_path):
    srv, port = _start_http_server(lambda _: b"")
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("127.0.0.1\n")
        clean = tmp_path / "ping_hosts.txt"
        s = HostPingScanner(
            input_file=str(hosts),
            port_list=[str(port)],
            timeout=3,
            clean_output_file=str(clean),
        )
        s.threads = 1
        s.start()
    finally:
        srv.close()
    hits = s.get_success()
    assert len(hits) == 1
    assert hits[0]["ip"] == "127.0.0.1"
    assert isinstance(hits[0]["latency_ms"], int)
    assert clean.read_text(encoding="utf-8").splitlines() == ["127.0.0.1"]


def test_proxy_check_supports_sni_bug_placeholders_and_101(tmp_path):
    received = []

    def handler(req_text):
        received.append(req_text)
        return (
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n\r\n"
        )

    srv, port = _start_http_server(handler)
    try:
        hosts = tmp_path / "hosts.txt"
        hosts.write_text("127.0.0.1\n")
        clean = tmp_path / "proxy_hosts.txt"
        s = HostProxyScanner(
            input_file=str(hosts),
            port_list=[str(port)],
            target="vps.example.com",
            payload="GET / HTTP/1.1[crlf]Host: [host][crlf]X-Bug: [sni][crlf][crlf]",
            timeout=3,
            clean_output_file=str(clean),
        )
        s.threads = 1
        s.start()
    finally:
        srv.close()
    hits = s.get_success()
    assert len(hits) == 1
    assert hits[0]["status_code"] == "101"
    assert isinstance(hits[0]["latency_ms"], int)
    assert "Host: vps.example.com" in received[0]
    assert "X-Bug: 127.0.0.1" in received[0]
    assert clean.read_text(encoding="utf-8").splitlines() == ["127.0.0.1"]


def test_resolve_host_ipv4_ipv6_and_localhost():
    assert resolve_host("127.0.0.1") == "127.0.0.1"
    assert resolve_host("::1") == "::1"
    assert resolve_host("localhost") in ("127.0.0.1", "::1")