"""Download-speed scanner.

For each host in the input file, downloads a bounded slice of the root path
and measures the real download throughput. Only hosts at or above the minimum
speed (Mbps) are reported, so a big domain list can be trimmed to the hosts
that are fast enough to tunnel through.

Unlike the header-only scanners, this reads response bodies on purpose: the
whole point is a real bandwidth measurement. The read is bounded by both a
byte cap and a time cap, so a stuck or trickling host can only hold a worker
for `max_seconds` seconds.
"""

import threading
import time

import requests
import urllib3

from bugscanx.utils.config import DEFAULT_USER_AGENT
from .base import BaseScanner, classify_error

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _format_speed(mbps, width=7):
    """Right-aligned speed column: '  2.34M', '123.4M', or a fixed-width label."""
    if mbps is None or mbps == '':
        return f"{'':<{width}}"
    if isinstance(mbps, str):
        return f"{mbps:<{width}}"
    if mbps >= 100:
        return f"{mbps:>{width - 1}.1f}M"
    return f"{mbps:>{width - 1}.2f}M"


class SpeedTestScannerBase(BaseScanner):
    DEFAULT_TIMEOUT = 3
    DEFAULT_MIN_SPEED_MBPS = 2.0
    DEFAULT_MAX_SECONDS = 3.0
    DEFAULT_MAX_BYTES = 512 * 1024

    def __init__(
        self,
        port_list=None,
        timeout=None,
        min_speed=None,
        max_seconds=None,
        max_bytes=None,
        user_agent=DEFAULT_USER_AGENT,
        path='/',
        **kwargs
    ):
        super().__init__(**kwargs)
        self.port_list = [str(p).strip() for p in (port_list or ['443']) if str(p).strip()]
        self.timeout = float(timeout) if timeout is not None else self.DEFAULT_TIMEOUT
        self.min_speed = (
            float(min_speed)
            if min_speed not in (None, '')
            else self.DEFAULT_MIN_SPEED_MBPS
        )
        self.max_seconds = (
            float(max_seconds) if max_seconds not in (None, '') else self.DEFAULT_MAX_SECONDS
        )
        self.max_bytes = int(max_bytes) if max_bytes else self.DEFAULT_MAX_BYTES
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.path = path or '/'
        self._tls = threading.local()

    def _session(self):
        """One session per worker thread (never shared across threads)."""
        session = getattr(self._tls, 'session', None)
        if session is None:
            session = requests.Session()
            session.verify = False
            self._tls.session = session
        return session

    def _build_headers(self):
        return {
            'User-Agent': self.user_agent,
            # We may stop reading mid-response once the byte/time cap is hit,
            # so keep-alive reuse on that socket would be unsafe.
            'Connection': 'close',
        }

    def resolve_ip(self, host):
        return self.resolve_cached(host, timeout=max(2.0, self.timeout)) or ''

    def _measure(self, resp):
        """Download up to max_bytes (or max_seconds) and return (bytes, seconds)."""
        start = time.monotonic()
        total = 0
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            total += len(chunk)
            if total >= self.max_bytes:
                break
            if time.monotonic() - start >= self.max_seconds:
                break
        return total, time.monotonic() - start

    def task(self, payload):
        host = payload['host']
        port = payload['port']
        if not host:
            return

        ip = self.resolve_ip(host)
        if not ip:
            self.record_failure('dns error', host)
            self.mark_host_done(host)
            return

        url = self.get_url(host, port, self.path)
        try:
            resp = self._session().get(
                url,
                stream=True,
                verify=False,
                allow_redirects=False,
                timeout=self.timeout,
                headers=self._build_headers(),
            )
        except requests.exceptions.RequestException as exc:
            self.record_failure(classify_error(exc), f"{host}:{port}: {exc}")
            self.mark_host_done(host)
            return

        try:
            status_code = resp.status_code
            bytes_downloaded, elapsed = self._measure(resp)
        finally:
            resp.close()
            self.mark_host_done(host)

        mbps = (bytes_downloaded * 8) / (elapsed if elapsed > 0 else 0.001) / 1_000_000

        if mbps >= self.min_speed:
            self._handle_success({
                'host': host,
                'port': port,
                'status_code': status_code,
                'ip': ip,
                'speed_mbps': mbps,
            })
        else:
            self.record_failure(
                'below threshold',
                f"{host}:{port} {mbps:.2f} Mbps (min {self.min_speed:.2f} Mbps)",
            )

        self.progress(f"{host}:{port}")


class HostSpeedTestScanner(SpeedTestScannerBase):
    def __init__(
        self,
        input_file=None,
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(
            threads=threads,
            is_cidr_input=False,
            output_file=output_file,
            **kwargs
        )
        self.input_file = input_file

        if self.input_file:
            self.set_host_total(self.input_file)

    def init(self):
        self.write_scan_metadata(self.input_file)
        self.log_info(
            host='Host', port='Port', speed_mbps='Speed', status_code='Code', ip='IP',
        )
        self.log_info(
            host='----', port='----', speed_mbps='-----', status_code='----', ip='--',
        )

    def log_info(self, **kwargs):
        speed_fmt = _format_speed(kwargs.get('speed_mbps', ''))
        row = dict(kwargs)
        row['speed'] = speed_fmt

        log_parts = [
            self.logger.colorize('{speed}', 'GREEN'),
            self.logger.colorize('{port:<5}', 'CYAN'),
            self.logger.colorize('{status_code:<4}', 'YELLOW'),
            self.logger.colorize('{ip:<16}', 'BLUE'),
            self.logger.colorize('{host}', 'LGRAY'),
        ]

        formatted_message = '  '.join(log_parts).format(**row)
        self.logger.log(formatted_message)

        if self.output_file and 'host' in kwargs and kwargs['host']:
            plain_message = (
                f"{speed_fmt}  {kwargs['port']:<5}  {kwargs['status_code']:<4}  "
                f"{kwargs['ip']:<16}  {kwargs['host']}"
            )
            self.write_to_file(plain_message)

    def _handle_success(self, data):
        self.success(data)
        self.write_clean_host(data['host'])
        self.log_info(**data)

    def generate_tasks(self):
        for host in self.generate_hosts_from_file(self.input_file):
            for port in self.port_list:
                yield {
                    'host': host,
                    'port': port,
                }
