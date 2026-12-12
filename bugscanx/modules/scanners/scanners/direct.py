import threading
import time
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter

from bugscanx.utils.domains import resolve_host
from bugscanx.utils.config import (
    DEFAULT_USER_AGENT,
    EXCLUDE_LOCATIONS,
    ISP_CANARY_URLS,
    detect_cdn,
    is_excluded_location,
)
from .base import BaseScanner, classify_error, parse_status_codes

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class DirectScannerBase(BaseScanner):
    DEFAULT_TIMEOUT = 3
    DEFAULT_RETRY = 2

    def __init__(
        self,
        method_list=None,
        port_list=None,
        no302=False,
        timeout=None,
        status_filter=None,
        exclude_locations=None,
        auto_filter_isp=False,
        path='/',
        custom_host=None,
        user_agent=DEFAULT_USER_AGENT,
        extra_headers=None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.method_list = method_list or []
        self.port_list = port_list or []
        self.no302 = no302
        self.timeout = timeout or self.DEFAULT_TIMEOUT
        self.status_filter = parse_status_codes(status_filter)
        self.exclude_locations = list(exclude_locations or ())
        self.auto_filter_isp = bool(auto_filter_isp)
        self.path = path or '/'
        self.custom_host = (custom_host or '').strip() or None
        self.user_agent = user_agent
        self.extra_headers = dict(extra_headers or {})
        self._tls = threading.local()

    def resolve_cached(self, host, timeout=None):
        """Resolve each host once per scan, not once per (method x port)."""
        with self._dns_lock:
            if host in self._dns_cache:
                return self._dns_cache[host]
        t = max(2.0, float(self.timeout)) if timeout is None else timeout
        ip = resolve_host(host, timeout=t)
        with self._dns_lock:
            self._dns_cache[host] = ip
        return ip

    def _session(self):
        """One keep-alive session per worker thread (never shared across
        threads, so hundreds of workers can run without session races)."""
        session = getattr(self._tls, 'session', None)
        if session is None:
            session = requests.Session()
            session.verify = False
            adapter = HTTPAdapter(pool_connections=4, pool_maxsize=8)
            session.mount('http://', adapter)
            session.mount('https://', adapter)
            self._tls.session = session
        return session

    def _build_headers(self):
        headers = {}
        if self.user_agent:
            headers['User-Agent'] = self.user_agent
        if self.custom_host:
            headers['Host'] = self.custom_host
        if self.extra_headers:
            headers.update(self.extra_headers)
        return headers

    def detect_isp_redirect(self, canary_urls=None, timeout=None):
        """Probe a known non-package URL to auto-detect an ISP captive-portal
        or zero-balance redirect and add it to `self.exclude_locations`."""
        urls = canary_urls or ISP_CANARY_URLS
        probe_timeout = min(3.0, float(timeout or self.timeout))
        headers = self._build_headers()
        session = self._session()
        for url in urls:
            try:
                resp = session.get(
                    url,
                    timeout=probe_timeout,
                    verify=False,
                    allow_redirects=False,
                    stream=True,
                    headers=headers,
                )
                resp.close()
            except requests.exceptions.RequestException:
                continue
            if resp.status_code not in REDIRECT_CODES:
                continue
            loc = (resp.headers.get('location') or '').strip()
            if not loc:
                continue
            canary_host = (urlparse(url).hostname or '').lower()
            parsed = urlparse(loc)
            redir_host = (parsed.hostname or '').lower()
            if redir_host and redir_host != canary_host and not redir_host.endswith('.' + canary_host):
                pattern = f"{redir_host}{parsed.path}".rstrip('/')
                if pattern and pattern not in self.exclude_locations:
                    self.exclude_locations.append(pattern)
                return pattern
        return None

    def request(self, method, url, **kwargs):
        method = method.upper()
        kwargs['timeout'] = self.timeout
        # Only the status line and headers are needed. stream=True stops
        # requests from downloading the whole body (large pages, slow or
        # trickling bodies used to hold a worker for the full download).
        kwargs.setdefault('stream', True)
        headers = self._build_headers()
        if headers:
            merged = dict(headers)
            if kwargs.get('headers'):
                merged.update(kwargs['headers'])
            kwargs['headers'] = merged
        self.progress(method, url)
        try:
            return self._session().request(method, url, **kwargs)
        except requests.exceptions.RequestException as exc:
            self.record_failure(classify_error(exc), f"{method} {url}: {exc}")
            return None

    def task(self, payload):
        method = payload['method']
        host = payload['host']
        port = payload['port']

        try:
            ip = self.resolve_cached(host)
            if not ip:
                self.record_failure('dns error', host)
                return

            url = self.get_url(host, port, self.path)
            t0 = time.monotonic()
            response = self.request(method, url, verify=False, allow_redirects=False)
            latency_ms = int((time.monotonic() - t0) * 1000)

            if response is None:
                return
            # headers are already parsed; drop the body without reading it
            response.close()

            if self.no302 and response.status_code == 302:
                return

            location = (response.headers.get('location') or '').strip()
            if not self.no302 and location:
                if is_excluded_location(location, self.exclude_locations):
                    self.record_failure('isp redirect', f"{host} -> {location}")
                    return

            if self.status_filter is not None and response.status_code not in self.status_filter:
                return

            raw_server = response.headers.get('server', '')
            cdn_or_server = detect_cdn(response.headers, raw_server)

            data = {
                'method': method,
                'host': host,
                'port': port,
                'status_code': response.status_code,
                'server': cdn_or_server,
                'ip': ip,
                'latency_ms': latency_ms,
            }

            if not self.no302:
                data['location'] = location

            self._handle_success(data)
        finally:
            self.mark_host_done(host)


def _format_server(server, width=18):
    server = str(server or '')
    if len(server) > width:
        return server[:width - 3] + "..."
    return f"{server:<{width}}"


def _format_latency(latency_ms):
    if latency_ms is None or latency_ms == '':
        return f"{'':<7}"
    if isinstance(latency_ms, (int, float)):
        return f"{int(latency_ms):>4}ms "
    return f"{str(latency_ms):<7}"


class HostDirectScanner(DirectScannerBase):
    def __init__(
        self,
        method_list=None,
        input_file=None,
        port_list=None,
        no302=False,
        threads=50,
        output_file=None,
        timeout=None,
        **kwargs
    ):
        super().__init__(
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            threads=threads,
            is_cidr_input=False,
            output_file=output_file,
            timeout=timeout,
            **kwargs
        )
        self.input_file = input_file

        if self.input_file:
            self.set_host_total(self.input_file)

    def log_info(self, **kwargs):
        server_fmt = _format_server(kwargs.get('server', ''), width=18)
        latency_fmt = _format_latency(kwargs.get('latency_ms', ''))
        location = kwargs.get('location', '')
        loc_suffix = f"  -> {location}" if location else ""

        row = dict(kwargs)
        row['server'] = server_fmt
        row['latency'] = latency_fmt

        messages = [
            self.logger.colorize("{method:<6}", "CYAN"),
            self.logger.colorize("{status_code:<4}", "GREEN"),
            self.logger.colorize("{latency}", "YELLOW"),
            self.logger.colorize("{server:<18}", "MAGENTA"),
            self.logger.colorize("{port:<5}", "ORANGE"),
            self.logger.colorize("{ip:<16}", "BLUE"),
            self.logger.colorize("{host}", "LGRAY"),
        ]
        if loc_suffix:
            messages.append(self.logger.colorize(loc_suffix.lstrip(), "GRAY"))

        formatted_message = '  '.join(messages).format(**row)
        self.logger.log(formatted_message)

        if self.output_file and 'method' in kwargs and kwargs['method']:
            plain_message = (
                f"{kwargs['method']:<6}  {kwargs['status_code']:<4}  "
                f"{latency_fmt}  {server_fmt:<18}  {kwargs['port']:<5}  "
                f"{kwargs['ip']:<16}  {kwargs['host']}{loc_suffix}"
            )
            self.write_to_file(plain_message)

    def generate_tasks(self):
        for method in self.method_list:
            for host in self.generate_hosts_from_file(self.input_file):
                for port in self.port_list:
                    yield {
                        'method': method.upper(),
                        'host': host,
                        'port': port,
                    }

    def init(self):
        if self.auto_filter_isp and not self.no302:
            detected = self.detect_isp_redirect()
            if detected:
                self.logger.log(self.logger.colorize(
                    f"[*] Auto-detected ISP captive-portal redirect -> excluding '{detected}'",
                    "YELLOW",
                ))
        self.write_scan_metadata(self.input_file)
        self.log_info(
            method='Method', status_code='Code', latency_ms='Time',
            server='Server/CDN', port='Port', ip='IP', host='Host',
        )
        self.log_info(
            method='------', status_code='----', latency_ms='------',
            server='----------', port='----', ip='--', host='----',
        )

    def _handle_success(self, data):
        self.success(data)
        self.write_clean_host(data['host'])
        self.log_info(**data)


class CIDRDirectScanner(DirectScannerBase):
    def __init__(
        self,
        method_list=None,
        cidr_ranges=None,
        port_list=None,
        no302=False,
        threads=50,
        output_file=None,
        timeout=None,
        **kwargs
    ):
        super().__init__(
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            threads=threads,
            is_cidr_input=True,
            cidr_ranges=cidr_ranges,
            output_file=output_file,
            timeout=timeout,
            **kwargs
        )
        self.cidr_ranges = cidr_ranges or []

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    def log_info(self, **kwargs):
        server_fmt = _format_server(kwargs.get('server', ''), width=18)
        latency_fmt = _format_latency(kwargs.get('latency_ms', ''))
        location = kwargs.get('location', '')
        loc_suffix = f"  -> {location}" if location else ""

        row = dict(kwargs)
        row['server'] = server_fmt
        row['latency'] = latency_fmt

        messages = [
            self.logger.colorize("{method:<6}", "CYAN"),
            self.logger.colorize("{status_code:<4}", "GREEN"),
            self.logger.colorize("{latency}", "YELLOW"),
            self.logger.colorize("{server:<18}", "MAGENTA"),
            self.logger.colorize("{port:<5}", "ORANGE"),
            self.logger.colorize("{host}", "LGRAY"),
        ]
        if loc_suffix:
            messages.append(self.logger.colorize(loc_suffix.lstrip(), "GRAY"))

        formatted_message = '  '.join(messages).format(**row)
        self.logger.log(formatted_message)

        if self.output_file and 'method' in kwargs and kwargs['method']:
            plain_message = (
                f"{kwargs['method']:<6}  {kwargs['status_code']:<4}  "
                f"{latency_fmt}  {server_fmt:<18}  {kwargs['port']:<5}  "
                f"{kwargs['host']}{loc_suffix}"
            )
            self.write_to_file(plain_message)

    def generate_tasks(self):
        for method in self.method_list:
            for host in self.generate_cidr_hosts(self.cidr_ranges):
                for port in self.port_list:
                    yield {
                        'method': method.upper(),
                        'host': host,
                        'port': port,
                    }

    def init(self):
        if self.auto_filter_isp and not self.no302:
            detected = self.detect_isp_redirect()
            if detected:
                self.logger.log(self.logger.colorize(
                    f"[*] Auto-detected ISP captive-portal redirect -> excluding '{detected}'",
                    "YELLOW",
                ))
        self.write_scan_metadata()
        self.log_info(
            method='Method', status_code='Code', latency_ms='Time',
            server='Server/CDN', port='Port', host='Host',
        )
        self.log_info(
            method='------', status_code='----', latency_ms='------',
            server='----------', port='----', host='----',
        )

    def _handle_success(self, data):
        self.success(data)
        self.write_clean_host(data['host'])
        self.log_info(**data)