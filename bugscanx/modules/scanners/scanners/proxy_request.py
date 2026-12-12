import requests
from requests.adapters import HTTPAdapter
from urllib.parse import urlparse, urlunparse

from .base import classify_error
from .direct import DirectScannerBase, _format_latency, _format_server


class Proxy2ScannerBase(DirectScannerBase):
    def __init__(
        self,
        proxy=None,
        auth=None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.proxy = dict(proxy or {})
        self.auth = auth
        # Keep `self.session` / `self.requests` for backwards compatibility
        # with callers inspecting them, while worker threads each get their
        # own thread-local session via `_session()`.
        self.session = self._make_proxy_session()
        self.requests = self.session

    def _make_proxy_session(self):
        session = requests.Session()
        session.verify = False
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=8)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        if self.proxy:
            session.proxies.update(self.proxy)
        if self.auth:
            session.auth = self.auth
        return session

    def _session(self):
        """One proxy-configured session per worker thread so 100+ workers
        never contend on a single shared Session pool of size 10."""
        session = getattr(self._tls, 'proxy_session', None)
        if session is None:
            session = self._make_proxy_session()
            self._tls.proxy_session = session
        return session

    def set_proxy(self, proxy, username=None, password=None):
        if not proxy.startswith(('http://', 'https://')):
            proxy = f'http://{proxy}'

        parsed = urlparse(proxy)
        proxy_url = urlunparse(parsed)

        self.proxy = {
            'http': proxy_url,
            'https': proxy_url
        }
        self.session.proxies.update(self.proxy)

        if username and password:
            from requests.auth import HTTPProxyAuth
            self.auth = HTTPProxyAuth(username, password)
            self.session.auth = self.auth

        # Reset any cached thread-local session on the calling thread
        if hasattr(self._tls, 'proxy_session'):
            delattr(self._tls, 'proxy_session')

        return self

    def request(self, method, url, **kwargs):
        method = method.upper()
        kwargs['timeout'] = self.timeout
        kwargs.setdefault('stream', True)  # headers only, see DirectScannerBase
        headers = self._build_headers()
        if headers:
            merged = dict(headers)
            if kwargs.get('headers'):
                merged.update(kwargs['headers'])
            kwargs['headers'] = merged
        max_attempts = self.DEFAULT_RETRY
        session = self._session()

        for attempt in range(max_attempts):
            self.progress(f"{method} (via proxy) {url}")
            try:
                return session.request(method, url, **kwargs)
            except (
                requests.exceptions.ConnectionError,
                requests.exceptions.ReadTimeout,
                requests.exceptions.Timeout,
                requests.exceptions.ProxyError
            ) as e:
                if attempt == max_attempts - 1:
                    self.record_failure(classify_error(e), f"{method} {url}: {e}")
                    return None
                wait_time = 1 if isinstance(e, requests.exceptions.ConnectionError) else 5
                for _ in self.sleep(wait_time):
                    self.progress(f"{method} (via proxy) {url}")
            except requests.exceptions.RequestException as e:
                self.record_failure(classify_error(e), f"{method} {url}: {e}")
                return None
        return None


class HostProxy2Scanner(Proxy2ScannerBase):
    def __init__(
        self,
        method_list=None,
        input_file=None,
        port_list=None,
        no302=False,
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(
            method_list=method_list,
            port_list=port_list,
            no302=no302,
            threads=threads,
            is_cidr_input=False,
            output_file=output_file,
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


class CIDRProxy2Scanner(Proxy2ScannerBase):
    def __init__(
        self,
        method_list=None,
        cidr_ranges=None,
        port_list=None,
        no302=False,
        threads=50,
        output_file=None,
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