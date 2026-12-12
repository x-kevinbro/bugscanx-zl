import socket
import ssl
import time

from .base import BaseScanner, classify_error


class ProxyScannerBase(BaseScanner):
    DEFAULT_TIMEOUT = 3

    def __init__(
        self,
        port_list=None,
        target='',
        payload='',
        output_file=None,
        timeout=None,
        use_tls=False,
        **kwargs
    ):
        super().__init__(output_file=output_file, **kwargs)
        self.port_list = port_list or []
        self.target = target
        self.payload = payload
        self.timeout = float(timeout) if timeout is not None else self.DEFAULT_TIMEOUT
        self.use_tls = bool(use_tls)
        if self.use_tls:
            self._tls_context = ssl.create_default_context()
            self._tls_context.check_hostname = False
            self._tls_context.verify_mode = ssl.CERT_NONE
        else:
            self._tls_context = None

    def _format_payload(self, proxy_host):
        return (
            self.payload
            .replace('[host]', self.target)
            .replace('[sni]', proxy_host)
            .replace('[bug]', proxy_host)
            .replace('[crlf]', '\r\n')
            .replace('[cr]', '\r')
            .replace('[lf]', '\n')
        )

    def task(self, payload):
        proxy_host = payload['proxy_host']
        port = payload['port']
        proxy_host_port = f"{proxy_host}:{port}"
        response_lines = []

        formatted_payload = self._format_payload(proxy_host)

        t0 = time.monotonic()
        try:
            with socket.create_connection((proxy_host, int(port)), timeout=self.timeout) as raw_conn:
                raw_conn.settimeout(self.timeout)
                if self.use_tls:
                    with self._tls_context.wrap_socket(
                        raw_conn,
                        server_hostname=proxy_host,
                        do_handshake_on_connect=True,
                    ) as conn:
                        conn.sendall(formatted_payload.encode())
                        data = self._read_response_head(conn)
                else:
                    raw_conn.sendall(formatted_payload.encode())
                    data = self._read_response_head(raw_conn)
            latency_ms = int((time.monotonic() - t0) * 1000)
        except (OSError, ssl.SSLError, ValueError) as exc:
            self.record_failure(classify_error(exc), f"{proxy_host_port}: {exc}")
            data = None
            latency_ms = None
        finally:
            self.mark_host_done(proxy_host)

        if data:
            response = data.decode(errors='ignore').split('\r\n\r\n')[0]
            response_lines = [line.strip() for line in response.split('\r\n') if line.strip()]

            first = response_lines[0].split(' ') if response_lines else []
            status_code = first[1] if len(first) > 1 else 'N/A'
            if status_code not in ['N/A', '302']:
                self.success({
                    'proxy_host': proxy_host,
                    'port': port,
                    'status_code': status_code,
                    'latency_ms': latency_ms,
                    'response': response_lines,
                })
                self.write_clean_host(proxy_host)
                self.log_info(proxy_host_port, status_code, response_lines, latency_ms=latency_ms)
        elif data is not None:
            self.record_failure('no response')

        self.progress(f"{proxy_host}")

    MAX_HEAD = 64 * 1024

    @classmethod
    def _read_response_head(cls, conn):
        """Read until the end of the response headers.

        Previously the loop read until the server closed the connection.
        A successful "101 Switching Protocols" keeps the socket open, so the
        read timed out, the exception was swallowed and the best result
        (101) was silently thrown away. Now we stop at the blank line that
        ends the headers and keep whatever arrived before a timeout.
        """
        data = b''
        while b'\r\n\r\n' not in data and len(data) < cls.MAX_HEAD:
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        return data

    def log_info(self, proxy_host_port, status_code, response_lines=None, latency_ms=None):
        if response_lines is None:
            response_lines = []

        if not response_lines and status_code in ['N/A', '302']:
            return

        color_name = 'GREEN' if status_code == '101' else 'GRAY'
        formatted_response = '\n    '.join(response_lines)
        ms_part = f"  {int(latency_ms)}ms" if isinstance(latency_ms, (int, float)) else ""
        message = (
            f"{self.logger.colorize(proxy_host_port.ljust(32) + ' ' + status_code + ms_part, color_name)}\n"
        )
        if formatted_response:
            message += f"{self.logger.colorize('    ' + formatted_response, color_name)}\n"
        self.logger.log(message)

        if self.output_file and status_code:
            plain_message = f"{proxy_host_port:<32} {status_code}{ms_part}"
            if formatted_response:
                plain_message += f"\n    {formatted_response}"
            self.write_to_file(plain_message)


class HostProxyScanner(ProxyScannerBase):
    def __init__(
        self,
        input_file=None,
        port_list=None,
        target='',
        payload='',
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(
            port_list=port_list,
            target=target,
            payload=payload,
            threads=threads,
            is_cidr_input=False,
            output_file=output_file,
            **kwargs
        )
        self.input_file = input_file

        if self.input_file:
            self.set_host_total(self.input_file)

    def generate_tasks(self):
        for proxy_host in self.generate_hosts_from_file(self.input_file):
            for port in self.port_list:
                yield {
                    'proxy_host': proxy_host,
                    'port': port,
                }

    def init(self):
        self.write_scan_metadata(self.input_file)
        self.log_info(proxy_host_port='Proxy:Port', status_code='Code')
        self.log_info(proxy_host_port='----------', status_code='----')


class CIDRProxyScanner(ProxyScannerBase):
    def __init__(
        self,
        cidr_ranges=None,
        port_list=None,
        target='',
        payload='',
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(
            port_list=port_list,
            target=target,
            payload=payload,
            threads=threads,
            is_cidr_input=True,
            cidr_ranges=cidr_ranges,
            output_file=output_file,
            **kwargs
        )
        self.cidr_ranges = cidr_ranges or []

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    def generate_tasks(self):
        for proxy_host in self.generate_cidr_hosts(self.cidr_ranges):
            for port in self.port_list:
                yield {
                    'proxy_host': proxy_host,
                    'port': port,
                }

    def init(self):
        self.write_scan_metadata()
        self.log_info(proxy_host_port='Proxy:Port', status_code='Code')
        self.log_info(proxy_host_port='----------', status_code='----')