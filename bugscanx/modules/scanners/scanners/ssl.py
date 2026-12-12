import socket
import ssl
import time

from .base import BaseScanner, classify_error


TLS_UNVERIFIED_NOTE = (
    "Note: certificates are NOT verified in this mode - a successful "
    "handshake means the SNI is reachable, not that its certificate is trusted."
)


def _extract_cert_cn(cert):
    """Extract Common Name (CN) from ssl_socket.getpeercert(), or ''."""
    if not cert:
        return ''
    for rdn in cert.get('subject', ()):
        for key, value in rdn:
            if key == 'commonName':
                return str(value)
    return ''


class SSLScannerBase(BaseScanner):
    DEFAULT_TIMEOUT = 3

    def __init__(
        self,
        verify_tls=False,
        port=443,
        port_list=None,
        timeout=None,
        target_ip=None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.verify_tls = bool(verify_tls)
        if port_list:
            self.port_list = [str(p).strip() for p in port_list if str(p).strip()]
        else:
            self.port_list = [str(port)]
        self.port = int(self.port_list[0]) if self.port_list else 443
        self.timeout = float(timeout) if timeout is not None else self.DEFAULT_TIMEOUT
        self.target_ip = (target_ip or '').strip() or None

        if self.verify_tls:
            # full chain + hostname validation: only trusted certs are hits
            self.tls_context = ssl.create_default_context()
        else:
            # probing mode: any certificate is accepted so that SNI hosts
            # with self-signed / mismatched certs (or SNI-spoofed target IPs)
            # are still discovered
            self.tls_context = ssl.create_default_context()
            self.tls_context.check_hostname = False
            self.tls_context.verify_mode = ssl.CERT_NONE

    def log_tls_mode(self):
        if self.target_ip:
            self.logger.log(self.logger.colorize(
                f"SNI Spoof / CDN Mode ON - connecting to {self.target_ip} with each host as SNI.",
                'CYAN'))
        if self.verify_tls:
            self.logger.log(self.logger.colorize(
                "Certificate verification ON - only trusted certificates are reported.",
                'GRAY'))
        else:
            self.logger.log(self.logger.colorize(TLS_UNVERIFIED_NOTE, 'GRAY'))

    def resolve_ip(self, host):
        return self.resolve_cached(host, timeout=max(2.0, self.timeout)) or "Unknown"

    def task(self, payload):
        sni = payload['host']
        port = int(payload.get('port', self.port))

        if not sni:
            return

        connect_host = self.target_ip or sni
        t0 = time.monotonic()
        try:
            with socket.create_connection((connect_host, port), timeout=self.timeout) as socket_client:
                socket_client.settimeout(self.timeout)
                try:
                    peer_ip = socket_client.getpeername()[0]
                except OSError:
                    peer_ip = connect_host
                with self.tls_context.wrap_socket(
                    socket_client,
                    server_hostname=sni,
                    do_handshake_on_connect=True,
                ) as ssl_socket:
                    latency_ms = int((time.monotonic() - t0) * 1000)
                    cert_cn = _extract_cert_cn(ssl_socket.getpeercert()) if self.verify_tls else ''
                    data = {
                        'sni': sni,
                        'port': str(port),
                        'tls_version': ssl_socket.version() or 'TLS',
                        'ip': peer_ip,
                        'latency_ms': latency_ms,
                        'cert_cn': cert_cn,
                    }
                    self._handle_success(data)
        except (OSError, ssl.SSLError, ValueError) as exc:
            self.record_failure(classify_error(exc), f"{sni}:{port}: {exc}")
        finally:
            self.mark_host_done(sni)

        self.progress(f"{sni}:{port}")


def _fmt_ms(val):
    if isinstance(val, (int, float)):
        return f"{int(val):>4}ms "
    return f"{str(val or ''):<7}"


class HostSSLScanner(SSLScannerBase):
    def __init__(
        self,
        input_file=None,
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(threads=threads, is_cidr_input=False, output_file=output_file, **kwargs)
        self.input_file = input_file

        if self.input_file:
            self.set_host_total(self.input_file)

    def log_info(self, **kwargs):
        latency_fmt = _fmt_ms(kwargs.get('latency_ms', ''))
        port = str(kwargs.get('port', ''))
        cert_cn = kwargs.get('cert_cn', '')
        cn_suffix = f"  [{cert_cn}]" if cert_cn else ""

        row = dict(kwargs)
        row['latency'] = latency_fmt
        row['port'] = port

        messages = [
            self.logger.colorize('{tls_version:<8}', 'CYAN'),
            self.logger.colorize('{port:<5}', 'ORANGE'),
            self.logger.colorize('{latency}', 'GREEN'),
            self.logger.colorize('{ip:<16}', 'YELLOW'),
            self.logger.colorize('{sni}', 'LGRAY'),
        ]
        if cn_suffix:
            messages.append(self.logger.colorize(cn_suffix.lstrip(), 'GRAY'))
        formatted_message = '  '.join(messages).format(**row)
        self.logger.log(formatted_message)

        if self.output_file and 'tls_version' in kwargs and kwargs['tls_version']:
            plain_message = (
                f"{kwargs['tls_version']:<8}  {port:<5}  {latency_fmt}  "
                f"{kwargs['ip']:<16}  {kwargs['sni']}{cn_suffix}"
            )
            self.write_to_file(plain_message)

    def generate_tasks(self):
        for host in self.generate_hosts_from_file(self.input_file):
            for port in self.port_list:
                yield {
                    'host': host,
                    'port': port,
                }

    def init(self):
        self.write_scan_metadata(self.input_file)
        self.log_info(tls_version='TLS', port='Port', latency_ms='Time', ip='IP', sni='SNI')
        self.log_info(tls_version='---', port='----', latency_ms='------', ip='--', sni='---')
        self.log_tls_mode()

    def _handle_success(self, data):
        if not data.get('ip'):
            data['ip'] = self.resolve_ip(data['sni'])
        self.success(data)
        self.write_clean_host(data['sni'])
        self.log_info(**data)


class CIDRSSLScanner(SSLScannerBase):
    def __init__(
        self,
        cidr_ranges=None,
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(threads=threads, is_cidr_input=True, cidr_ranges=cidr_ranges, output_file=output_file, **kwargs)
        self.cidr_ranges = cidr_ranges or []

        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    def log_info(self, **kwargs):
        latency_fmt = _fmt_ms(kwargs.get('latency_ms', ''))
        port = str(kwargs.get('port', ''))
        row = dict(kwargs)
        row['latency'] = latency_fmt
        row['port'] = port

        messages = [
            self.logger.colorize('{tls_version:<8}', 'CYAN'),
            self.logger.colorize('{port:<5}', 'ORANGE'),
            self.logger.colorize('{latency}', 'GREEN'),
            self.logger.colorize('{sni}', 'LGRAY'),
        ]
        formatted_message = '  '.join(messages).format(**row)
        self.logger.log(formatted_message)

        if self.output_file and 'tls_version' in kwargs and kwargs['tls_version']:
            plain_message = f"{kwargs['tls_version']:<8}  {port:<5}  {latency_fmt}  {kwargs['sni']}"
            self.write_to_file(plain_message)

    def generate_tasks(self):
        for host in self.generate_cidr_hosts(self.cidr_ranges):
            for port in self.port_list:
                yield {
                    'host': host,
                    'port': port,
                }

    def init(self):
        self.write_scan_metadata()
        self.log_info(tls_version='TLS', port='Port', latency_ms='Time', sni='SNI')
        self.log_info(tls_version='---', port='----', latency_ms='------', sni='---')
        self.log_tls_mode()

    def _handle_success(self, data):
        self.success(data)
        self.write_clean_host(data['sni'])
        self.log_info(**data)