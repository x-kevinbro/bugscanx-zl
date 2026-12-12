"""
Domain helpers for BugScanX (continuation patch).

- normalize_host():       'https://m.instagram.com:443/x' -> 'm.instagram.com'
- main_domain():          'm.instagram.com' -> 'instagram.com'
                          'a.b.example.co.uk' -> 'example.co.uk'  (suffix-aware)
                          Uses the Public Suffix List (via tldextract, offline
                          bundled snapshot) when installed; falls back to the
                          built-in MULTI_SUFFIXES table otherwise.
- unique_main_domains():  each main domain only once, first-seen order
- read_hosts_file():      normalized, de-duplicated host list from a txt file
- resolve_host():         IPv4 + IPv6 DNS resolution on a bounded thread pool
                          with a hard timeout - never spawns unbounded threads
                          and never freezes on a dead resolver
"""

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import re
import socket
import threading

MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.lk", "com.lk", "org.lk", "gov.lk", "ac.lk",
    "com.br", "net.br", "org.br", "com.mx", "co.jp", "or.jp",
    "com.sg", "com.my", "co.id", "com.ph", "com.pk", "com.bd",
    "co.nz", "com.tr", "com.ng", "com.np", "com.mm", "com.kh",
    "co.za", "com.co", "com.ar", "com.pe", "com.ve", "co.th",
    "com.vn", "com.sa", "com.ae", "co.ke", "com.gh", "com.eg",
}

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def normalize_host(line):
    """Turn a messy txt line into a bare hostname. Returns None if unusable."""
    h = (line or "").strip()
    if not h or h.startswith("#"):
        return None
    h = _SCHEME_RE.sub("", h)          # strip scheme
    h = h.split("/")[0]                # strip path
    h = h.split("?")[0]                # strip query
    h = h.rsplit("@", 1)[-1]           # strip userinfo
    if h.startswith("["):              # ipv6 literal
        h = h.split("]")[0].strip("[]")
    else:
        h = h.split(":")[0]           # strip port
    h = h.strip().strip(".").lower()
    if not h or " " in h or ".." in h:
        return None
    return h


def is_ip(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            continue
    return False


_extractor = None
_extractor_lock = threading.Lock()
_EXTRACTOR_UNAVAILABLE = object()


def _get_extractor():
    """Lazily build an offline Public Suffix List extractor.

    suffix_list_urls=() makes tldextract use its bundled snapshot only, so it
    never makes network requests at runtime. Private
    suffixes (github.io, blogspot.com, ...) are included so that a host like
    'me.github.io' maps to 'me.github.io', never to the shared 'github.io'.
    """
    global _extractor
    if _extractor is None:
        with _extractor_lock:
            if _extractor is None:
                try:
                    import tldextract
                    _extractor = tldextract.TLDExtract(
                        suffix_list_urls=(),
                        include_psl_private_domains=True,
                    )
                except Exception:
                    _extractor = _EXTRACTOR_UNAVAILABLE
    return None if _extractor is _EXTRACTOR_UNAVAILABLE else _extractor


def _fallback_main_domain(host):
    parts = host.split(".")
    if len(parts) <= 2:
        return None if host in MULTI_SUFFIXES else host
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return last2


def is_public_suffix(host):
    """True if host is itself a public suffix (e.g. 'co.uk', 'github.io')."""
    if not host or is_ip(host):
        return False
    ext = _get_extractor()
    if ext is not None:
        r = ext(host)
        return not r.domain and bool(r.suffix)
    return host in MULTI_SUFFIXES


def main_domain(host):
    """Registrable (main) domain of a host.

    IPs and dotless names pass through unchanged. Returns None when the host
    is a bare public suffix (e.g. 'co.uk') - enumerating that would mean
    scanning every site under the suffix, far outside the intended scope.
    """
    if not host:
        return None
    host = host.lower().strip(".")
    if is_ip(host) or "." not in host:
        return host
    ext = _get_extractor()
    if ext is not None:
        r = ext(host)
        if r.domain and r.suffix:
            return f"{r.domain}.{r.suffix}"
        if not r.domain and r.suffix:
            return None  # host is a public suffix
        # unknown TLD (internal names etc.) - use the heuristic below
    return _fallback_main_domain(host)


def read_hosts_file(path):
    """Read a hosts txt file -> clean, unique host list (original order)."""
    hosts = []
    seen = set()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            h = normalize_host(line)
            if h and h not in seen:
                seen.add(h)
                hosts.append(h)
    return hosts


def unique_main_domains(hosts):
    """
    Collapse hosts to their main domains, each listed once (first-seen order).
    Returns (domains, skipped_count) - skipped_count is how many lines pointed
    at a domain that was already covered (e.g. m.instagram.com after
    login.instagram.com).
    """
    domains = []
    seen = set()
    skipped = 0
    for h in hosts:
        d = main_domain(h)
        if d is None:  # bare public suffix - never enumerate
            skipped += 1
            continue
        if d in seen:
            skipped += 1
            continue
        seen.add(d)
        domains.append(d)
    return domains, skipped


_dns_executor = None
_dns_executor_lock = threading.Lock()


def _get_dns_executor():
    """Bounded thread pool for DNS lookups so scanning thousands of hosts
    never spawns thousands of OS threads (critical on Termux / Android)."""
    global _dns_executor
    if _dns_executor is None:
        with _dns_executor_lock:
            if _dns_executor is None:
                _dns_executor = ThreadPoolExecutor(
                    max_workers=32,
                    thread_name_prefix="bugscanx-dns",
                )
    return _dns_executor


def _lookup_ip(host):
    """Resolve a hostname to an IPv4 address if available, else IPv6."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        return None
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0]
    return infos[0][4][0]


def resolve_host(host, timeout=4.0):
    """
    IPv4 + IPv6 DNS resolution with a hard timeout on a bounded worker pool.
    Returns the IP literal immediately if `host` is already an IP.
    Returns None when the host does not resolve or times out.
    """
    if not host:
        return None
    if is_ip(host):
        return host
    future = _get_dns_executor().submit(_lookup_ip, host)
    try:
        return future.result(timeout=timeout)
    except (FuturesTimeoutError, OSError, Exception):
        future.cancel()
        return None