"""Shared scanner defaults, ISP captive-portal filters and CDN fingerprints."""

# Exact redirect URLs known to indicate ISP zero-balance / captive portals.
# Kept as a tuple for backwards compatibility with callers/tests.
EXCLUDE_LOCATIONS = (
    "https://jio.com/BalanceExhaust",
)

# Case-insensitive substring patterns commonly returned in Location headers
# when a SIM package / ISP intercepts a non-whitelisted domain.
EXCLUDE_LOCATION_PATTERNS = (
    "balanceexhaust",
    "zero-balance",
    "zerobalance",
    "outofdata",
    "nopackage",
    "captive",
    "recharge",
    "topup",
    "data-exhaust",
    "dialog.lk/zero",
    "mobitel.lk/zero",
    "hutch.lk/zero",
    "airtel.lk/zero",
)

# Realistic mobile browser User-Agent so CDNs/WAFs don't drop default
# python-requests probes.
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
)

# Default non-package canary URLs used to auto-detect an ISP's captive portal
# redirect before scanning.
ISP_CANARY_URLS = (
    "http://neverssl.com/",
    "http://example.com/",
)


def is_excluded_location(location, extra_patterns=None):
    """Return True if an HTTP Location header matches a known or user-supplied
    ISP captive-portal / zero-balance redirect."""
    if not location:
        return False
    loc = str(location).strip()
    if not loc:
        return False
    if loc in EXCLUDE_LOCATIONS:
        return True
    loc_lower = loc.lower()
    for pat in EXCLUDE_LOCATION_PATTERNS:
        if pat and pat.lower() in loc_lower:
            return True
    if extra_patterns:
        for pat in extra_patterns:
            p = str(pat).strip().lower()
            if p and p in loc_lower:
                return True
    return False


def detect_cdn(headers, server=""):
    """Identify the CDN/edge provider from HTTP response headers.

    Returns a short label such as 'Cloudflare', 'CloudFront', 'Akamai',
    'Fastly', etc., or falls back to the raw Server header.
    """
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    srv = (server or lower.get("server", "")).strip()
    srv_l = srv.lower()
    via_l = lower.get("via", "").lower()
    served_by_l = lower.get("x-served-by", "").lower()

    if "cf-ray" in lower or "cloudflare" in srv_l:
        return "Cloudflare"
    if "x-amz-cf-id" in lower or "x-amz-cf-pop" in lower or "cloudfront" in srv_l or "cloudfront" in via_l:
        return "CloudFront"
    if "akamai" in srv_l or "akamaighost" in srv_l or "x-akamai-transformed" in lower or "akamai" in via_l:
        return "Akamai"
    if "fastly" in srv_l or "x-fastly-request-id" in lower or "varnish" in via_l and "cache-" in served_by_l:
        return "Fastly"
    if "gws" in srv_l or "esf" in srv_l or "sffe" in srv_l or "gse" in srv_l or "google" in srv_l:
        return "Google"
    if "azure" in srv_l or "x-azure-ref" in lower or "x-msedge-ref" in lower:
        return "Azure"
    if "vercel" in srv_l or "x-vercel-id" in lower:
        return "Vercel"
    if "netlify" in srv_l or "x-nf-request-id" in lower:
        return "Netlify"
    if "bunnycdn" in srv_l or "cdn-pullzone" in lower:
        return "BunnyCDN"
    if "sucuri" in srv_l or "x-sucuri-id" in lower:
        return "Sucuri"
    if "incapsula" in srv_l or "x-iinfo" in lower:
        return "Imperva"
    if "alibaba" in srv_l or "tengine" in srv_l or "ali-swift-global-savetime" in lower:
        return "Alibaba"
    return srv