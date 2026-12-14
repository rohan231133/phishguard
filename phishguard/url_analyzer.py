"""Safe URL validation and structural parsing for PhishGuard.

This module analyzes URLs purely as text strings using Python's standard
library (`urllib.parse`, `ipaddress`, `re`). It NEVER makes network requests,
DNS lookups, or connections to any target URL.
"""

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlparse

from config import MAX_URL_LENGTH

ALLOWED_SCHEMES = ("http", "https")

# Matches URL schemes without "://" (e.g., "javascript:alert(1)", "data:text/html...")
# while allowing "host:8080" where the part after ":" begins with a port number.
_NON_HTTP_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d)")

# Matches valid DNS label characters (letters, digits, hyphens; cannot start/end with "-")
_DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Matches URL percent-encoding sequences like %20, %2F, %40
_PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")


class URLValidationError(ValueError):
    """Raised when user-provided URL input fails safety or format checks."""


@dataclass(frozen=True)
class AnalyzedURL:
    """Structured breakdown of a validated URL for phishing detection."""

    original_input: str
    normalized_url: str
    scheme: str
    scheme_assumed: bool
    uses_https: bool
    netloc: str
    hostname: str
    port: int | None
    has_userinfo: bool
    is_ip_address: bool
    ip_version: int | None
    domain_labels: tuple[str, ...]
    subdomain_count: int
    tld: str
    registered_domain: str
    path: str
    query: str
    fragment: str
    url_length: int
    hostname_length: int
    percent_encoded_count: int
    has_punycode: bool


def _normalize_hostname(hostname: str) -> str:
    """Convert internationalized (Unicode) domain names to ASCII Punycode."""
    if not hostname:
        return ""
    if hostname.isascii():
        return hostname.lower()
    try:
        return hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError(
            "Hostname contains invalid internationalized characters."
        ) from exc


def _is_valid_hostname(hostname: str) -> tuple[bool, int | None]:
    """Check whether hostname is a valid IP address or well-formed domain name.

    Returns:
        (is_ip, ip_version) if valid.
    Raises:
        URLValidationError: if the hostname is invalid or malformed.
    """
    if not hostname or len(hostname) > 253:
        raise URLValidationError("URL must contain a valid hostname.")

    # 1. Check if the hostname is an IPv4 or IPv6 address (e.g., 192.168.1.1 or ::1)
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return True, ip_obj.version
    except ValueError:
        pass

    # 2. Otherwise validate as a domain name (must contain at least one dot, e.g. example.com)
    clean_host = hostname.rstrip(".")
    if "." not in clean_host:
        raise URLValidationError(
            "Please enter a full domain name (e.g., example.com) or IP address."
        )

    labels = clean_host.split(".")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise URLValidationError(
                f"Hostname contains an invalid domain segment: '{label}'."
            )

    # TLD should not be purely numeric (e.g., prevents '999.999.999.999' slipping past IP check)
    if labels[-1].isdigit():
        raise URLValidationError("Invalid top-level domain or IP address format.")

    return False, None


def analyze_url(raw_url: str) -> AnalyzedURL:
    """Validate, normalize, and dissect a URL without making any network calls.

    Args:
        raw_url: The URL string submitted by the user.

    Returns:
        An `AnalyzedURL` dataclass containing parsed components and structural metrics.

    Raises:
        URLValidationError: If the input is empty, too long, malformed, or uses a
            disallowed URL scheme.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be provided as text.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise URLValidationError("Please enter a URL to scan.")

    if len(cleaned) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
        )

    # Reject internal whitespace or ASCII control characters (newlines, tabs, null bytes)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise URLValidationError(
            "URL cannot contain spaces or control characters."
        )

    scheme_assumed = False
    candidate = cleaned

    if "://" in cleaned:
        parsed_initial = urlparse(cleaned)
        scheme = parsed_initial.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise URLValidationError(
                f"Unsupported URL scheme '{scheme}'. Only http and https are allowed."
            )
    else:
        # Block dangerous non-web schemes such as javascript:, data:, file:, vbscript:
        if _NON_HTTP_SCHEME_RE.match(cleaned):
            bad_scheme = cleaned.split(":", 1)[0].lower()
            raise URLValidationError(
                f"Unsupported URL scheme '{bad_scheme}'. Only http and https are allowed."
            )
        scheme_assumed = True
        candidate = f"http://{cleaned}"

    parsed = urlparse(candidate)

    # Validate port safely (accessing parsed.port raises ValueError on invalid ports)
    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL contains an invalid port number.") from exc

    hostname = _normalize_hostname(parsed.hostname or "")
    is_ip, ip_version = _is_valid_hostname(hostname)

    # Rebuild a normalized URL with lowercase scheme and normalized hostname
    host_display = f"[{hostname}]" if ip_version == 6 else hostname
    host_port = f"{host_display}:{port}" if port is not None else host_display
    if "@" in parsed.netloc:
        userinfo, _ = parsed.netloc.rsplit("@", 1)
        normalized_netloc = f"{userinfo}@{host_port}"
    else:
        normalized_netloc = host_port

    normalized_url = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=normalized_netloc,
    ).geturl()

    if is_ip:
        domain_labels: tuple[str, ...] = ()
        subdomain_count = 0
        tld = ""
        registered_domain = hostname
    else:
        domain_labels = tuple(hostname.rstrip(".").split("."))
        # Simple 2-label root estimate (e.g., example.com -> 0 subdomains)
        subdomain_count = max(0, len(domain_labels) - 2)
        tld = domain_labels[-1]
        registered_domain = ".".join(domain_labels[-2:])

    has_userinfo = (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    )
    percent_encoded_count = len(_PERCENT_ENCODED_RE.findall(normalized_url))
    has_punycode = any(label.startswith("xn--") for label in domain_labels)

    return AnalyzedURL(
        original_input=cleaned,
        normalized_url=normalized_url,
        scheme=parsed.scheme.lower(),
        scheme_assumed=scheme_assumed,
        uses_https=(parsed.scheme.lower() == "https"),
        netloc=normalized_netloc,
        hostname=hostname,
        port=port,
        has_userinfo=has_userinfo,
        is_ip_address=is_ip,
        ip_version=ip_version,
        domain_labels=domain_labels,
        subdomain_count=subdomain_count,
        tld=tld,
        registered_domain=registered_domain,
        path=parsed.path,
        query=parsed.query,
        fragment=parsed.fragment,
        url_length=len(normalized_url),
        hostname_length=len(hostname),
        percent_encoded_count=percent_encoded_count,
        has_punycode=has_punycode,
    )
