"""Heuristic phishing detection engine for PhishGuard.

Inspects an `AnalyzedURL` across seven rule categories without ever connecting
to the target site. Each triggered rule produces a structured `Indicator`
explaining what was found and why it matters.
"""

from dataclasses import dataclass
import re

from phishguard.url_analyzer import AnalyzedURL

# Keywords frequently abused in phishing lures (brands, urgency, credential prompts)
SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "update",
    "account",
    "banking",
    "confirm",
    "password",
    "passcode",
    "credential",
    "wallet",
    "suspend",
    "suspended",
    "locked",
    "urgent",
    "webscr",
    "billing",
    "invoice",
    "support",
    "recover",
    "unlock",
)

# High-value brands commonly targeted by look-alike phishing domains
TARGETED_BRANDS = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "google.co.in", "google.co.uk"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk"),
    "netflix": ("netflix.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "github": ("github.com",),
    "linkedin": ("linkedin.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
}

# TLDs frequently seen in disposable/low-cost phishing campaigns
SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "zip",
    "mov",
    "click",
    "work",
    "cam",
    "loan",
    "buzz",
    "icu",
    "rest",
}

# Known URL shortener domains that hide the final destination
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
}

_DOUBLE_ENCODED_RE = re.compile(r"%25[0-9a-fA-F]{2}")
_SUSPICIOUS_ENCODED_CHARS_RE = re.compile(r"%(?:40|2f|5c|00|3a)", re.IGNORECASE)


@dataclass(frozen=True)
class Indicator:
    """Represents a single phishing risk indicator triggered during analysis."""

    code: str
    title: str
    category: str
    severity: str  # "low", "medium", or "high"
    points: int
    evidence: str
    explanation: str


def _check_suspicious_keywords(analyzed: AnalyzedURL) -> list[Indicator]:
    """Detect phishing-related lure words in the hostname, path, or query."""
    indicators: list[Indicator] = []
    hostname_lower = analyzed.hostname.lower()
    path_query_lower = f"{analyzed.path}?{analyzed.query}".lower()

    host_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in hostname_lower]
    path_hits = [
        kw for kw in SUSPICIOUS_KEYWORDS if kw in path_query_lower and kw not in host_hits
    ]

    if host_hits:
        points = min(22, 10 + (len(host_hits) - 1) * 6)
        indicators.append(
            Indicator(
                code="KEYWORDS_IN_DOMAIN",
                title="Suspicious Keywords in Domain",
                category="Suspicious Keywords",
                severity="high" if len(host_hits) >= 2 else "medium",
                points=points,
                evidence=f"Found in hostname: {', '.join(host_hits[:5])}",
                explanation=(
                    "Phishing domains frequently embed words like 'login', 'verify', or "
                    "'secure' directly into the domain name to appear official."
                ),
            )
        )
    elif len(path_hits) >= 2:
        indicators.append(
            Indicator(
                code="KEYWORDS_IN_PATH",
                title="Multiple Sensitive Keywords in Path/Query",
                category="Suspicious Keywords",
                severity="low",
                points=8,
                evidence=f"Found in path/query: {', '.join(path_hits[:5])}",
                explanation=(
                    "Several credential- or account-related keywords appear in the URL "
                    "path or parameters. Common on login pages, but worth verifying."
                ),
            )
        )

    return indicators


def _check_ip_address(analyzed: AnalyzedURL) -> list[Indicator]:
    """Flag URLs that use a raw IPv4 or IPv6 address instead of a domain name."""
    if not analyzed.is_ip_address:
        return []

    return [
        Indicator(
            code="RAW_IP_ADDRESS",
            title=f"Raw IPv{analyzed.ip_version} Address Used",
            category="IP-Based URL",
            severity="high",
            points=30,
            evidence=f"Host is IP address '{analyzed.hostname}' instead of a domain name",
            explanation=(
                "Legitimate public websites almost always use registered domain names. "
                "Attackers use raw IP addresses to evade domain-based blocklists and hide ownership."
            ),
        )
    ]


def _check_url_length(analyzed: AnalyzedURL) -> list[Indicator]:
    """Flag abnormally long URLs or hostnames used to obscure the true destination."""
    indicators: list[Indicator] = []
    length = analyzed.url_length

    if length >= 120:
        indicators.append(
            Indicator(
                code="EXCESSIVE_URL_LENGTH",
                title="Very Long URL",
                category="URL Length",
                severity="medium",
                points=15,
                evidence=f"URL length is {length} characters (threshold: 120+)",
                explanation=(
                    "Long URLs are often used to push the real domain out of sight in "
                    "browser address bars or embed hidden tracking/redirect parameters."
                ),
            )
        )
    elif length >= 75:
        indicators.append(
            Indicator(
                code="LONG_URL",
                title="Elevated URL Length",
                category="URL Length",
                severity="low",
                points=7,
                evidence=f"URL length is {length} characters (threshold: 75+)",
                explanation=(
                    "Moderately long URLs can conceal misleading subdomains or long "
                    "redirect parameters."
                ),
            )
        )

    if analyzed.hostname_length >= 45:
        indicators.append(
            Indicator(
                code="LONG_HOSTNAME",
                title="Unusually Long Hostname",
                category="URL Length",
                severity="medium",
                points=10,
                evidence=f"Hostname is {analyzed.hostname_length} characters long",
                explanation=(
                    "Overly long hostnames are frequently padded with brand names and "
                    "hyphens to mimic legitimate websites."
                ),
            )
        )

    return indicators


def _check_subdomains(analyzed: AnalyzedURL) -> list[Indicator]:
    """Detect excessive subdomain nesting."""
    if analyzed.is_ip_address:
        return []

    count = analyzed.subdomain_count
    if count >= 4:
        return [
            Indicator(
                code="EXCESSIVE_SUBDOMAINS",
                title="Excessive Subdomain Nesting",
                category="Subdomain Structure",
                severity="high",
                points=20,
                evidence=f"{count} subdomain levels detected in '{analyzed.hostname}'",
                explanation=(
                    "Attackers stack multiple subdomains (e.g., login.paypal.com.security-check.xyz) "
                    "so the victim sees a trusted name on the left while the real domain sits on the far right."
                ),
            )
        ]
    if count >= 2:
        return [
            Indicator(
                code="MULTIPLE_SUBDOMAINS",
                title="Multiple Subdomains Detected",
                category="Subdomain Structure",
                severity="low",
                points=8,
                evidence=f"{count} subdomain levels detected in '{analyzed.hostname}'",
                explanation=(
                    "Multiple subdomain levels can be legitimate (e.g., app.region.service.com), "
                    "but are also used to impersonate trusted hierarchies."
                ),
            )
        ]
    return []


def _check_misleading_domain_patterns(analyzed: AnalyzedURL) -> list[Indicator]:
    """Check for @-tricks, Punycode homographs, brand impersonation, hyphens, TLDs, shorteners."""
    indicators: list[Indicator] = []

    if analyzed.has_userinfo:
        indicators.append(
            Indicator(
                code="USERINFO_AT_SYMBOL",
                title="Embedded '@' Symbol in Authority",
                category="Misleading Domain Pattern",
                severity="high",
                points=30,
                evidence=f"URL authority '{analyzed.netloc}' contains '@'",
                explanation=(
                    "In URLs like 'https://paypal.com@evil.com', everything before '@' is "
                    "treated as a username and ignored by the browser—the real destination is after '@'."
                ),
            )
        )

    if analyzed.has_punycode:
        indicators.append(
            Indicator(
                code="PUNYCODE_HOMOGRAPH",
                title="Internationalized / Punycode Domain (xn--)",
                category="Misleading Domain Pattern",
                severity="high",
                points=25,
                evidence=f"Hostname '{analyzed.hostname}' uses Punycode encoding",
                explanation=(
                    "Punycode ('xn--') represents non-ASCII characters in domain names. While valid "
                    "for international sites, attackers abuse look-alike characters (IDN homograph attacks) "
                    "to impersonate trusted brands."
                ),
            )
        )

    if not analyzed.is_ip_address:
        hostname = analyzed.hostname
        reg_domain = analyzed.registered_domain

        # Brand impersonation: brand appears in hostname, yet root domain is not an official one
        matched_brands = []
        for brand, official_domains in TARGETED_BRANDS.items():
            if brand in hostname and reg_domain not in official_domains:
                matched_brands.append(brand)

        if matched_brands:
            indicators.append(
                Indicator(
                    code="BRAND_IMPERSONATION",
                    title="Possible Brand Impersonation Pattern",
                    category="Misleading Domain Pattern",
                    severity="high",
                    points=25,
                    evidence=(
                        f"Brand name ({', '.join(matched_brands)}) appears inside non-official "
                        f"domain '{reg_domain}'"
                    ),
                    explanation=(
                        "Phishing URLs often include a well-known brand name inside a different "
                        "registered domain or subdomain to deceive users."
                    ),
                )
            )

        # Excessive hyphens in hostname (e.g., secure-paypal-account-update.com)
        hyphen_count = hostname.count("-")
        if hyphen_count >= 3:
            indicators.append(
                Indicator(
                    code="EXCESSIVE_HYPHENS",
                    title="Excessive Hyphens in Domain",
                    category="Misleading Domain Pattern",
                    severity="medium",
                    points=12,
                    evidence=f"{hyphen_count} hyphens found in '{hostname}'",
                    explanation=(
                        "Legitimate brands rarely chain many hyphens in their primary domain, "
                        "whereas phishing domains combine words like 'secure-login-update'."
                    ),
                )
            )
        elif hyphen_count == 2:
            indicators.append(
                Indicator(
                    code="MULTIPLE_HYPHENS",
                    title="Multiple Hyphens in Domain",
                    category="Misleading Domain Pattern",
                    severity="low",
                    points=6,
                    evidence=f"{hyphen_count} hyphens found in '{hostname}'",
                    explanation=(
                        "Multiple hyphens in a domain name are common in look-alike domains "
                        "constructed to mimic official services."
                    ),
                )
            )

        if analyzed.tld in SUSPICIOUS_TLDS:
            indicators.append(
                Indicator(
                    code="SUSPICIOUS_TLD",
                    title=f"High-Risk Top-Level Domain (.{analyzed.tld})",
                    category="Misleading Domain Pattern",
                    severity="medium",
                    points=12,
                    evidence=f"Domain uses '.{analyzed.tld}' TLD",
                    explanation=(
                        "Certain low-cost or loosely moderated TLDs are disproportionately "
                        "used in automated phishing campaigns."
                    ),
                )
            )

        if reg_domain in URL_SHORTENERS:
            indicators.append(
                Indicator(
                    code="URL_SHORTENER",
                    title="URL Shortener Service",
                    category="Misleading Domain Pattern",
                    severity="medium",
                    points=12,
                    evidence=f"Domain '{reg_domain}' is a known link shortener",
                    explanation=(
                        "Shortened URLs mask the final destination domain, making it impossible "
                        "to verify where the link leads before clicking."
                    ),
                )
            )

    if analyzed.port is not None and analyzed.port not in (80, 443):
        indicators.append(
            Indicator(
                code="NON_STANDARD_PORT",
                title=f"Non-Standard Web Port (:{analyzed.port})",
                category="Misleading Domain Pattern",
                severity="medium",
                points=15,
                evidence=f"URL specifies port {analyzed.port} instead of 80 or 443",
                explanation=(
                    "Standard websites serve traffic on ports 80 (HTTP) or 443 (HTTPS). "
                    "Unusual ports often indicate compromised servers or makeshift phishing hosts."
                ),
            )
        )

    return indicators


def _check_url_encoding(analyzed: AnalyzedURL) -> list[Indicator]:
    """Detect excessive or suspicious percent-encoding used to obfuscate URLs."""
    indicators: list[Indicator] = []
    count = analyzed.percent_encoded_count
    url = analyzed.normalized_url

    if _DOUBLE_ENCODED_RE.search(url):
        indicators.append(
            Indicator(
                code="DOUBLE_URL_ENCODING",
                title="Double Percent-Encoding Detected",
                category="Suspicious URL Encoding",
                severity="high",
                points=20,
                evidence="Found '%25XX' double-encoded character sequence",
                explanation=(
                    "Double-encoding characters (e.g., '%252F') is an obfuscation technique "
                    "used to bypass basic keyword filters and hide redirects."
                ),
            )
        )
    elif count >= 6:
        indicators.append(
            Indicator(
                code="HEAVY_URL_ENCODING",
                title="Heavy Percent-Encoding in URL",
                category="Suspicious URL Encoding",
                severity="medium",
                points=14,
                evidence=f"{count} percent-encoded sequences (%XX) detected",
                explanation=(
                    "Large amounts of hex encoding make a URL unreadable to humans and "
                    "can disguise malicious payloads or redirect targets."
                ),
            )
        )
    elif count >= 3 or _SUSPICIOUS_ENCODED_CHARS_RE.search(url):
        indicators.append(
            Indicator(
                code="SUSPICIOUS_ENCODING",
                title="Percent-Encoded Special Characters",
                category="Suspicious URL Encoding",
                severity="low",
                points=7,
                evidence=f"{count} percent-encoded sequence(s) detected in URL",
                explanation=(
                    "Encoded symbols (such as '%40' for '@' or '%2F' for '/') can obscure "
                    "embedded URLs or redirect destinations."
                ),
            )
        )

    return indicators


def _check_https_usage(analyzed: AnalyzedURL) -> list[Indicator]:
    """Check whether HTTPS is missing (while reminding users HTTPS != safe)."""
    if analyzed.uses_https:
        return []

    if analyzed.scheme_assumed:
        evidence = "No scheme specified; defaulted to insecure HTTP"
        explanation = (
            "No 'https://' prefix was provided. Without HTTPS, traffic is unencrypted and "
            "vulnerable to interception. (Note: even HTTPS sites can still be phishing sites.)"
        )
    else:
        evidence = "URL explicitly uses unencrypted 'http://' scheme"
        explanation = (
            "This link uses plain HTTP without TLS encryption. Entering credentials on an "
            "HTTP page exposes them in plaintext. (Note: HTTPS alone does not guarantee safety.)"
        )

    return [
        Indicator(
            code="NO_HTTPS",
            title="Missing HTTPS Encryption",
            category="HTTPS Usage",
            severity="medium",
            points=12,
            evidence=evidence,
            explanation=explanation,
        )
    ]


def detect_phishing_indicators(analyzed: AnalyzedURL) -> list[Indicator]:
    """Run all heuristic phishing checks on a validated `AnalyzedURL`.

    Returns:
        List of triggered `Indicator` objects, ordered from highest severity/points
        to lowest so the most critical findings appear first.
    """
    indicators: list[Indicator] = []
    indicators.extend(_check_ip_address(analyzed))
    indicators.extend(_check_misleading_domain_patterns(analyzed))
    indicators.extend(_check_suspicious_keywords(analyzed))
    indicators.extend(_check_subdomains(analyzed))
    indicators.extend(_check_url_encoding(analyzed))
    indicators.extend(_check_url_length(analyzed))
    indicators.extend(_check_https_usage(analyzed))

    # Sort highest points first so top threats stand out in the UI
    indicators.sort(key=lambda item: item.points, reverse=True)
    return indicators
