"""Risk scoring and explainability module for PhishGuard."""

from dataclasses import asdict, dataclass

from config import RISK_THRESHOLDS
from phishguard.detector import Indicator, detect_phishing_indicators
from phishguard.url_analyzer import AnalyzedURL, analyze_url

SAFETY_DISCLAIMER = (
    "Important: PhishGuard uses rule-based heuristics and never guarantees that any "
    "website is safe. Automated rules can produce false negatives (missed zero-day "
    "phishing links) and false positives (legitimate sites flagged due to unusual URLs). "
    "Always verify the domain directly before entering credentials."
)


@dataclass(frozen=True)
class ScanAssessment:
    """Complete risk assessment output ready for the UI, API, and database."""

    original_input: str
    normalized_url: str
    hostname: str
    scheme: str
    uses_https: bool
    is_ip_address: bool
    subdomain_count: int
    url_length: int
    percent_encoded_count: int
    has_punycode: bool
    has_userinfo: bool
    risk_score: int
    risk_level: str  # "Low Risk", "Medium Risk", or "High Risk"
    risk_slug: str   # "low", "medium", or "high" (for CSS styling)
    summary: str
    disclaimer: str
    indicators: tuple[Indicator, ...]

    def to_dict(self) -> dict:
        """Convert assessment to a JSON-serializable dictionary."""
        return {
            "original_input": self.original_input,
            "normalized_url": self.normalized_url,
            "hostname": self.hostname,
            "scheme": self.scheme,
            "uses_https": self.uses_https,
            "is_ip_address": self.is_ip_address,
            "subdomain_count": self.subdomain_count,
            "url_length": self.url_length,
            "percent_encoded_count": self.percent_encoded_count,
            "has_punycode": self.has_punycode,
            "has_userinfo": self.has_userinfo,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "risk_slug": self.risk_slug,
            "summary": self.summary,
            "disclaimer": self.disclaimer,
            "indicators": [asdict(ind) for ind in self.indicators],
        }


def classify_risk(score: int) -> tuple[str, str]:
    """Map a 0-100 risk score to a human label and CSS slug."""
    if score <= RISK_THRESHOLDS["low_max"]:
        return "Low Risk", "low"
    if score <= RISK_THRESHOLDS["medium_max"]:
        return "Medium Risk", "medium"
    return "High Risk", "high"


def build_summary(score: int, risk_level: str, indicators: list[Indicator]) -> str:
    """Generate a plain-English explanation of why the URL received its score."""
    if not indicators:
        return (
            "No common heuristic phishing indicators were triggered by static URL analysis "
            f"(score {score}/100 — {risk_level}). However, a low risk score does not "
            "guarantee the website is safe; remain cautious with sensitive information."
        )

    top_titles = ", ".join(ind.title for ind in indicators[:3])
    extra_count = len(indicators) - 3
    extra_text = f" and {extra_count} more indicator(s)" if extra_count > 0 else ""

    if risk_level == "High Risk":
        lead = "Strong phishing warning signs were detected"
    elif risk_level == "Medium Risk":
        lead = "Several suspicious URL characteristics were detected"
    else:
        lead = "Minor cautionary URL traits were observed"

    return (
        f"{lead} ({len(indicators)} indicator(s), total risk score {score}/100): "
        f"{top_titles}{extra_text}. Review each indicator below before trusting this link."
    )


def calculate_risk_score(
    analyzed: AnalyzedURL, indicators: list[Indicator]
) -> ScanAssessment:
    """Aggregate indicator points into a capped 0-100 risk assessment."""
    raw_total = sum(ind.points for ind in indicators)
    risk_score = min(100, max(0, raw_total))
    risk_level, risk_slug = classify_risk(risk_score)
    summary = build_summary(risk_score, risk_level, indicators)

    return ScanAssessment(
        original_input=analyzed.original_input,
        normalized_url=analyzed.normalized_url,
        hostname=analyzed.hostname,
        scheme=analyzed.scheme,
        uses_https=analyzed.uses_https,
        is_ip_address=analyzed.is_ip_address,
        subdomain_count=analyzed.subdomain_count,
        url_length=analyzed.url_length,
        percent_encoded_count=analyzed.percent_encoded_count,
        has_punycode=analyzed.has_punycode,
        has_userinfo=analyzed.has_userinfo,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_slug=risk_slug,
        summary=summary,
        disclaimer=SAFETY_DISCLAIMER,
        indicators=tuple(indicators),
    )


def scan_url(raw_url: str) -> ScanAssessment:
    """End-to-end static scan pipeline: validate -> detect -> score."""
    analyzed = analyze_url(raw_url)
    indicators = detect_phishing_indicators(analyzed)
    return calculate_risk_score(analyzed, indicators)
