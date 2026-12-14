"""Unit tests for the phishing detection engine and risk scoring system."""

from phishguard.scorer import SAFETY_DISCLAIMER, classify_risk, scan_url


def test_clean_https_url_scores_low_and_includes_disclaimer():
    result = scan_url("https://www.wikipedia.org/wiki/Cybersecurity")

    assert result.risk_score == 0
    assert result.risk_level == "Low Risk"
    assert result.risk_slug == "low"
    assert result.indicators == ()
    assert result.disclaimer == SAFETY_DISCLAIMER
    assert "does not guarantee" in result.summary.lower()


def test_official_brand_domain_does_not_trigger_impersonation():
    result = scan_url("https://www.paypal.com/signin")
    codes = {ind.code for ind in result.indicators}

    assert "BRAND_IMPERSONATION" not in codes
    assert result.risk_level == "Low Risk"


def test_high_risk_synthetic_phishing_url():
    result = scan_url(
        "http://paypal.com@192.168.1.50:8080/signin%2Fverify%252Faccount"
    )
    codes = {ind.code for ind in result.indicators}

    assert "RAW_IP_ADDRESS" in codes
    assert "USERINFO_AT_SYMBOL" in codes
    assert "NON_STANDARD_PORT" in codes
    assert "DOUBLE_URL_ENCODING" in codes
    assert "NO_HTTPS" in codes
    assert result.risk_score >= 60
    assert result.risk_score <= 100
    assert result.risk_level == "High Risk"
    assert result.risk_slug == "high"


def test_brand_impersonation_subdomains_and_suspicious_tld():
    result = scan_url(
        "http://login.secure.paypal.verify-account-alert.xyz/confirm/password"
    )
    codes = {ind.code for ind in result.indicators}

    assert "BRAND_IMPERSONATION" in codes
    assert "KEYWORDS_IN_DOMAIN" in codes
    assert "SUSPICIOUS_TLD" in codes
    assert "MULTIPLE_SUBDOMAINS" in codes
    assert "NO_HTTPS" in codes
    assert result.risk_level == "High Risk"


def test_long_url_and_heavy_encoding():
    long_path = "a" * 115
    result = scan_url(
        f"https://example.org/{long_path}?a=%20&b=%20&c=%20&d=%20&e=%20&f=%20"
    )
    codes = {ind.code for ind in result.indicators}

    assert "EXCESSIVE_URL_LENGTH" in codes
    assert "HEAVY_URL_ENCODING" in codes


def test_classify_risk_boundaries():
    assert classify_risk(0) == ("Low Risk", "low")
    assert classify_risk(29) == ("Low Risk", "low")
    assert classify_risk(30) == ("Medium Risk", "medium")
    assert classify_risk(59) == ("Medium Risk", "medium")
    assert classify_risk(60) == ("High Risk", "high")
    assert classify_risk(100) == ("High Risk", "high")
