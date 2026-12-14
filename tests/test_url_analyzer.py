"""Unit tests for Phase 3: safe URL validation and parsing."""

import pytest

from config import MAX_URL_LENGTH
from phishguard.url_analyzer import URLValidationError, analyze_url


def test_analyze_valid_https_url():
    result = analyze_url("https://www.Example.COM/login?next=%2Fhome")

    assert result.scheme == "https"
    assert result.scheme_assumed is False
    assert result.uses_https is True
    assert result.hostname == "www.example.com"
    assert result.is_ip_address is False
    assert result.domain_labels == ("www", "example", "com")
    assert result.subdomain_count == 1
    assert result.registered_domain == "example.com"
    assert result.tld == "com"
    assert result.path == "/login"
    assert result.query == "next=%2Fhome"
    assert result.percent_encoded_count == 1
    assert result.has_userinfo is False


def test_analyze_url_without_scheme_assumes_http():
    result = analyze_url("portal.secure-example.org/verify")

    assert result.scheme == "http"
    assert result.scheme_assumed is True
    assert result.uses_https is False
    assert result.normalized_url == "http://portal.secure-example.org/verify"
    assert result.subdomain_count == 1


def test_analyze_ip_address_url():
    result = analyze_url("http://192.168.1.50:8080/admin")

    assert result.is_ip_address is True
    assert result.ip_version == 4
    assert result.hostname == "192.168.1.50"
    assert result.port == 8080
    assert result.domain_labels == ()
    assert result.subdomain_count == 0


def test_analyze_userinfo_and_punycode():
    result = analyze_url("https://paypal.com@xn--pple-43d.com/signin")

    assert result.has_userinfo is True
    assert result.hostname == "xn--pple-43d.com"
    assert result.has_punycode is True


def test_analyze_unicode_homograph_converts_to_punycode():
    # Uses Cyrillic 'а' instead of ASCII 'a' (classic IDN homograph example)
    result = analyze_url("https://p\u0430ypal.com/login")

    assert result.has_punycode is True
    assert result.hostname.startswith("xn--")


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://files.example.com/archive.zip",
        "file:///C:/Windows/System32",
        "https://example.com/has space",
        "https://example.com/\nnewline",
        "notadomain",
        "http://999.999.999.999/login",
        "http://example.com:99999/badport",
        "https://bad..domain.com",
        "https://" + "a" * MAX_URL_LENGTH + ".com",
    ],
)
def test_invalid_urls_raise_validation_error(bad_input):
    with pytest.raises(URLValidationError):
        analyze_url(bad_input)
