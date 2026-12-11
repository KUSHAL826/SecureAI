"""Unit tests for strict URL syntax, scheme, and port validation."""

import pytest

from scanner.url_validator import URLValidationError, validate_target_url


def test_valid_https_and_default_scheme():
    t1 = validate_target_url("https://example.com/path?a=1", resolve_dns=False)
    assert t1.scheme == "https"
    assert t1.hostname == "example.com"
    assert t1.port == 443
    assert t1.normalized_url == "https://example.com/path?a=1"

    t2 = validate_target_url("example.com", resolve_dns=False)
    assert t2.scheme == "https"
    assert t2.hostname == "example.com"
    assert t2.normalized_url == "https://example.com/"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://example.com",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "gopher://example.com:70/",
        "https://user:pass@example.com/",
        "https://example.com:22/",
        "https://example.com:3306/",
        "https://example.com:6379/",
        "https://intranet/",
        "https://example.com/\nX-Injected: true",
    ],
)
def test_rejects_unsafe_urls_and_ports(bad_url: str):
    with pytest.raises(URLValidationError):
        validate_target_url(bad_url, resolve_dns=False)


def test_allows_explicit_permitted_ports():
    t = validate_target_url("https://example.com:8443/app", resolve_dns=False)
    assert t.port == 8443
    assert t.normalized_url == "https://example.com:8443/app"
