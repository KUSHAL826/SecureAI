"""Unit tests for SSRF, cloud metadata, DNS rebinding, and redirect-SSRF protections."""

import socket
from unittest.mock import MagicMock, patch

import pytest

from scanner.base import PinnedSafeNetworkBackend, SafeHttpClient
from scanner.url_validator import (
    SSRFBlockedError,
    is_safe_public_ip,
    resolve_and_validate_host,
    validate_target_url,
)


@pytest.mark.parametrize(
    "ip_addr,expected",
    [
        ("93.184.216.34", True),
        ("1.1.1.1", True),
        ("2606:4700:4700::1111", True),
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("172.16.0.5", False),
        ("192.168.1.10", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("::ffff:127.0.0.1", False),
        ("::ffff:169.254.169.254", False),
        ("fe80::1", False),
        ("fd00:ec2::254", False),
    ],
)
def test_ip_policy_checks(ip_addr: str, expected: bool):
    assert is_safe_public_ip(ip_addr) is expected


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/",
        "https://printer.local/",
        "https://10.10.1.5/",
        "https://192.168.0.1/",
    ],
)
def test_blocks_localhost_private_and_metadata_targets(blocked_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_target_url(blocked_url, resolve_dns=False)


def test_blocks_domain_resolving_to_private_ip():
    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    with patch("scanner.url_validator.socket.getaddrinfo", return_value=fake_addr):
        with pytest.raises(SSRFBlockedError):
            validate_target_url("https://rebind-test.example.com", resolve_dns=True)


def test_blocks_mixed_public_and_private_dns_answers():
    fake_addr = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
    ]
    with patch("scanner.url_validator.socket.getaddrinfo", return_value=fake_addr):
        with pytest.raises(SSRFBlockedError):
            resolve_and_validate_host("dual-answer.example.com", 443)


def test_pinned_backend_blocks_rebinding_at_connect_time():
    backend = PinnedSafeNetworkBackend()
    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
    with patch("scanner.url_validator.socket.getaddrinfo", return_value=fake_addr):
        with pytest.raises(SSRFBlockedError):
            backend.connect_tcp("evil-rebind.example.com", 443)


def test_redirect_to_localhost_is_blocked():
    public_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    mock_resp = MagicMock()
    mock_resp.status_code = 302
    mock_resp.headers = {"location": "http://127.0.0.1/admin"}
    mock_stream_ctx = MagicMock()
    mock_stream_ctx.__enter__.return_value = mock_resp
    mock_stream_ctx.__exit__.return_value = False

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.__exit__.return_value = False
    mock_client.stream.return_value = mock_stream_ctx

    safe_http = SafeHttpClient()
    with patch("scanner.url_validator.socket.getaddrinfo", return_value=public_addr):
        with patch.object(safe_http, "_build_client", return_value=mock_client):
            with pytest.raises(SSRFBlockedError):
                safe_http.request("GET", "https://example.com/", follow_redirects=True)
