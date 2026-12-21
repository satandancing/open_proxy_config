import socket

import pytest

from open_proxy_config.safety import http_client
from open_proxy_config.safety.http_client import is_safe_url


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host, port, type=0, *args, **kwargs):
        if host == "example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))]
        raise socket.gaierror("blocked in test")

    monkeypatch.setattr(http_client.socket, "getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://example.com/path", True),
        ("http://127.0.0.1/", False),
        ("http://localhost/", False),
        ("http://192.168.1.1/", False),
        ("http://10.0.0.1/", False),
        ("file:///etc/passwd", False),
        ("ftp://example.com/", False),
    ],
)
def test_is_safe_url(url: str, ok: bool, public_dns: None) -> None:
    assert is_safe_url(url) is ok
