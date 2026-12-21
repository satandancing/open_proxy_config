import base64

from open_proxy_config.sources.vpngate import VPNGateSource, parse_openvpn_config


SAMPLE_OVPN = """client
dev tun
proto tcp
remote 203.0.113.10 443
cipher AES-128-CBC
auth SHA1
comp-lzo
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
"""


def _row(hostname: str, ip: str, score: str, speed: str, country: str, ovpn: str) -> str:
    encoded = base64.b64encode(ovpn.encode()).decode()
    cols = [
        hostname,
        ip,
        score,
        "10",
        speed,
        "Japan",
        country,
        "1",
        "1",
        "1",
        "1",
        "2weeks",
        "operator, with comma",
        "message",
        encoded,
    ]
    return ",".join(cols)


def test_parse_openvpn_keeps_cipher_auth_and_keepalive() -> None:
    node = parse_openvpn_config(SAMPLE_OVPN)
    assert node is not None
    assert node["cipher"] == "AES-128-CBC"
    assert node["auth"] == "SHA1"
    assert node["comp-lzo"] == "adaptive"
    assert node["ping"] == 3
    assert node["ping-restart"] == 30
    assert node["handshake-timeout"] == 30
    assert node["remote-dns-resolve"] is True


def test_vpngate_uses_country_short_and_score_order() -> None:
    low = _row("vpn-low", "198.51.100.8", "10", "100", "JP", SAMPLE_OVPN)
    high = _row("vpn-high", "203.0.113.10", "9000", "500", "KR", SAMPLE_OVPN)
    csv_text = "\n".join(
        [
            "*vpn_servers",
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64",
            low,
            high,
        ]
    )

    class FakeClient:
        def get(self, url: str) -> bytes:
            return csv_text.encode()

    src = VPNGateSource(FakeClient(), "https://example.com/api", max_nodes=1, emit_ovpn_dir=False)
    res = src.fetch()
    assert len(res.proxies) == 1
    node = res.proxies[0]
    assert node["country"] == "KR"
    assert "203.0.113.10" not in node["name"] or node["country"] == "KR"
    assert node["name"].startswith("KR-") or "KR" in node["name"]
    assert node["cipher"] == "AES-128-CBC"
    assert node["server"] == "203.0.113.10"


def test_vpngate_parse_empty_config_skipped() -> None:
    csv_text = """*vpn_servers
#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,Sess,Uptime,Users,Traffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64
vpn123,1.2.3.4,100,10,100,Japan,JP,1,1,1,1,2weeks,op,msg,
"""

    class FakeClient:
        def get(self, url: str) -> bytes:
            return csv_text.encode()

    src = VPNGateSource(FakeClient(), "https://example.com/api", max_nodes=5)
    res = src.fetch()
    assert res.proxies == []
