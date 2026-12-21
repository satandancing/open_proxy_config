from open_proxy_config.sources.warp import expand_warp_endpoints, mihomo_proxy_from_warp_config


def test_warp_proxy_uses_remote_dns() -> None:
    cfg = {
        "client_id": "+S0e",
        "interface": {"addresses": {"v4": "172.16.0.2"}},
        "peers": [
            {
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "endpoint": {"host": "engage.cloudflareclient.com:2408"},
            }
        ],
    }
    proxy = mihomo_proxy_from_warp_config("privkey", cfg)
    assert proxy["remote-dns-resolve"] is True
    assert proxy["dns"] == ["1.1.1.1", "1.0.0.1"]


def test_expand_warp_endpoints_adds_alternates() -> None:
    base = {
        "name": "WARP-CF",
        "type": "wireguard",
        "server": "engage.cloudflareclient.com",
        "port": 2408,
        "private-key": "k",
        "public-key": "p",
        "ip": "172.16.0.2",
    }
    nodes = expand_warp_endpoints(base, [("162.159.192.1", 2408), ("188.114.96.1", 500)])
    assert len(nodes) == 3
    assert nodes[0]["server"] == "engage.cloudflareclient.com"
    assert {n["server"] for n in nodes} == {
        "engage.cloudflareclient.com",
        "162.159.192.1",
        "188.114.96.1",
    }
    assert len({n["name"] for n in nodes}) == 3
