import json
from pathlib import Path

import yaml

from open_proxy_config.builder import public_proxies, run_build
from open_proxy_config.cli import main
from open_proxy_config.util.quota import select_balanced_proxies


def test_balanced_quota_keeps_each_protocol() -> None:
    nodes = (
        [{"name": f"ss-{i}", "type": "ss"} for i in range(8)]
        + [{"name": f"vmess-{i}", "type": "vmess"} for i in range(8)]
        + [{"name": f"trojan-{i}", "type": "trojan"} for i in range(8)]
    )
    picked = select_balanced_proxies(nodes, 6)
    types = {item["type"] for item in picked}
    assert types == {"ss", "vmess", "trojan"}
    assert len(picked) == 6


def test_public_output_omits_wireguard_private_key() -> None:
    proxies = [
        {"name": "pub", "type": "ss", "server": "h", "port": 1, "cipher": "a", "password": "b"},
        {
            "name": "warp",
            "type": "wireguard",
            "server": "1.1.1.1",
            "port": 2408,
            "private-key": "SECRET",
            "public-key": "PUB",
            "ip": "172.16.0.2",
        },
    ]
    public = public_proxies(proxies, include_warp=False)
    assert [p["name"] for p in public] == ["pub"]
    assert all("private-key" not in p for p in public)


def test_build_writes_local_warp_and_public_config(tmp_path: Path, monkeypatch) -> None:
    class FakeWarp:
        source_id = "warp"

        def __init__(self, **kwargs) -> None:
            pass

        def fetch(self):
            from open_proxy_config.sources.base import SourceResult

            result = SourceResult(source_id="warp")
            result.proxies = [
                {
                    "name": "WARP-CF",
                    "type": "wireguard",
                    "server": "162.159.192.1",
                    "port": 2408,
                    "private-key": "SECRETKEY",
                    "public-key": "PUB",
                    "ip": "172.16.0.2",
                }
            ]
            return result

    monkeypatch.setattr("open_proxy_config.builder.WarpSource", FakeWarp)
    cfg = {
        "output_dir": str(tmp_path / "dist"),
        "previous_state_file": str(tmp_path / "dist" / ".state.json"),
        "validation": {"enabled": False},
        "sources": {
            "vpngate": {"enabled": False},
            "warp": {"enabled": True, "include_in_public_subscription": False},
            "aggregator": {"enabled": False, "urls": []},
        },
    }
    report = run_build(cfg)
    local = yaml.safe_load((tmp_path / "dist" / "mihomo.local.yaml").read_text(encoding="utf-8"))
    public_path = tmp_path / "dist" / "mihomo.yaml"
    if public_path.is_file():
        assert "SECRETKEY" not in public_path.read_text(encoding="utf-8")
    assert any(p.get("private-key") == "SECRETKEY" for p in local["proxies"])
    assert report.output_written is False


def test_cli_fails_when_config_test_fails(tmp_path: Path, monkeypatch) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "\n".join(
            [
                f"output_dir: {tmp_path / 'dist'}",
                "validation:",
                "  enabled: true",
                "sources:",
                "  vpngate:",
                "    enabled: false",
                "  warp:",
                "    enabled: false",
                "  aggregator:",
                "    enabled: false",
                "    urls: []",
            ]
        ),
        encoding="utf-8",
    )
    state = tmp_path / "dist" / ".state.json"
    state.parent.mkdir(parents=True)
    state.write_text(
        json.dumps(
            {
                "proxies": [
                    {
                        "name": "keep",
                        "type": "ss",
                        "server": "h",
                        "port": 443,
                        "cipher": "aes-256-gcm",
                        "password": "b",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    def fail_test(*args, **kwargs):
        return False, "bad config"

    monkeypatch.setattr("open_proxy_config.builder.ensure_mihomo", lambda *a, **k: tmp_path / "mihomo")
    monkeypatch.setattr("open_proxy_config.builder.mihomo_config_test", fail_test)
    assert main(["build", "-c", str(cfg)]) == 1
