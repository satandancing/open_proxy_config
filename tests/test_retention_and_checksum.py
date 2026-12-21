from pathlib import Path

import yaml

from open_proxy_config.builder import run_build
from open_proxy_config.validation.mihomo_runner import verify_download_digest


def test_keep_previous_provider_when_state_missing(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "provider.yaml").write_text(
        yaml.dump(
            {
                "proxies": [
                    {
                        "name": "kept",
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
    cfg = {
        "output_dir": str(dist),
        "previous_state_file": str(dist / ".state.json"),
        "validation": {"enabled": False},
        "sources": {
            "vpngate": {"enabled": False},
            "warp": {"enabled": False},
            "aggregator": {"enabled": False, "urls": []},
        },
    }
    report = run_build(cfg)
    assert report.kept_previous
    doc = yaml.safe_load((dist / "mihomo.yaml").read_text(encoding="utf-8"))
    assert doc["proxies"][0]["name"] == "kept"


def test_checksum_mismatch_rejected(tmp_path: Path) -> None:
    blob = tmp_path / "mihomo.gz"
    blob.write_bytes(b"abc")
    try:
        verify_download_digest(blob, "sha256:" + ("0" * 64))
    except ValueError as exc:
        assert "checksum" in str(exc)
    else:
        raise AssertionError("mismatch should fail")
