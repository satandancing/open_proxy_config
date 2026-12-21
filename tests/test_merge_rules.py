import yaml

from open_proxy_config.output.merge import build_mihomo_config


def test_cn_direct_rule_runs_before_match() -> None:
    proxies = [
        {
            "name": "n1",
            "type": "ss",
            "server": "h",
            "port": 443,
            "cipher": "aes-256-gcm",
            "password": "p",
            "country": "JP",
        }
    ]
    text = build_mihomo_config(proxies, by_source={"aggregator": ["n1"]}, rules=["MATCH,GLOBAL"])
    doc = yaml.safe_load(text)
    rules = doc["rules"]
    assert rules[-1] == "MATCH,GLOBAL"
    assert "GEOIP,CN,DIRECT" in rules
    assert rules.index("GEOIP,CN,DIRECT") < rules.index("MATCH,GLOBAL")
    assert doc["dns"]["listen"] == "127.0.0.1:1053"
    assert "rule-providers" in doc
    assert "RULE-SET,ads,REJECT" in rules
    global_group = next(g for g in doc["proxy-groups"] if g["name"] == "GLOBAL")
    assert "AUTO" in global_group["proxies"]
    assert "SRC-aggregator" in global_group["proxies"]
