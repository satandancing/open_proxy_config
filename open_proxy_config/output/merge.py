"""Build full mihomo.yaml and provider.yaml."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import yaml

from open_proxy_config.util.naming import _COUNTRY_FLAGS
from open_proxy_config.util.untested import VPNGATE_UNTESTED_GROUP

_RULE_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta"

RULE_PROVIDERS: dict[str, dict[str, Any]] = {
    "ads": {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geosite/category-ads-all.mrs",
        "path": "./ruleset/ads.mrs",
        "interval": 86400,
    },
    "private-domain": {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geosite/private.mrs",
        "path": "./ruleset/private-domain.mrs",
        "interval": 86400,
    },
    "cn-domain": {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geosite/cn.mrs",
        "path": "./ruleset/cn-domain.mrs",
        "interval": 86400,
    },
    "google": {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geosite/google.mrs",
        "path": "./ruleset/google.mrs",
        "interval": 86400,
    },
    "telegram": {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geosite/telegram.mrs",
        "path": "./ruleset/telegram.mrs",
        "interval": 86400,
    },
    "gfw": {
        "type": "http",
        "behavior": "domain",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geosite/gfw.mrs",
        "path": "./ruleset/gfw.mrs",
        "interval": 86400,
    },
    "cn-ip": {
        "type": "http",
        "behavior": "ipcidr",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geoip/cn.mrs",
        "path": "./ruleset/cn-ip.mrs",
        "interval": 86400,
    },
    "private-ip": {
        "type": "http",
        "behavior": "ipcidr",
        "format": "mrs",
        "url": f"{_RULE_BASE}/geo/geoip/private.mrs",
        "path": "./ruleset/private-ip.mrs",
        "interval": 86400,
    },
}

DEFAULT_RULES = [
    "RULE-SET,private-domain,DIRECT",
    "RULE-SET,private-ip,DIRECT,no-resolve",
    "RULE-SET,ads,REJECT",
    "RULE-SET,cn-domain,DIRECT",
    "RULE-SET,google,GLOBAL",
    "RULE-SET,telegram,GLOBAL",
    "RULE-SET,gfw,GLOBAL",
    "RULE-SET,cn-ip,DIRECT",
    "GEOIP,CN,DIRECT",
    "MATCH,GLOBAL",
]


def _group_by_country(proxies: list[dict[str, Any]]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for p in proxies:
        code = str(p.get("country") or "XX").upper()
        groups[code].append(p["name"])
    return dict(groups)


def normalize_rules(rules: list[str]) -> list[str]:
    cleaned: list[str] = []
    for rule in rules:
        item = str(rule).strip()
        if not item or item == "MATCH,GLOBAL":
            continue
        if item not in cleaned:
            cleaned.append(item)
    for rule in DEFAULT_RULES:
        if rule not in cleaned:
            cleaned.append(rule)
    if cleaned[-1] != "MATCH,GLOBAL":
        cleaned = [rule for rule in cleaned if rule != "MATCH,GLOBAL"]
        cleaned.append("MATCH,GLOBAL")
    return cleaned


def build_provider_yaml(proxies: list[dict[str, Any]]) -> str:
    doc = {"proxies": proxies}
    return yaml.dump(doc, allow_unicode=True, sort_keys=False)


def build_mihomo_config(
    proxies: list[dict[str, Any]],
    *,
    by_source: dict[str, list[str]],
    rules: list[str],
    openvpn_untested_names: list[str] | None = None,
) -> str:
    names = [p["name"] for p in proxies]
    untested = set(openvpn_untested_names or [])
    auto_candidates = [n for n in names if n not in untested]
    country_groups = _group_by_country(proxies)
    source_group_names = [f"SRC-{src}" for src, src_names in by_source.items() if src_names]
    country_group_names: list[str] = []
    proxy_groups: list[dict[str, Any]] = []
    if untested:
        proxy_groups.append(
            {
                "name": VPNGATE_UNTESTED_GROUP,
                "type": "select",
                "proxies": sorted(untested),
            }
        )
    for src, src_names in by_source.items():
        if not src_names:
            continue
        proxy_groups.append(
            {
                "name": f"SRC-{src}",
                "type": "select",
                "proxies": src_names,
            }
        )
    for code, cnames in sorted(country_groups.items()):
        if not cnames or code == "XX" or not re_country(code):
            continue
        flag = _COUNTRY_FLAGS.get(code, "")
        group_name = f"{flag} {code}".strip()
        country_group_names.append(group_name)
        proxy_groups.append(
            {
                "name": group_name,
                "type": "select",
                "proxies": cnames,
            }
        )
    global_choices = ["AUTO", "DIRECT"]
    if untested:
        global_choices.append(VPNGATE_UNTESTED_GROUP)
    global_choices.extend(source_group_names)
    global_choices.extend(country_group_names)
    proxy_groups = [
        {
            "name": "GLOBAL",
            "type": "select",
            "proxies": global_choices,
        },
        {
            "name": "AUTO",
            "type": "url-test",
            "proxies": auto_candidates if auto_candidates else names or ["DIRECT"],
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
        },
        *proxy_groups,
    ]
    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "dns": {
            "enable": True,
            "listen": "127.0.0.1:1053",
            "enhanced-mode": "fake-ip",
            "nameserver": ["https://1.1.1.1/dns-query", "223.5.5.5"],
        },
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rule-providers": RULE_PROVIDERS,
        "rules": normalize_rules(rules),
    }
    return yaml.dump(doc, allow_unicode=True, sort_keys=False)


def re_country(code: str) -> bool:
    return len(code) == 2 and code.isalpha()
