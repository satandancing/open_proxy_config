"""Main build orchestration."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from open_proxy_config.output.merge import build_mihomo_config, build_provider_yaml
from open_proxy_config.safety.http_client import HttpSettings, SafeHttpClient
from open_proxy_config.sources.aggregator import AggregatorSource
from open_proxy_config.sources.vpngate import VPNGateSource
from open_proxy_config.sources.warp import WarpSource
from open_proxy_config.util.dedupe import dedupe_proxies
from open_proxy_config.util.metrics import count_by_type
from open_proxy_config.util.untested import apply_untested_name_suffix, remap_name_lists
from open_proxy_config.validation.l1_syntax import filter_valid_proxies
from open_proxy_config.validation.mihomo_runner import (
    ensure_mihomo,
    l3_test_proxies,
    mihomo_config_test,
)


@dataclass
class BuildReport:
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    l1_dropped: int = 0
    l3_stats: dict[str, Any] = field(default_factory=dict)
    output_written: bool = False
    kept_previous: bool = False
    errors: list[str] = field(default_factory=list)


def public_proxies(
    proxies: list[dict[str, Any]],
    *,
    include_warp: bool = False,
) -> list[dict[str, Any]]:
    if include_warp:
        return list(proxies)
    return [p for p in proxies if p.get("type") != "wireguard" and "private-key" not in p]


def _names_for_source(proxies: list[dict[str, Any]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {"vpngate": [], "warp": [], "aggregator": []}
    for proxy in proxies:
        name = str(proxy.get("name", ""))
        typ = proxy.get("type")
        if typ == "openvpn" or name.startswith("VG-") or "-VG-" in name:
            grouped["vpngate"].append(name)
        elif typ == "wireguard" or "WARP" in name:
            grouped["warp"].append(name)
        else:
            grouped["aggregator"].append(name)
    return {key: value for key, value in grouped.items() if value}


def _load_previous_proxies(state_file: Path, out_dir: Path) -> list[dict[str, Any]] | None:
    if state_file.is_file():
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
            proxies = data.get("proxies")
            if isinstance(proxies, list) and proxies:
                return public_proxies(proxies, include_warp=False)
        except (json.JSONDecodeError, OSError):
            pass
    provider = out_dir / "provider.yaml"
    if provider.is_file():
        try:
            data = yaml.safe_load(provider.read_text(encoding="utf-8")) or {}
            proxies = data.get("proxies")
            if isinstance(proxies, list) and proxies:
                return public_proxies(proxies, include_warp=False)
        except (yaml.YAMLError, OSError):
            return None
    return None


def _save_state(state_file: Path, proxies: list[dict[str, Any]], report: BuildReport) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "proxies": public_proxies(proxies, include_warp=False),
        "report": {
            "sources": report.sources,
            "l3_stats": report.l3_stats,
        },
    }
    state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_outputs(
    out_dir: Path,
    proxies: list[dict[str, Any]],
    *,
    by_source: dict[str, list[str]],
    rules: list[str],
    untested_names: list[str],
    local_proxies: list[dict[str, Any]] | None = None,
) -> str:
    mihomo_yaml = build_mihomo_config(
        proxies,
        by_source=by_source,
        rules=rules,
        openvpn_untested_names=untested_names,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "mihomo.yaml").write_text(mihomo_yaml, encoding="utf-8")
    (out_dir / "provider.yaml").write_text(build_provider_yaml(proxies), encoding="utf-8")
    if local_proxies:
        local_names = {
            src: [n for n in names if n in {p["name"] for p in local_proxies}]
            for src, names in by_source.items()
        }
        local_yaml = build_mihomo_config(
            local_proxies,
            by_source=local_names,
            rules=rules,
            openvpn_untested_names=[n for n in untested_names if n in {p["name"] for p in local_proxies}],
        )
        (out_dir / "mihomo.local.yaml").write_text(local_yaml, encoding="utf-8")
    return mihomo_yaml


def run_build(config: dict[str, Any]) -> BuildReport:
    report = BuildReport()
    out_dir = Path(config.get("output_dir", "./dist"))
    state_file = Path(config.get("previous_state_file", out_dir / ".state.json"))
    http_cfg = config.get("http", {})
    client = SafeHttpClient(
        HttpSettings(
            timeout_seconds=float(http_cfg.get("timeout_seconds", 30)),
            max_body_bytes=int(http_cfg.get("max_body_bytes", 10 * 1024 * 1024)),
            rate_limit_per_host_per_minute=int(
                http_cfg.get("rate_limit_per_host_per_minute", 30)
            ),
        )
    )
    sources_cfg = config.get("sources", {})
    all_by_source: dict[str, list[dict[str, Any]]] = {}
    by_source_names: dict[str, list[str]] = {}

    if sources_cfg.get("vpngate", {}).get("enabled", True):
        vg = sources_cfg.get("vpngate", {})
        src = VPNGateSource(
            client,
            api_url=vg.get("api_url", "https://www.vpngate.net/api/iphone/"),
            max_nodes=int(vg.get("max_nodes", 50)),
            emit_ovpn_dir=bool(vg.get("emit_ovpn_dir", True)),
        )
        res = src.fetch()
        report.sources["vpngate"] = {
            "fetched": len(res.proxies),
            "count": len(res.proxies),
            "parsed_by_type": count_by_type(res.proxies),
            "errors": res.errors,
        }
        if res.extras.get("ovpn_files"):
            ovpn_dir = out_dir / "ovpn"
            ovpn_dir.mkdir(parents=True, exist_ok=True)
            for name, content in res.extras["ovpn_files"].items():
                (ovpn_dir / name).write_text(content, encoding="utf-8")
        all_by_source["vpngate"] = res.proxies

    warp_cfg = sources_cfg.get("warp", {})
    include_warp_public = bool(warp_cfg.get("include_in_public_subscription", False))
    if warp_cfg.get("enabled", True):
        src = WarpSource(
            output_dir=str(out_dir),
            register_if_missing=bool(warp_cfg.get("register_if_missing", True)),
            endpoint_host=warp_cfg.get("endpoint_host", "162.159.123.1"),
            endpoint_port=int(warp_cfg.get("endpoint_port", 2408)),
            client_ipv4=warp_cfg.get("client_ipv4", "172.16.0.2"),
            alternate_endpoints=list(warp_cfg.get("alternate_endpoints") or []),
        )
        res = src.fetch()
        report.sources["warp"] = {
            "fetched": len(res.proxies),
            "count": len(res.proxies),
            "parsed_by_type": count_by_type(res.proxies),
            "errors": res.errors,
            "published": include_warp_public,
        }
        all_by_source["warp"] = res.proxies

    if sources_cfg.get("aggregator", {}).get("enabled", True):
        a = sources_cfg.get("aggregator", {})
        src = AggregatorSource(
            client,
            urls=list(a.get("urls", [])),
            max_nodes_per_url=int(a.get("max_nodes_per_url", 200)),
        )
        res = src.fetch()
        report.sources["aggregator"] = {
            "fetched": len(res.proxies),
            "count": len(res.proxies),
            "parsed_by_type": count_by_type(res.proxies),
            "errors": res.errors,
        }
        all_by_source["aggregator"] = res.proxies

    merged: list[dict[str, Any]] = []
    for src_id, proxies in all_by_source.items():
        good, _ = filter_valid_proxies(proxies)
        report.l1_dropped += len(proxies) - len(good)
        report.sources[src_id]["l1_passed"] = len(good)
        report.sources[src_id]["l1_passed_by_type"] = count_by_type(good)
        merged.extend(good)
        by_source_names[src_id] = [p["name"] for p in good]

    merged = dedupe_proxies(merged)

    val_cfg = config.get("validation", {})
    openvpn_untested_final: list[str] = []
    if val_cfg.get("enabled", True) and merged:
        cache = out_dir / ".mihomo-cache"
        merged, l3_stats = l3_test_proxies(
            merged,
            mihomo_version=str(val_cfg.get("mihomo_version", "v1.19.32")),
            cache_dir=str(cache),
            test_url=str(val_cfg.get("test_url", "https://www.gstatic.com/generate_204")),
            concurrency=int(val_cfg.get("concurrency", 8)),
            timeout_seconds=int(val_cfg.get("test_timeout_seconds", 25)),
            skip_openvpn=bool(val_cfg.get("skip_openvpn_l3", True)),
            openvpn_l3_max=int(val_cfg.get("openvpn_l3_max", 0)),
        )
        report.l3_stats = l3_stats
        untested_raw = set(l3_stats.get("untested_l3_names") or [])
        if untested_raw:
            renamed = apply_untested_name_suffix(merged, untested_raw)
            remap_name_lists(by_source_names, renamed)
            openvpn_untested_final = [
                p["name"] for p in merged if p.get("type") == "openvpn" and p["name"].endswith(" [未测速]")
            ]
            report.l3_stats["openvpn_untested_marked"] = len(openvpn_untested_final)
        names_set = {p["name"] for p in merged}
        for src_id in list(by_source_names.keys()):
            by_source_names[src_id] = [n for n in by_source_names[src_id] if n in names_set]
            l3_tested = [
                p
                for p in merged
                if p["name"] in set(by_source_names[src_id])
                and p["name"] not in set(openvpn_untested_final)
            ]
            report.sources[src_id]["passed_l3"] = len(l3_tested)
            report.sources[src_id]["l3_untested"] = len(
                [n for n in by_source_names[src_id] if n in openvpn_untested_final]
            )
            report.sources[src_id]["l3_passed_by_type"] = count_by_type(l3_tested)

    local_merged = list(merged)
    public_merged = public_proxies(merged, include_warp=include_warp_public)
    previous = _load_previous_proxies(state_file, out_dir)
    if not public_merged:
        if previous:
            public_merged = previous
            report.kept_previous = True
            report.errors.append("no nodes passed; kept previous snapshot")
            by_source_names = _names_for_source(public_merged)
            openvpn_untested_final = [
                p["name"]
                for p in public_merged
                if p.get("type") == "openvpn" and str(p.get("name", "")).endswith(" [未测速]")
            ]
        elif not local_merged:
            report.errors.append("no nodes available and no previous snapshot")
            return report

    merge_rules = list(config.get("merge", {}).get("rules", []))
    public_by_source = {
        src: [n for n in names if n in {p["name"] for p in public_merged}]
        for src, names in by_source_names.items()
    }
    if report.kept_previous:
        public_by_source = _names_for_source(public_merged)

    mihomo_yaml = ""
    if public_merged:
        mihomo_yaml = _write_outputs(
            out_dir,
            public_merged,
            by_source=public_by_source,
            rules=merge_rules,
            untested_names=openvpn_untested_final,
            local_proxies=local_merged if local_merged and local_merged != public_merged else None,
        )
        _save_state(state_file, public_merged, report)
        report.output_written = True
    elif local_merged:
        # Only secret WARP nodes are available. Keep them local and do not publish them.
        _write_outputs(
            out_dir,
            [],
            by_source={},
            rules=merge_rules,
            untested_names=[],
            local_proxies=local_merged,
        )
        report.errors.append("public subscription has no publishable nodes; WARP kept in mihomo.local.yaml")
        report.output_written = False

    if val_cfg.get("enabled", True) and mihomo_yaml:
        try:
            bin_path = ensure_mihomo(
                str(val_cfg.get("mihomo_version", "v1.19.32")), out_dir / ".mihomo-cache"
            )
            import tempfile

            with tempfile.TemporaryDirectory() as td:
                cfg = Path(td) / "mihomo.yaml"
                cfg.write_text(mihomo_yaml, encoding="utf-8")
                ok, log = mihomo_config_test(bin_path, cfg)
                report.l3_stats["full_config_test"] = ok
                if not ok:
                    report.errors.append(f"full config test failed: {log[:500]}")
                    report.output_written = False
                    if previous:
                        _write_outputs(
                            out_dir,
                            previous,
                            by_source=_names_for_source(previous),
                            rules=merge_rules,
                            untested_names=[
                                p["name"]
                                for p in previous
                                if p.get("type") == "openvpn"
                                and str(p.get("name", "")).endswith(" [未测速]")
                            ],
                        )
                        report.kept_previous = True
        except Exception as e:
            report.errors.append(f"mihomo test: {e}")
            report.output_written = False

    return report
