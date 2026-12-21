"""VPN Gate CSV API -> Mihomo openvpn proxies."""

from __future__ import annotations

import base64
import csv
import io
import re
from typing import Any

from open_proxy_config.safety.http_client import SafeHttpClient
from open_proxy_config.sources.base import Source, SourceResult
from open_proxy_config.util.naming import make_unique_names

_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")


def _extract_block(content: str, key: str) -> str | None:
    pattern = rf"<{key}>\s*(.*?)\s*</{key}>"
    m = re.search(pattern, content, re.DOTALL | re.IGNORECASE)
    return m.group(1).strip() if m else None


def _ovpn_directive(ovpn: str, key: str) -> str | None:
    m = re.search(rf"^{re.escape(key)}\s+(\S+)", ovpn, re.MULTILINE | re.IGNORECASE)
    return m.group(1) if m else None


def _pem(value: str) -> str:
    return value if value.endswith("\n") else value + "\n"


def parse_openvpn_config(ovpn: str) -> dict[str, Any] | None:
    remote_m = re.search(r"^remote\s+(\S+)\s+(\d+)", ovpn, re.MULTILINE)
    if not remote_m:
        return None
    server, port_s = remote_m.group(1), remote_m.group(2)
    proto_m = re.search(r"^proto\s+(tcp|udp)", ovpn, re.MULTILINE | re.IGNORECASE)
    proto = proto_m.group(1).lower() if proto_m else "udp"
    ca = _extract_block(ovpn, "ca")
    if not ca:
        return None
    cert = _extract_block(ovpn, "cert")
    key = _extract_block(ovpn, "key")
    tls_auth = _extract_block(ovpn, "tls-auth")
    tls_crypt = _extract_block(ovpn, "tls-crypt")
    node: dict[str, Any] = {
        "type": "openvpn",
        "server": server,
        "port": int(port_s),
        "proto": proto,
        "udp": proto == "udp",
        "ca": _pem(ca),
        "username": "vpn",
        "password": "vpn",
        "ping": 3,
        "ping-restart": 30,
        "handshake-timeout": 30,
        "remote-dns-resolve": True,
        "dns": ["1.1.1.1", "8.8.8.8"],
    }
    cipher = _ovpn_directive(ovpn, "cipher")
    if cipher:
        node["cipher"] = cipher.upper()
    data_ciphers = _ovpn_directive(ovpn, "data-ciphers")
    if data_ciphers:
        node["data-ciphers"] = [item.strip() for item in data_ciphers.split(":") if item.strip()]
    auth = _ovpn_directive(ovpn, "auth")
    if auth:
        node["auth"] = auth.upper()
    comp = re.search(r"^comp-lzo(?:[ \t]+(\S+))?[ \t]*$", ovpn, re.MULTILINE | re.IGNORECASE)
    if comp:
        node["comp-lzo"] = (comp.group(1) or "adaptive").lower()
    if cert and key:
        node["cert"] = _pem(cert)
        node["key"] = _pem(key)
    if tls_crypt:
        node["tls-crypt"] = _pem(tls_crypt)
    elif tls_auth:
        node["tls-auth"] = _pem(tls_auth)
        kd = re.search(r"^key-direction\s+(\d+)", ovpn, re.MULTILINE)
        if kd:
            node["key-direction"] = kd.group(1)
    return node


def _country_short(row: list[str]) -> str | None:
    if len(row) > 6 and _COUNTRY_RE.fullmatch(row[6].strip()):
        return row[6].strip().upper()
    return None


def _openvpn_blob(row: list[str]) -> str:
    if not row:
        return ""
    last = row[-1].strip()
    if last:
        return last
    if len(row) > 14:
        return row[14].strip()
    return ""


def _score(row: list[str]) -> tuple[int, int]:
    def _as_int(index: int) -> int:
        if len(row) <= index:
            return 0
        try:
            return int(row[index])
        except ValueError:
            return 0

    return _as_int(2), _as_int(4)


class VPNGateSource(Source):
    source_id = "vpngate"

    def __init__(
        self,
        client: SafeHttpClient,
        api_url: str,
        max_nodes: int = 50,
        emit_ovpn_dir: bool = True,
    ) -> None:
        self.client = client
        self.api_url = api_url
        self.max_nodes = max_nodes
        self.emit_ovpn_dir = emit_ovpn_dir

    def fetch(self) -> SourceResult:
        result = SourceResult(source_id=self.source_id)
        try:
            raw = self.client.get(self.api_url)
        except Exception as e:
            result.errors.append(f"fetch failed: {e}")
            return result
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if lines and lines[0].startswith("*"):
            lines = lines[1:]
        reader = csv.reader(io.StringIO("\n".join(lines)))
        candidates: list[tuple[tuple[int, int], dict[str, Any], str, str]] = []
        for row in reader:
            if not row or row[0].startswith("#") or row[0] == "HostName":
                continue
            if len(row) < 15:
                continue
            openvpn_b64 = _openvpn_blob(row)
            if not openvpn_b64:
                continue
            try:
                ovpn = base64.b64decode(openvpn_b64).decode("utf-8", errors="replace")
            except Exception:
                continue
            parsed = parse_openvpn_config(ovpn)
            if not parsed:
                continue
            country = _country_short(row)
            hostname = row[0]
            parsed["name"] = f"{country}-{hostname}" if country else hostname
            parsed["country"] = country
            candidates.append((_score(row), parsed, hostname, ovpn))
        candidates.sort(key=lambda item: item[0], reverse=True)
        chosen = candidates[: self.max_nodes]
        proxies = [item[1] for item in chosen]
        ovpn_files: dict[str, str] = {}
        if self.emit_ovpn_dir:
            for _, _, hostname, ovpn in chosen:
                safe_host = re.sub(r"[^\w.-]+", "_", hostname)[:40]
                ovpn_files[f"{safe_host}.ovpn"] = ovpn
        result.proxies = make_unique_names(proxies, prefix="VG")
        if ovpn_files:
            result.extras["ovpn_files"] = ovpn_files
        return result
