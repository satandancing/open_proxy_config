"""Parse base64 lists, Clash YAML fragments, and proxy URIs."""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import yaml

_URI_SCHEMES = (
    "ss://",
    "ssr://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "http://",
)


def try_decode_base64_text(raw: bytes) -> str | None:
    text = raw.decode("utf-8", errors="ignore").strip()
    if not text:
        return None
    if any(s in text for s in _URI_SCHEMES) or text.startswith("proxies:"):
        return text
    pad = "=" * (-len(text) % 4)
    try:
        decoded = base64.b64decode(text + pad, validate=False)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return text


def split_lines(blob: str) -> list[str]:
    return [ln.strip() for ln in blob.replace("\r", "\n").split("\n") if ln.strip()]


def parse_clash_yaml(blob: str) -> list[dict[str, Any]]:
    try:
        doc = yaml.safe_load(blob)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict):
        return []
    proxies = doc.get("proxies")
    if not isinstance(proxies, list):
        return []
    return [p for p in proxies if isinstance(p, dict) and p.get("name") and p.get("type")]


def _b64decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + pad)
    except Exception:
        return base64.b64decode(data + pad)


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes"}


def _qs_first(qs: dict[str, list[str]], *keys: str) -> str:
    for key in keys:
        values = qs.get(key)
        if values and values[0] != "":
            return values[0]
    return ""


def _apply_transport(
    node: dict[str, Any],
    network: str,
    *,
    path: str = "",
    host: str = "",
    service_name: str = "",
) -> None:
    net = (network or "tcp").lower()
    if net in {"", "tcp", "none", "raw"}:
        node["network"] = "tcp"
        return
    node["network"] = net
    if net == "ws":
        opts: dict[str, Any] = {"path": path or "/"}
        if host:
            opts["headers"] = {"Host": host}
        node["ws-opts"] = opts
    elif net == "grpc":
        node["grpc-opts"] = {"grpc-service-name": service_name or path or host}
    elif net == "h2":
        opts = {"path": path or "/"}
        if host:
            opts["host"] = [host]
        node["h2-opts"] = opts
    elif net == "http":
        opts = {"path": [path or "/"]}
        if host:
            opts["headers"] = {"Host": [host]}
        node["http-opts"] = opts
    elif net == "xhttp":
        opts = {"path": path or "/"}
        if host:
            opts["host"] = host
        node["xhttp-opts"] = opts


def parse_ss_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("ss://"):
        return None
    try:
        rest = uri[5:]
        name = "ss-node"
        if "#" in rest:
            rest, frag = rest.split("#", 1)
            name = unquote(frag) or name
        plugin = ""
        if "?" in rest:
            rest, query = rest.split("?", 1)
            plugin = parse_qs(query).get("plugin", [""])[0]
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            if ":" in userinfo and not re.fullmatch(r"[A-Za-z0-9+/=]+", userinfo):
                method, password = userinfo.split(":", 1)
                method = unquote(method)
                password = unquote(password)
            else:
                decoded = _b64decode(userinfo).decode(errors="ignore")
                if ":" not in decoded:
                    if ":" in userinfo:
                        method, password = userinfo.split(":", 1)
                        method = unquote(method)
                        password = unquote(password)
                    else:
                        return None
                else:
                    method, password = decoded.split(":", 1)
        else:
            decoded = _b64decode(rest).decode(errors="ignore")
            if "@" not in decoded:
                return None
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
        if hostport.startswith("["):
            host, port_s = hostport[1:].split("]", 1)
            port_s = port_s.lstrip(":")
        else:
            host, port_s = hostport.rsplit(":", 1)
        port = int(re.sub(r"\D.*", "", port_s))
        node: dict[str, Any] = {
            "name": name,
            "type": "ss",
            "server": host,
            "port": port,
            "cipher": method,
            "password": password,
            "udp": True,
        }
        if plugin:
            _apply_ss_plugin(node, plugin)
        return node
    except Exception:
        return None


def _apply_ss_plugin(node: dict[str, Any], plugin: str) -> None:
    parts = [p for p in plugin.split(";") if p]
    if not parts:
        return
    kind = parts[0]
    opts: dict[str, str] = {}
    for item in parts[1:]:
        if "=" in item:
            key, value = item.split("=", 1)
            opts[key] = value
        else:
            opts[item] = "true"
    if kind in {"obfs-local", "simple-obfs", "obfs"}:
        node["plugin"] = "obfs"
        node["plugin-opts"] = {
            "mode": opts.get("obfs", "http"),
            "host": opts.get("obfs-host", ""),
        }
    elif kind in {"v2ray-plugin", "v2ray"}:
        node["plugin"] = "v2ray-plugin"
        node["plugin-opts"] = {
            "mode": opts.get("mode", "websocket"),
            "host": opts.get("host", ""),
            "path": opts.get("path", ""),
            "tls": "tls" in opts,
        }


def parse_ssr_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("ssr://"):
        return None
    try:
        decoded = _b64decode(uri[6:]).decode("utf-8", errors="ignore")
        main, _, query = decoded.partition("/?")
        parts = main.split(":")
        if len(parts) < 6:
            return None
        host, port_s, protocol, method, obfs, password_b64 = parts[:6]
        password = _b64decode(password_b64).decode("utf-8", errors="ignore")
        qs = parse_qs(query)
        remarks = ""
        if qs.get("remarks"):
            remarks = _b64decode(qs["remarks"][0]).decode("utf-8", errors="ignore")
        node: dict[str, Any] = {
            "name": remarks or "ssr",
            "type": "ssr",
            "server": host,
            "port": int(port_s),
            "cipher": method,
            "password": password,
            "protocol": protocol,
            "obfs": obfs,
            "udp": True,
        }
        if qs.get("obfsparam"):
            node["obfs-param"] = _b64decode(qs["obfsparam"][0]).decode("utf-8", errors="ignore")
        if qs.get("protoparam"):
            node["protocol-param"] = _b64decode(qs["protoparam"][0]).decode("utf-8", errors="ignore")
        return node
    except Exception:
        return None


def parse_vmess_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("vmess://"):
        return None
    payload = uri[8:]
    try:
        data = json.loads(_b64decode(payload).decode(errors="ignore"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    tls = str(data.get("tls", "")).lower() in ("tls", "true", "1")
    host = str(data.get("host") or "")
    path = str(data.get("path") or "")
    node: dict[str, Any] = {
        "name": data.get("ps") or data.get("remark") or "vmess",
        "type": "vmess",
        "server": data.get("add"),
        "port": int(data.get("port", 0) or 0),
        "uuid": data.get("id"),
        "alterId": int(data.get("aid", 0) or 0),
        "cipher": data.get("scy") or "auto",
        "tls": tls,
        "udp": True,
    }
    _apply_transport(
        node,
        str(data.get("net") or "tcp"),
        path=path,
        host=host,
        service_name=path or host,
    )
    sni = str(data.get("sni") or "")
    if not sni and tls:
        sni = host
    if sni:
        node["servername"] = sni
    if _truthy(str(data.get("skip-cert-verify", ""))):
        node["skip-cert-verify"] = True
    alpn = data.get("alpn")
    if isinstance(alpn, str) and alpn:
        node["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
    return node


def parse_vless_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("vless://"):
        return None
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None
    uuid = parsed.username
    host = parsed.hostname
    if not uuid or not host:
        return None
    port = parsed.port or 443
    qs = parse_qs(parsed.query)
    name = unquote(parsed.fragment) if parsed.fragment else "vless"
    security = _qs_first(qs, "security") or "none"
    node: dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": host,
        "port": port,
        "uuid": uuid,
        "udp": True,
        "tls": security in {"tls", "reality"},
        "network": "tcp",
    }
    flow = _qs_first(qs, "flow")
    if flow:
        node["flow"] = flow
    sni = _qs_first(qs, "sni", "peer")
    if sni:
        node["servername"] = sni
    fingerprint = _qs_first(qs, "fp", "client-fingerprint")
    if fingerprint:
        node["client-fingerprint"] = fingerprint
    if _truthy(_qs_first(qs, "allowInsecure", "insecure")):
        node["skip-cert-verify"] = True
    if security == "reality":
        node["reality-opts"] = {
            "public-key": _qs_first(qs, "pbk"),
            "short-id": _qs_first(qs, "sid"),
        }
    _apply_transport(
        node,
        _qs_first(qs, "type") or "tcp",
        path=unquote(_qs_first(qs, "path")),
        host=_qs_first(qs, "host"),
        service_name=_qs_first(qs, "serviceName", "service_name"),
    )
    return node


def parse_trojan_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("trojan://"):
        return None
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None
    password = unquote(parsed.username or "")
    if not parsed.hostname or not password:
        return None
    qs = parse_qs(parsed.query)
    name = unquote(parsed.fragment) if parsed.fragment else "trojan"
    node: dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": parsed.hostname,
        "port": parsed.port or 443,
        "password": password,
        "udp": True,
        "sni": _qs_first(qs, "sni", "peer") or parsed.hostname,
    }
    if _truthy(_qs_first(qs, "allowInsecure", "insecure")):
        node["skip-cert-verify"] = True
    _apply_transport(
        node,
        _qs_first(qs, "type") or "tcp",
        path=unquote(_qs_first(qs, "path")),
        host=_qs_first(qs, "host"),
        service_name=_qs_first(qs, "serviceName", "service_name"),
    )
    return node


def parse_hysteria2_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("hysteria2://") and not uri.startswith("hy2://"):
        return None
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None
    if not parsed.hostname:
        return None
    qs = parse_qs(parsed.query)
    password = unquote(parsed.username or "")
    if parsed.password:
        password = f"{password}:{unquote(parsed.password)}"
    name = unquote(parsed.fragment) if parsed.fragment else "hysteria2"
    node: dict[str, Any] = {
        "name": name,
        "type": "hysteria2",
        "server": parsed.hostname,
        "port": parsed.port or 443,
        "password": password,
        "sni": _qs_first(qs, "sni", "peer") or parsed.hostname,
    }
    if _truthy(_qs_first(qs, "insecure", "allowInsecure")):
        node["skip-cert-verify"] = True
    obfs = _qs_first(qs, "obfs")
    if obfs:
        node["obfs"] = obfs
        node["obfs-password"] = _qs_first(qs, "obfs-password", "obfsParam")
    return node


def parse_http_uri(uri: str) -> dict[str, Any] | None:
    if not uri.startswith("http://"):
        return None
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None
    if not parsed.hostname or not parsed.port:
        return None
    node: dict[str, Any] = {
        "name": unquote(parsed.fragment) if parsed.fragment else "http",
        "type": "http",
        "server": parsed.hostname,
        "port": parsed.port,
    }
    if parsed.username:
        node["username"] = unquote(parsed.username)
        node["password"] = unquote(parsed.password or "")
    return node


def parse_uri_line(line: str) -> dict[str, Any] | None:
    for prefix, parser in (
        ("ss://", parse_ss_uri),
        ("ssr://", parse_ssr_uri),
        ("vmess://", parse_vmess_uri),
        ("vless://", parse_vless_uri),
        ("trojan://", parse_trojan_uri),
        ("hysteria2://", parse_hysteria2_uri),
        ("hy2://", parse_hysteria2_uri),
        ("http://", parse_http_uri),
    ):
        if line.startswith(prefix):
            return parser(line)
    return None


def parse_subscription_blob(raw: bytes) -> list[dict[str, Any]]:
    text = try_decode_base64_text(raw)
    if not text:
        return []
    proxies: list[dict[str, Any]] = []
    if "proxies:" in text or text.lstrip().startswith("{"):
        proxies.extend(parse_clash_yaml(text))
    for line in split_lines(text):
        if line.startswith("#"):
            continue
        if line.startswith("proxies:"):
            continue
        node = parse_uri_line(line)
        if node:
            proxies.append(node)
    return proxies


def _transport_identity(proxy: dict[str, Any]) -> str:
    for key in ("ws-opts", "grpc-opts", "h2-opts", "http-opts", "xhttp-opts"):
        opts = proxy.get(key)
        if isinstance(opts, dict):
            return json.dumps(opts, sort_keys=True, ensure_ascii=False)
    return str(proxy.get("network", ""))


def proxy_fingerprint(proxy: dict[str, Any]) -> str:
    parts = [
        str(proxy.get("type", "")),
        str(proxy.get("server", "")),
        str(proxy.get("port", "")),
        str(proxy.get("uuid", "")),
        str(proxy.get("password", "")),
        str(proxy.get("cipher", "")),
        str(proxy.get("network", "")),
        _transport_identity(proxy),
        str(proxy.get("sni") or proxy.get("servername") or ""),
    ]
    return "|".join(parts).lower()
