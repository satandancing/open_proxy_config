import base64
import json

from open_proxy_config.parsers.subscription import (
    parse_hysteria2_uri,
    parse_ss_uri,
    parse_ssr_uri,
    parse_subscription_blob,
    parse_trojan_uri,
    parse_vless_uri,
    parse_vmess_uri,
    proxy_fingerprint,
)


def test_vmess_ws_tls_fields() -> None:
    payload = {
        "v": "2",
        "ps": "ws-node",
        "add": "cdn.example.com",
        "port": "443",
        "id": "11111111-1111-1111-1111-111111111111",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws",
        "tls": "tls",
        "sni": "cdn.example.com",
    }
    uri = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    node = parse_vmess_uri(uri)
    assert node is not None
    assert node["network"] == "ws"
    assert node["tls"] is True
    assert node["servername"] == "cdn.example.com"
    assert node["ws-opts"]["path"] == "/ws"
    assert node["ws-opts"]["headers"]["Host"] == "cdn.example.com"


def test_trojan_ws_and_skip_verify() -> None:
    uri = "trojan://secret@example.com:443?sni=sni.example.com&allowInsecure=1&type=ws&path=%2Ftrojan&host=cdn.example.com#t1"
    node = parse_trojan_uri(uri)
    assert node is not None
    assert node["sni"] == "sni.example.com"
    assert node["skip-cert-verify"] is True
    assert node["network"] == "ws"
    assert node["ws-opts"]["path"] == "/trojan"
    assert node["ws-opts"]["headers"]["Host"] == "cdn.example.com"


def test_vless_reality_fields() -> None:
    uri = (
        "vless://11111111-1111-1111-1111-111111111111@example.com:443"
        "?security=reality&sni=www.example.com&fp=chrome&pbk=public&sid=abcd"
        "&type=tcp&flow=xtls-rprx-vision#v1"
    )
    node = parse_vless_uri(uri)
    assert node is not None
    assert node["tls"] is True
    assert node["servername"] == "www.example.com"
    assert node["client-fingerprint"] == "chrome"
    assert node["flow"] == "xtls-rprx-vision"
    assert node["reality-opts"]["public-key"] == "public"
    assert node["reality-opts"]["short-id"] == "abcd"


def test_hysteria2_sni_and_obfs() -> None:
    uri = "hysteria2://pass@example.com:443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=ob#h1"
    node = parse_hysteria2_uri(uri)
    assert node is not None
    assert node["sni"] == "hy.example.com"
    assert node["skip-cert-verify"] is True
    assert node["obfs"] == "salamander"
    assert node["obfs-password"] == "ob"


def test_ss_plugin_and_ssr() -> None:
    ss = parse_ss_uri(
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#ss1"
    )
    assert ss is not None
    assert ss["plugin"] == "obfs"
    assert ss["plugin-opts"]["mode"] == "http"
    assert ss["plugin-opts"]["host"] == "cdn.example.com"

    raw = "example.com:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:" + base64.b64encode(b"secret").decode()
    ssr = parse_ssr_uri("ssr://" + base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=") + "#ssr1")
    assert ssr is not None
    assert ssr["type"] == "ssr"
    assert ssr["server"] == "example.com"
    assert ssr["password"] == "secret"
    assert ssr["protocol"] == "auth_aes128_md5"
    assert ssr["obfs"] == "tls1.2_ticket_auth"


def test_fingerprint_distinguishes_ws_path() -> None:
    a = {
        "type": "vmess",
        "server": "a",
        "port": 443,
        "uuid": "u",
        "network": "ws",
        "ws-opts": {"path": "/a"},
    }
    b = dict(a)
    b["ws-opts"] = {"path": "/b"}
    assert proxy_fingerprint(a) != proxy_fingerprint(b)


def test_subscription_keeps_vmess_transport() -> None:
    payload = {
        "ps": "n",
        "add": "1.2.3.4",
        "port": "443",
        "id": "abcd",
        "aid": "0",
        "net": "ws",
        "path": "/path",
        "host": "h.example",
        "tls": "",
    }
    line = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    nodes = parse_subscription_blob(line.encode())
    assert nodes[0]["ws-opts"]["path"] == "/path"
