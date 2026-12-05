from __future__ import annotations

import base64
import concurrent.futures
import html
import json
import os
import random
import re
import socket
import subprocess
import tempfile
import time
import threading
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit, quote, urlencode

import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "sources" / "sources.json"
OUTPUT_PATH = ROOT / "output" / "ZERYNX-CONFIG.txt"
STATUS_PATH = ROOT / "output" / "status.json"
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "ZERYNX-Config-Pool/1.0"})
FLAGS = [
    ("🇩🇪", 4), ("🇦🇹", 1), ("🇳🇱", 1), ("🇫🇷", 1), ("🇨🇭", 1),
    ("🇸🇪", 1), ("🇳🇴", 1), ("🇫🇮", 1), ("🇬🇧", 1), ("🇺🇸", 1),
    ("🇨🇦", 1), ("🇯🇵", 1), ("🇸🇬", 1), ("🇰🇷", 1), ("🇵🇱", 1),
    ("🇮🇹", 1), ("🇪🇸", 1), ("🇨🇿", 1), ("🇧🇪", 1), ("🇨🇱", 1),
]
URI_RE = re.compile(r"(?i)(?:vless|vmess|trojan|ss|hysteria|hysteria2|hy2|tuic|anytls|shadowtls|snell|socks|socks4|socks5|http|https|ssh)://[^\s\"<>]+")

APP_PROTOCOLS = {
    # Conservative share-link intersection for each app's documented importer.
    "NPV-TUNNEL": {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "socks", "socks4", "socks5", "http", "https", "ssh"},
    "V2BOX": {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "socks", "socks4", "socks5", "ssh"},
    "V2RAYNG": {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "hysteria", "tuic", "socks", "socks4", "socks5", "http", "https"},
}


def load_settings():
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return data["sources"], data.get("settings", {})



def extract_configurations(content, depth=0):
    """Extract share links from plain text, Base64, Clash YAML and sing-box JSON."""
    if depth > 3 or not content:
        return []
    value = html.unescape(str(content)).lstrip("\ufeff")
    # Fast path for plain subscription lines; skip the relatively expensive
    # YAML parser for feeds that already contain share URIs.
    direct = re.findall(
        r"(?im)^\s*((?:vless|vmess|trojan|ss|hysteria|hysteria2|hy2|tuic|anytls|shadowtls|snell|socks|socks4|socks5|http|https|ssh)://[^\s\"<>]+)",
        value,
    )
    if direct:
        return list(dict.fromkeys(clean_uri(item) for item in direct))
    # Parse structured formats before scanning URLs: Clash YAML contains
    # ordinary health-check URLs that must not be mistaken for proxy nodes.
    try:
        parsed = yaml.safe_load(value)
    except Exception:
        parsed = None
    if isinstance(parsed, dict):
        result = []
        proxies = parsed.get("proxies") or []
        if isinstance(proxies, list):
            for proxy in proxies:
                uri = clash_proxy_to_uri(proxy)
                if uri:
                    result.append(uri)
        for outbound in parsed.get("outbounds") or []:
            uri = singbox_outbound_to_uri(outbound)
            if uri:
                result.append(uri)
        if result:
            return list(dict.fromkeys(result))
    found = [clean_uri(item) for item in URI_RE.findall(value)]
    if found:
        return list(dict.fromkeys(found))
    # Hiddify-style subscriptions may prepend #profile metadata before a
    # Base64 payload. Strip comment lines before trying the decoder.
    payload_lines = [
        line.strip() for line in value.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    compact = "".join(payload_lines) if payload_lines else re.sub(r"\s+", "", value)
    if len(compact) >= 16 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        try:
            decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_", validate=False)
            decoded_text = decoded.decode("utf-8-sig", errors="ignore")
            if decoded_text and decoded_text != value:
                return extract_configurations(decoded_text, depth + 1)
        except Exception:
            pass
    return []


def clash_proxy_to_uri(proxy):
    if not isinstance(proxy, dict):
        return None
    kind = str(proxy.get("type") or "").lower()
    host, port = proxy.get("server"), proxy.get("port")
    name = quote(str(proxy.get("name") or "proxy"))
    if not host or not port:
        return None
    q = {}
    def add(key, val):
        if val is not None and val != "":
            q[key] = val
    tls = bool(proxy.get("tls"))
    sni = proxy.get("servername") or proxy.get("sni")
    network = str(proxy.get("network") or "tcp").lower()
    if kind == "vmess":
        data = {"v":"2","ps":str(proxy.get("name") or "proxy"),"add":host,"port":str(port),
                "id":proxy.get("uuid") or proxy.get("id") or "",
                "aid":str(proxy.get("alterId",0)),"scy":proxy.get("cipher") or "auto",
                "net":network,"type":"none","host":"","path":"","tls":"tls" if tls else "",
                "sni":sni or ""}
        ws = proxy.get("ws-opts") or {}
        data["path"] = ws.get("path") or ""
        data["host"] = (ws.get("headers") or {}).get("Host") or ""
        if not data["id"]:
            return None
        payload = base64.urlsafe_b64encode(json.dumps(data,separators=(",",":")).encode()).decode().rstrip("=")
        return "vmess://" + payload
    if kind == "vless":
        user = proxy.get("uuid") or proxy.get("id")
        if not user:
            return None
        add("encryption","none")
        add("type",network)
        add("security","reality" if proxy.get("reality-opts") else ("tls" if tls else ""))
        add("sni",sni)
        add("fp",proxy.get("client-fingerprint"))
        add("flow",proxy.get("flow"))
        reality = proxy.get("reality-opts") or {}
        add("pbk",reality.get("public-key"))
        add("sid",reality.get("short-id"))
        ws = proxy.get("ws-opts") or {}
        add("path",ws.get("path"))
        add("host",(ws.get("headers") or {}).get("Host"))
        grpc = proxy.get("grpc-opts") or {}
        add("serviceName",grpc.get("grpc-service-name"))
        return "vless://" + quote(str(user),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind == "trojan":
        password = proxy.get("password")
        if not password:
            return None
        add("security","tls")
        add("sni",sni)
        add("type",network)
        add("fp",proxy.get("client-fingerprint"))
        ws = proxy.get("ws-opts") or {}
        add("path",ws.get("path"))
        add("host",(ws.get("headers") or {}).get("Host"))
        return "trojan://" + quote(str(password),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind in ("ss","shadowsocks"):
        method,password = proxy.get("cipher"),proxy.get("password")
        if not method or password is None:
            return None
        auth = base64.urlsafe_b64encode((str(method)+":"+str(password)).encode()).decode().rstrip("=")
        return "ss://" + auth + "@" + str(host) + ":" + str(port) + "#" + name
    if kind in ("hysteria2","hy2"):
        password = proxy.get("password") or proxy.get("auth")
        if not password:
            return None
        add("sni",sni)
        obfs = proxy.get("obfs") or {}
        if isinstance(obfs,dict):
            add("obfs",obfs.get("type"))
            add("obfs-password",obfs.get("password"))
        return "hysteria2://" + quote(str(password),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind == "tuic":
        user,password = proxy.get("uuid"),proxy.get("password")
        if not user or password is None:
            return None
        add("sni",sni)
        add("congestion_control",proxy.get("congestion-controller") or "bbr")
        add("udp_relay_mode",proxy.get("udp-relay-mode") or "native")
        return "tuic://" + quote(str(user),safe="") + ":" + quote(str(password),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind in ("socks5","socks","http"):
        scheme = "socks5" if kind in ("socks5","socks") else ("https" if tls else "http")
        user,password = proxy.get("username") or "",proxy.get("password") or ""
        auth = quote(str(user),safe="") + (":" + quote(str(password),safe="") if password else "") + "@" if user else ""
        return scheme + "://" + auth + str(host) + ":" + str(port) + "#" + name
    if kind == "hysteria":
        auth = proxy.get("auth") or proxy.get("auth-str") or ""
        add("sni",sni)
        add("obfs",proxy.get("obfs"))
        return "hysteria://" + quote(str(auth),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind == "anytls":
        password = proxy.get("password")
        if password:
            add("sni",sni)
            return "anytls://" + quote(str(password),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind == "shadowtls":
        password = proxy.get("password")
        if password:
            add("version",proxy.get("version") or 3)
            add("sni",sni)
            return "shadowtls://" + quote(str(password),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind == "snell":
        psk = proxy.get("psk") or proxy.get("password")
        if psk:
            add("version",proxy.get("version") or 3)
            return "snell://" + quote(str(psk),safe="") + "@" + str(host) + ":" + str(port) + "?" + urlencode(q,doseq=True) + "#" + name
    if kind == "ssh":
        user,password = proxy.get("username") or proxy.get("user") or "root",proxy.get("password") or ""
        auth = quote(str(user),safe="") + (":" + quote(str(password),safe="") if password else "")
        return "ssh://" + auth + "@" + str(host) + ":" + str(port) + "#" + name
    return None


def singbox_outbound_to_uri(outbound):
    if not isinstance(outbound,dict):
        return None
    kind = str(outbound.get("type") or "").lower()
    host,port = outbound.get("server"),outbound.get("server_port")
    if not host or not port:
        return None
    name = quote(str(outbound.get("tag") or "proxy"))
    tls = outbound.get("tls") or {}
    if kind == "vmess":
        data = {"v":"2","ps":str(outbound.get("tag") or "proxy"),"add":host,"port":str(port),
                "id":outbound.get("uuid") or "","aid":str(outbound.get("alter_id",0)),
                "scy":outbound.get("security") or "auto","net":(outbound.get("transport") or {}).get("type","tcp"),
                "tls":"tls" if tls.get("enabled") else "","sni":tls.get("server_name") or ""}
        payload = base64.urlsafe_b64encode(json.dumps(data,separators=(",",":")).encode()).decode().rstrip("=")
        return "vmess://" + payload
    user = outbound.get("uuid") or ""
    password = outbound.get("password") or outbound.get("auth_str") or ""
    q = {}
    if kind == "vless":
        q["encryption"]="none"
        if outbound.get("flow"): q["flow"]=outbound["flow"]
        if tls.get("enabled"):
            q["security"]="reality" if (tls.get("reality") or {}).get("enabled") else "tls"
            if tls.get("server_name"): q["sni"]=tls["server_name"]
        reality=tls.get("reality") or {}
        if reality.get("public_key"): q["pbk"]=reality["public_key"]
        if reality.get("short_id"): q["sid"]=reality["short_id"]
        scheme,auth="vless",user
    elif kind == "trojan":
        q["security"]="tls"
        if tls.get("server_name"): q["sni"]=tls["server_name"]
        scheme,auth="trojan",password
    elif kind == "hysteria2":
        scheme,auth="hysteria2",password
    elif kind == "anytls":
        scheme,auth="anytls",password
    elif kind == "shadowtls":
        q["version"]=outbound.get("version",3)
        scheme,auth="shadowtls",password
    elif kind == "hysteria":
        scheme,auth="hysteria",outbound.get("auth_str") or password
    elif kind == "snell":
        q["version"]=outbound.get("version",3)
        scheme,auth="snell",outbound.get("psk") or ""
    elif kind == "ssh":
        scheme="ssh"
        username=outbound.get("user") or "root"
        password=outbound.get("password") or ""
        auth=quote(str(username),safe="")+(":"+quote(str(password),safe="") if password else "")
    elif kind == "tuic":
        q["congestion_control"]=outbound.get("congestion_control","bbr")
        q["udp_relay_mode"]=outbound.get("udp_relay_mode","native")
        scheme="tuic"
        auth=quote(str(user),safe="")+":"+quote(str(password),safe="")
    elif kind == "shadowsocks":
        method=outbound.get("method")
        if not method or not password: return None
        auth=base64.urlsafe_b64encode((str(method)+":"+str(password)).encode()).decode().rstrip("=")
        return "ss://"+auth+"@"+str(host)+":"+str(port)+"#"+name
    elif kind in ("socks","http"):
        username=outbound.get("username") or ""
        pwd=outbound.get("password") or ""
        auth=quote(str(username),safe="")+(":"+quote(str(pwd),safe="") if pwd else "")+"@" if username else ""
        scheme="socks5" if kind=="socks" else ("https" if tls.get("enabled") else "http")
        return scheme+"://"+auth+str(host)+":"+str(port)+"#"+name
    else:
        return None
    if not auth: return None
    transport=outbound.get("transport") or {}
    if transport.get("type"): q["type"]=transport["type"]
    if transport.get("type")=="ws":
        q["path"]=transport.get("path") or "/"
        ws_host=(transport.get("headers") or {}).get("Host")
        if ws_host: q["host"]=ws_host
    if transport.get("type")=="grpc" and transport.get("service_name"):
        q["serviceName"]=transport["service_name"]
    separator = "@" if scheme != "ssh" else "@"
    return scheme+"://"+auth+separator+str(host)+":"+str(port)+("?"+urlencode(q,doseq=True) if q else "")+"#"+name


def fetch_source(source, settings):
    url = source["url"]
    last_error = "unknown error"
    for attempt in range(int(settings.get("retries", 0)) + 1):
        try:
            response = requests.get(
                url,
                headers={"User-Agent": "ZERYNX-Config-Pool/1.0"},
                timeout=(4, int(settings.get("timeout_seconds", 10))),
                allow_redirects=True,
                stream=True,
            )
            response.raise_for_status()
            limit = int(settings.get("max_response_bytes", 12_000_000))
            announced = int(response.headers.get("Content-Length", "0") or 0)
            if announced > limit:
                raise ValueError("source exceeds configured size limit")
            raw = response.raw.read(limit + 1, decode_content=True)
            if len(raw) > limit:
                raise ValueError("source exceeds configured size limit")
            text = html.unescape(raw.decode("utf-8-sig", errors="replace"))
            found = extract_configurations(text)
            return source["name"], found, None
        except Exception as exc:
            last_error = type(exc).__name__ + ": " + str(exc)[:160]
            if attempt < int(settings.get("retries", 2)):
                time.sleep(0.5 * (attempt + 1))
    return source["name"], [], last_error


def clean_uri(uri):
    uri = uri.strip().rstrip("),;]")
    return uri


def identity(uri):
    parts = urlsplit(uri)
    if parts.scheme.lower() == "vmess":
        try:
            payload = uri[len("vmess://"):]
            payload += "=" * (-len(payload) % 4)
            data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
            # VMess stores its display name inside the base64 JSON as "ps", not as a URL fragment.
            data.pop("ps", None)
            return "vmess://" + json.dumps(data, sort_keys=True, separators=(",", ":"))
        except Exception:
            pass
    # For URI-based protocols, the fragment is only a display label.
    return parts.scheme.lower() + "://" + parts.netloc + parts.path + ("?" + parts.query if parts.query else "")


def decode_vmess(uri):
    payload = uri[len("vmess://"):]
    payload += "=" * (-len(payload) % 4)
    data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
    server = data.get("add") or data.get("address")
    port = int(data.get("port"))
    user_id = data.get("id")
    if not server or not user_id:
        raise ValueError("invalid vmess endpoint")
    network = (data.get("net") or "tcp").lower()
    outbound = {
        "type": "vmess", "tag": "proxy", "server": server, "server_port": port,
        "uuid": user_id, "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0),
    }
    tls_enabled = str(data.get("tls", "")).lower() in ("tls", "true", "1")
    if tls_enabled:
        outbound["tls"] = {
            "enabled": True,
            "server_name": data.get("sni") or data.get("host") or server,
            "insecure": str(data.get("allowInsecure", "0")) in ("1", "true"),
        }
    if network in ("ws", "grpc", "httpupgrade"):
        transport = {"type": network}
        if network == "ws":
            transport["path"] = data.get("path") or "/"
            if data.get("host"):
                transport["headers"] = {"Host": data["host"]}
        elif network == "grpc":
            transport["service_name"] = data.get("path") or data.get("serviceName") or ""
        outbound["transport"] = transport
    return outbound


def build_outbound(uri):
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if scheme == "ss" and not parts.hostname:
        payload = uri[len("ss://"):].split("#", 1)[0]
        payload += "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(payload).decode("utf-8")
        parts = urlsplit("ss://" + decoded)
    query = parse_qs(parts.query)
    host = parts.hostname
    port = parts.port
    if scheme == "vmess":
        return decode_vmess(uri)
    if not host or not port:
        raise ValueError("missing host or port")
    user = unquote(parts.username or "")
    password = unquote(parts.password or "")
    if scheme == "ss" and user and ":" not in user:
        try:
            decoded_user = base64.urlsafe_b64decode(user + "=" * (-len(user) % 4)).decode("utf-8")
            if ":" in decoded_user:
                user, password = decoded_user.split(":", 1)
        except Exception:
            pass
    outbound = {"tag": "proxy", "server": host, "server_port": port}
    if scheme in ("socks", "socks4", "socks5"):
        outbound.update({"type": "socks", "version": "4" if scheme == "socks4" else "5"})
        if user:
            outbound["username"] = user
        if password:
            outbound["password"] = password
    elif scheme in ("http", "https"):
        outbound.update({"type": "http"})
        if user:
            outbound["username"] = user
        if password:
            outbound["password"] = password
        if scheme == "https":
            outbound["tls"] = {"enabled": True, "server_name": (query.get("sni") or [host])[0]}
    elif scheme == "vless":
        outbound.update({"type": "vless", "uuid": user})
        flow = (query.get("flow") or [""])[0]
        if flow:
            outbound["flow"] = flow
    elif scheme == "trojan":
        outbound.update({"type": "trojan", "password": password or user})
    elif scheme == "ss":
        outbound.update({"type": "shadowsocks", "method": user, "password": password})
    elif scheme in ("hysteria2", "hy2"):
        outbound.update({"type": "hysteria2", "password": password or user})
        if query.get("obfs"):
            outbound["obfs"] = {"type": query["obfs"][0], "password": (query.get("obfs-password") or [""])[0]}
    elif scheme == "hysteria":
        outbound.update({"type": "hysteria", "auth_str": password or user})
        if query.get("obfs"):
            outbound["obfs"] = query["obfs"][0]
    elif scheme == "anytls":
        outbound.update({"type": "anytls", "password": password or user})
    elif scheme == "shadowtls":
        outbound.update({"type": "shadowtls", "password": password or user,
                         "version": int((query.get("version") or ["3"])[0])})
    elif scheme == "snell":
        outbound.update({"type": "snell", "psk": password or user,
                         "version": int((query.get("version") or ["3"])[0])})
    elif scheme == "ssh":
        outbound.update({"type": "ssh", "user": user or "root"})
        if password:
            outbound["password"] = password
    elif scheme == "tuic":
        outbound.update({
            "type": "tuic", "uuid": user, "password": password,
            "congestion_control": (query.get("congestion_control") or ["bbr"])[0],
            "udp_relay_mode": (query.get("udp_relay_mode") or ["native"])[0],
        })
    else:
        raise ValueError("unsupported protocol")
    security = (query.get("security") or [""])[0].lower()
    sni = (query.get("sni") or query.get("peer") or [""])[0]
    if security in ("tls", "reality") or scheme in ("trojan", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "shadowtls"):
        tls = {"enabled": True, "server_name": sni or host}
        insecure = (query.get("allowInsecure") or query.get("insecure") or [""])[0]
        if insecure in ("1", "true"):
            tls["insecure"] = True
        alpn = query.get("alpn")
        if alpn:
            tls["alpn"] = [x for item in alpn for x in item.split(",") if x]
        fp = (query.get("fp") or [""])[0]
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if security == "reality":
            tls["reality"] = {
                "enabled": True,
                "public_key": (query.get("pbk") or [""])[0],
                "short_id": (query.get("sid") or [""])[0],
            }
        outbound["tls"] = tls
    net = (query.get("type") or query.get("network") or ["tcp"])[0].lower()
    if net in ("ws", "grpc", "httpupgrade", "http"):
        transport = {"type": net}
        if net == "ws":
            transport["path"] = (query.get("path") or ["/"])[0]
            ws_host = (query.get("host") or [""])[0]
            if ws_host:
                transport["headers"] = {"Host": ws_host}
        elif net == "grpc":
            transport["service_name"] = (query.get("serviceName") or query.get("service_name") or [""])[0]
        outbound["transport"] = transport
    return outbound


def reserve_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def preflight_candidate(uri, timeout=1.0):
    """Fast TCP reachability and handshake-latency screen; UDP nodes defer to sing-box."""
    try:
        outbound = build_outbound(uri)
    except Exception:
        return None, "invalid_config"
    if outbound.get("type") in ("hysteria", "hysteria2", "tuic"):
        return None, "udp_deferred"
    host, port = outbound.get("server"), outbound.get("server_port")
    if not host or not port:
        return None, "invalid_config"
    started = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=float(timeout)):
            pass
    except TimeoutError:
        return None, "preflight_no_response"
    except OSError:
        return None, "preflight_no_connect"
    return max(1, round((time.monotonic() - started) * 1000)), "tcp_reachable"


def _curl_probe(port, target, timeout):
    started = time.monotonic()
    connect_timeout = min(1.5, max(0.5, float(timeout) * 0.7))
    try:
        result = subprocess.run([
            "curl", "--silent", "--show-error", "--output", "/dev/null",
            "--write-out", "%{http_code}", "--connect-timeout", str(connect_timeout),
            "--max-time", str(timeout), "--socks5-hostname",
            f"127.0.0.1:{port}", target,
        ], capture_output=True, text=True, timeout=float(timeout) + 1)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    elapsed = max(1, round((time.monotonic() - started) * 1000))
    # Any valid HTTP response proves the proxy path reached the destination;
    # 403/404/5xx are destination responses, not proxy-connectivity failures.
    try:
        status_code = int(result.stdout.strip())
    except (TypeError, ValueError):
        status_code = 0
    if result.returncode == 0 and 100 <= status_code <= 599:
        return elapsed, "ok"
    return None, "timeout" if result.returncode == 28 else "unreachable"


def summarize_rounds(round_latencies, required_successes=2):
    values = [int(value) for value in round_latencies if value is not None]
    if len(values) < required_successes:
        return None
    values.sort()
    middle = len(values) // 2
    if len(values) % 2:
        median = values[middle]
    else:
        median = round((values[middle - 1] + values[middle]) / 2)
    return {
        "latency_ms": median,
        "successful_rounds": len(values),
        "rounds": len(round_latencies),
        "jitter_ms": max(values) - min(values),
        "round_latencies_ms": values,
    }



class TimeoutBudget:
    """Hard per-run cap on concurrently eligible and total timed-out probe attempts."""
    def __init__(self, limit=300):
        self.limit = max(0, int(limit))
        self.timeouts = 0
        self.active = 0
        self.lock = threading.Lock()

    def begin(self):
        with self.lock:
            if self.timeouts + self.active >= self.limit:
                return False
            self.active += 1
            return True

    def finish(self, outcome):
        with self.lock:
            self.active = max(0, self.active - 1)
            if outcome == "timeout":
                self.timeouts += 1

    @property
    def exhausted(self):
        with self.lock:
            return self.timeouts >= self.limit


def probe_detailed(uri, timeout, probe_urls=None, rounds=3, required_successes=2, timeout_budget=None, skip_preflight=False):
    """Run independent real HTTPS probes through one isolated sing-box instance."""
    try:
        outbound = build_outbound(uri)
    except Exception:
        return None, "invalid_config"

    # A quick TCP reachability gate prevents dead TCP endpoints from consuming
    # three full HTTPS timeout windows. UDP-based protocols cannot use this gate.
    if not skip_preflight and outbound.get("server") and outbound.get("server_port") and outbound.get("type") not in ("hysteria", "hysteria2", "tuic"):
        # TCP preflight is a fast reachability filter, not a latency probe.
        # Keep its no-response outcome separate so it cannot consume the strict
        # budget reserved for real HTTPS-through-proxy probe timeouts.
        try:
            with socket.create_connection(
                (outbound["server"], int(outbound["server_port"])),
                timeout=min(0.6, max(0.25, float(timeout) * 0.25)),
            ):
                pass
        except TimeoutError:
            return None, "preflight_no_response"
        except OSError:
            return None, "preflight_no_connect"

    port = reserve_port()
    config = {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "local-socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }
    targets = probe_urls or [
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        "https://www.google.com/generate_204",
    ]
    targets = list(dict.fromkeys(targets))
    if not targets:
        return None, "no_probe_targets"
    round_latencies = []
    round_errors = []
    # Give slower but viable public nodes a little more room; keep the
    # per-round ceiling bounded so one dead endpoint cannot stall the pool.
    timeout_per_target = max(1.0, min(float(timeout), 4.0))
    try:
        with tempfile.TemporaryDirectory(prefix="zerynx-") as temp:
            config_file = Path(temp) / "config.json"
            config_file.write_text(json.dumps(config), encoding="utf-8")
            try:
                proc = subprocess.Popen(
                    ["sing-box", "run", "-c", str(config_file)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            except Exception:
                return None, "startup_failed"
            try:
                ready = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        return None, "startup_failed"
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.08)
                if not ready:
                    return None, "startup_failed"

                # Rotate one independent destination per round. A timeout is not
                # followed by another full-length wait: that stacked delay caused
                # false "timeout" storms and made the whole pool run much slower.
                # Fast connection/protocol failures may use one alternate destination.
                budget_exhausted = False

                def budgeted_probe(target):
                    if timeout_budget is not None and not timeout_budget.begin():
                        return None, "timeout_budget_exhausted"
                    try:
                        latency, error = _curl_probe(port, target, timeout_per_target)
                    except Exception:
                        if timeout_budget is not None:
                            timeout_budget.finish("probe_error")
                        raise
                    if timeout_budget is not None:
                        timeout_budget.finish(error)
                    return latency, error

                for round_index in range(max(1, int(rounds))):
                    target_index = round_index % len(targets)
                    target = targets[target_index]
                    round_latency, round_error = budgeted_probe(target)
                    attempt_errors = [round_error]
                    if round_error == "timeout_budget_exhausted":
                        budget_exhausted = True
                        break
                    # A timeout fails this round, not the entire configuration.
                    # Continue independent rounds and allow three-of-five nodes through.
                    if round_latency is None and round_error != "timeout" and len(targets) > 1:
                        fallback = targets[(target_index + 1) % len(targets)]
                        round_latency, fallback_error = budgeted_probe(fallback)
                        attempt_errors.append(fallback_error)
                        if fallback_error == "timeout_budget_exhausted":
                            budget_exhausted = True
                    round_latencies.append(round_latency)
                    round_errors.append(attempt_errors)
                    if budget_exhausted:
                        break
                    failed_rounds = sum(value is None for value in round_latencies)
                    if failed_rounds > max(0, max(1, int(rounds)) - required_successes):
                        break

                timeout_attempts = sum(error == "timeout" for group in round_errors for error in group)
                summary = summarize_rounds(round_latencies, required_successes)
                # Do not publish a partial sample as three-of-five: all five rounds must run.
                if len(round_latencies) < max(1, int(rounds)):
                    if budget_exhausted:
                        return None, "timeout_budget_exhausted"
                    if timeout_attempts:
                        return None, "timeout"
                    return None, "unstable"
                if summary is None:
                    if timeout_attempts:
                        return None, "timeout"
                    if any(value is None for value in round_latencies):
                        return None, "unstable"
                    return None, "unreachable"
                summary["round_latencies_ms"] = round_latencies
                summary["timeout_attempts"] = timeout_attempts
                summary["target_count"] = len(targets)
                outcome = f"ok_{summary['successful_rounds']}of{max(1, int(rounds))}"
                return summary, outcome
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    except Exception:
        return None, "probe_error"


def probe(uri, timeout, probe_urls=None):
    """Compatibility wrapper used by tests and simple callers."""
    summary, outcome = probe_detailed(uri, timeout, probe_urls)
    return (summary["latency_ms"], outcome) if summary else (None, outcome)


def rename_uri(uri, display_name):
    if uri.lower().startswith("vmess://"):
        try:
            payload = uri[len("vmess://"):]
            data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            data["ps"] = display_name
            encoded = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")
            return "vmess://" + encoded
        except Exception:
            pass
    base = uri.split("#", 1)[0]
    return base + "#" + quote(display_name, safe="@-_.!~*'()")


def special_name_count(count):
    if 50 <= count < 70:
        return 15
    if 70 <= count < 100:
        return 40
    if count >= 100:
        return 55
    return 0



def make_app_subscription(selected, app_name):
    allowed = APP_PROTOCOLS[app_name]
    compatible = [uri for uri in selected if urlsplit(uri).scheme.lower() in allowed]
    special_count = special_name_count(len(compatible))
    special_indices = set(random.sample(range(len(compatible)), min(special_count, len(compatible))))
    lines = []
    for index, uri in enumerate(compatible, start=1):
        flag = random.choices([item[0] for item in FLAGS], weights=[item[1] for item in FLAGS], k=1)[0]
        display = "@ZERYNXITCOMPUTER" if index - 1 in special_indices else f"ZERYNX {flag}-{index}"
        lines.append(rename_uri(uri, display))
    return lines


def write_json_atomic(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def main():
    sources, settings = load_settings()
    enabled = [s for s in sources if s.get("enabled")]
    fetched_by_source = [None] * len(enabled)
    source_errors = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(int(settings.get("fetch_concurrency", 32)), max(1, len(enabled)))) as pool:
        future_map = {pool.submit(fetch_source, source, settings): index for index, source in enumerate(enabled)}
        for future in concurrent.futures.as_completed(future_map):
            index = future_map[future]
            try:
                name, items, error = future.result()
            except Exception as exc:
                name, items, error = enabled[index]["name"], [], type(exc).__name__ + ": " + str(exc)[:160]
            fetched_by_source[index] = items
            if error:
                source_errors.append({"source": name, "error": error})

    fetched = []
    for items in fetched_by_source:
        if items:
            fetched.extend(clean_uri(x) for x in items)
    source_fetch_stats = [
        {
            "source": source.get("name", "unknown-source"),
            "fetched_configs": len(items or []),
            "fetch_error": next((item["error"] for item in source_errors if item["source"] == source.get("name")), None),
        }
        for source, items in zip(enabled, fetched_by_source)
    ]
    if not fetched:
        raise RuntimeError("All enabled sources failed or returned no supported configurations")

    # Build a separate last-known-good batch. It is tested first with a
    # reserved portion of the timeout budget so a stale source cannot consume
    # the entire budget before fresh candidates get a chance.
    previous_items = []
    if OUTPUT_PATH.exists():
        try:
            previous_items = extract_configurations(OUTPUT_PATH.read_text(encoding="utf-8"))
        except Exception:
            previous_items = []

    seen = set()
    candidate_sources = {}
    previous_candidates = []
    for raw_uri in previous_items:
        uri = clean_uri(raw_uri)
        if not URI_RE.fullmatch(uri):
            continue
        try:
            key = identity(uri)
        except Exception:
            continue
        if key not in seen:
            seen.add(key)
            previous_candidates.append(uri)
            candidate_sources[uri] = "previous-known-good"

    # Deduplicate fresh feeds and intake by priority tiers. Within each tier,
    # round-robin sources up to a per-source cap before moving to lower tiers.
    priority_groups = {}
    prioritized_sources = sorted(
        zip(enabled, fetched_by_source),
        key=lambda pair: int(pair[0].get("priority", 100)),
    )
    for source, items in prioritized_sources:
        bucket = []
        for raw_uri in (items or []):
            uri = clean_uri(raw_uri)
            if not URI_RE.fullmatch(uri):
                continue
            try:
                key = identity(uri)
            except Exception:
                continue
            if key not in seen:
                seen.add(key)
                bucket.append(uri)
                candidate_sources[uri] = source.get("name", "unknown-source")
        if bucket:
            priority = int(source.get("priority", 100))
            priority_groups.setdefault(priority, []).append(bucket)

    # Keep every unique candidate from every enabled source. The global
    # safety ceiling is deliberately high; per-source truncation is disabled.
    max_candidates = max(0, int(settings.get("max_candidates", 5000)))
    fresh_candidates = []
    for priority in sorted(priority_groups):
        group_buckets = priority_groups[priority]
        positions = [0] * len(group_buckets)
        while True:
            added_this_round = False
            for bucket_index, bucket in enumerate(group_buckets):
                if positions[bucket_index] < len(bucket):
                    fresh_candidates.append(bucket[positions[bucket_index]])
                    positions[bucket_index] += 1
                    added_this_round = True
                    if max_candidates and len(fresh_candidates) >= max_candidates:
                        break
            if not added_this_round or (max_candidates and len(fresh_candidates) >= max_candidates):
                break
        if max_candidates and len(fresh_candidates) >= max_candidates:
            break

    # The previous published pool is only a fallback sample, not the main
    # workload. Its output is latency-sorted, so keep its best 40 entries and
    # rotate the tail on later runs to avoid repeatedly probing stale nodes.
    # Only a tiny rotating sample of the last pool is a fallback check;
    # most of the timeout budget stays available for all current source feeds.
    previous_cap = max(1, int(settings.get("previous_pool_candidate_cap", 40)))
    if len(previous_candidates) > previous_cap:
        rotation = int(time.time() // 900) % len(previous_candidates)
        rotated_previous = previous_candidates[rotation:] + previous_candidates[:rotation]
        previous_candidates = rotated_previous[:previous_cap]

    candidates = previous_candidates + fresh_candidates
    if not candidates:
        raise RuntimeError("No supported, unique configuration URIs were collected")

    probe_outcomes = {}
    source_probe_outcomes = {}
    measurements = {}
    timeout_limit = int(settings.get("max_timeout_attempts", 50))
    workers = max(1, min(int(settings.get("concurrency", 12)), len(candidates)))
    rounds = max(1, int(settings.get("probe_rounds", 5)))
    required_successes = max(1, min(rounds, int(settings.get("min_successful_rounds", 3))))
    max_latency = int(settings.get("max_latency_ms", 2000))
    timeout = float(settings.get("probe_timeout_seconds", 1.8))
    targets = settings.get("probe_urls") or []

    # Preflight is deliberately bounded per run. Some feeds contain tens of
    # thousands of unique URIs; probing every TCP endpoint on every refresh stalls
    # publication. Rotate a 6,000-candidate window through the complete source-
    # balanced list so every source gets coverage over successive runs.
    prior_status = {}
    if STATUS_PATH.exists():
        try:
            prior_status = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
        except Exception:
            prior_status = {}
    fresh_candidate_total = len(fresh_candidates)
    preflight_cursor = 0
    preflight_cap = max(1, int(settings.get("max_preflight_candidates", 10000)))
    preflight_window_size = 0
    if fresh_candidates:
        preflight_cursor = int(prior_status.get("fresh_preflight_cursor", 0)) % len(fresh_candidates)
        rotated = fresh_candidates[preflight_cursor:] + fresh_candidates[:preflight_cursor]
        fresh_candidates = rotated[:preflight_cap]
        preflight_window_size = len(fresh_candidates)

    # Screen this run's bounded candidate window before spending the strict
    # HTTPS timeout budget. UDP protocols defer to sing-box validation.
    preflight_tested = 0
    preflight_tcp_reachable = 0

    def preflight_batch(batch):
        nonlocal preflight_tested, preflight_tcp_reachable
        if not batch:
            return []
        eligible = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(int(settings.get("preflight_workers", 96)), len(batch))) as pool:
            future_map = {pool.submit(preflight_candidate, uri, float(settings.get("preflight_timeout_seconds", 0.45))): uri for uri in batch}
            for future in concurrent.futures.as_completed(future_map):
                uri = future_map[future]
                try:
                    latency, outcome = future.result()
                except Exception:
                    latency, outcome = None, "probe_error"
                preflight_tested += 1
                source_name = candidate_sources.get(uri, "unknown-source")
                source_counts = source_probe_outcomes.setdefault(source_name, {})
                source_counts[outcome] = source_counts.get(outcome, 0) + 1
                probe_outcomes[outcome] = probe_outcomes.get(outcome, 0) + 1
                if outcome == "tcp_reachable":
                    preflight_tcp_reachable += 1
                    if latency is not None and latency <= max_latency:
                        eligible[uri] = (latency, outcome)
                    else:
                        probe_outcomes["preflight_over_limit"] = probe_outcomes.get("preflight_over_limit", 0) + 1
                elif outcome == "udp_deferred":
                    eligible[uri] = (10**9, outcome)

        # Preserve source-level round-robin fairness. A global latency sort
        # lets one huge low-quality feed monopolize the timeout budget.
        # Rank nodes by TCP handshake inside each source, then interleave sources.
        source_buckets = {}
        source_order = []
        for uri in batch:
            if uri not in eligible:
                continue
            source_name = candidate_sources.get(uri, "unknown-source")
            if source_name not in source_buckets:
                source_buckets[source_name] = []
                source_order.append(source_name)
            source_buckets[source_name].append(uri)
        for source_name, bucket in source_buckets.items():
            bucket.sort(key=lambda uri: (eligible[uri][0], uri))
        ordered = []
        positions = {source_name: 0 for source_name in source_order}
        while True:
            added = False
            for source_name in source_order:
                bucket = source_buckets[source_name]
                position = positions[source_name]
                if position < len(bucket):
                    ordered.append(bucket[position])
                    positions[source_name] = position + 1
                    added = True
            if not added:
                break
        return ordered

    previous_candidates = preflight_batch(previous_candidates)
    fresh_candidates = preflight_batch(fresh_candidates)

    # Rotate deep sing-box validation across every preflight-eligible candidate.
    # Keep this cursor separate from the raw-source preflight cursor: advancing
    # by the eligible count caused overlapping windows and slow source coverage.
    fresh_eligible_total = len(fresh_candidates)
    fresh_cursor = 0
    if fresh_candidates:
        fresh_cursor = int(prior_status.get("fresh_candidate_cursor", 0)) % fresh_eligible_total
        rotated_eligible = fresh_candidates[fresh_cursor:] + fresh_candidates[:fresh_cursor]
        deep_cap = max(1, int(settings.get("max_deep_candidates_per_run", 3000)))
        fresh_candidates = rotated_eligible[:deep_cap]

    def run_candidate_batch(batch, budget):
        tested = 0
        if not batch or budget.limit <= 0:
            return tested
        # Submit bounded waves only. The previous implementation submitted
        # hundreds of futures at once; after the timeout budget filled, the
        # remaining futures were all labelled "budget exhausted" without ever
        # being tested. Waves ensure every reported test was actually run.
        offset = 0
        while offset < len(batch):
            remaining = budget.limit - budget.timeouts
            if remaining <= 0:
                break
            wave_size = min(workers, remaining, len(batch) - offset)
            wave = batch[offset:offset + wave_size]
            offset += wave_size
            with concurrent.futures.ThreadPoolExecutor(max_workers=wave_size) as pool:
                future_map = {
                    pool.submit(probe_detailed, uri, timeout, targets, rounds, required_successes, budget, True): uri
                    for uri in wave
                }
                for future in concurrent.futures.as_completed(future_map):
                    uri = future_map[future]
                    try:
                        summary, outcome = future.result()
                    except Exception:
                        summary, outcome = None, "probe_error"
                    if outcome == "timeout_budget_exhausted":
                        continue
                    tested += 1
                    probe_outcomes[outcome] = probe_outcomes.get(outcome, 0) + 1
                    source_name = candidate_sources.get(uri, "unknown-source")
                    source_counts = source_probe_outcomes.setdefault(source_name, {})
                    source_counts[outcome] = source_counts.get(outcome, 0) + 1
                    if summary and summary["latency_ms"] < max_latency:
                        measurements[uri] = summary
                    elif summary:
                        probe_outcomes["over_limit"] = probe_outcomes.get("over_limit", 0) + 1
        return tested

    # Keep separate timeout budgets for the previous known-good sample and
    # fresh candidates. A broken/stale previous pool must never consume the
    # entire budget and starve new candidates.
    previous_timeout_limit = min(
        max(0, int(settings.get("previous_pool_timeout_attempts", 200))),
        max(0, timeout_limit),
    )
    fresh_timeout_limit = max(0, timeout_limit - previous_timeout_limit)
    previous_timeout_budget = TimeoutBudget(previous_timeout_limit)
    fresh_timeout_budget = TimeoutBudget(fresh_timeout_limit)

    previous_tested = run_candidate_batch(previous_candidates, previous_timeout_budget)
    fresh_tested = run_candidate_batch(fresh_candidates, fresh_timeout_budget)
    timeout_attempts_total = previous_timeout_budget.timeouts + fresh_timeout_budget.timeouts
    timeout_budget_exhausted = (
        previous_timeout_budget.exhausted or fresh_timeout_budget.exhausted
    )

    if len(measurements) < int(settings.get("min_pool", 50)):
        # Record the failed attempt without changing the last successful
        # publication timestamp or touching any subscription file.
        previous_status = {}
        if STATUS_PATH.exists():
            try:
                previous_status = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
            except Exception:
                previous_status = {}
        previous_status.update({
            "last_attempt_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "last_attempt_status": "insufficient_pool",
            "sources_enabled": len(enabled),
            "sources_failed": len(source_errors),
            "sources_errors": source_errors,
            "source_fetch_stats": source_fetch_stats,
            "fetched_entries": len(fetched),
            "unique_candidates": len(candidates),
            "probe_outcomes": probe_outcomes,
            "source_probe_outcomes": source_probe_outcomes,
            "preflight_tcp_tested": preflight_tested,
            "preflight_tcp_reachable": preflight_tcp_reachable,
            "preflight_no_response": probe_outcomes.get("preflight_no_response", 0),
            "probe_rounds": rounds,
            "required_successful_rounds": required_successes,
            "latency_method": "TCP reachability screening followed by sing-box HTTPS requests through the proxy; five independent rounds across rotating HTTPS targets; at least three successful rounds required; median successful request latency; this is proxy request latency, not ICMP ping",
            "last_attempt_stable": len(measurements),
            "last_attempt_timeout_attempts": timeout_attempts_total,
            "last_attempt_timeout_budget": timeout_limit,
            "last_attempt_previous_timeout_budget": previous_timeout_limit,
            "last_attempt_fresh_timeout_budget": fresh_timeout_limit,
            "last_attempt_previous_timeout_attempts": previous_timeout_budget.timeouts,
            "last_attempt_fresh_timeout_attempts": fresh_timeout_budget.timeouts,
            "last_attempt_candidates_tested": previous_tested + fresh_tested,
            "last_attempt_unique_candidates": len(candidates),
            "fresh_candidate_cursor": (fresh_cursor + fresh_tested) % max(1, fresh_eligible_total),
            "fresh_candidate_total": fresh_candidate_total,
            "fresh_preflight_cursor": (preflight_cursor + preflight_window_size) % max(1, fresh_candidate_total),
            "fresh_preflight_candidates_selected": preflight_window_size,
            "fresh_preflight_eligible": fresh_eligible_total,
            "max_preflight_candidates_per_run": preflight_cap,
            "max_deep_candidates_per_run": max(1, int(settings.get("max_deep_candidates_per_run", 3000))),
            "last_attempt_fresh_candidates_tested": fresh_tested,
            "previous_subscription_preserved": True,
        })
        write_json_atomic(STATUS_PATH, previous_status)
        print(json.dumps({
            "stage": "probe_summary",
            "stable": len(measurements),
            "timeout_attempts": timeout_attempts_total,
            "timeout_budget": timeout_limit,
            "previous_candidates": len(previous_candidates),
            "previous_tested": previous_tested,
            "fresh_candidates": len(fresh_candidates),
            "fresh_tested": fresh_tested,
            "preflight_tested": preflight_tested,
            "preflight_tcp_reachable": preflight_tcp_reachable,
            "source_probe_outcomes": source_probe_outcomes,
        }, ensure_ascii=False))
        raise RuntimeError(
            f"Only {len(measurements)} stable configurations; minimum is {settings.get('min_pool', 50)}. "
            f"Previous output has been preserved. HTTPS timeout budget used: {timeout_attempts_total}/{timeout_limit}."
        )

    # Stability wins first; within the same success tier, prefer lower median
    # request latency and then lower jitter.
    ranked = sorted(
        measurements,
        key=lambda item: (
            -measurements[item]["successful_rounds"],
            measurements[item]["latency_ms"],
            measurements[item]["jitter_ms"],
            item,
        ),
    )
    selected = ranked[:int(settings.get("max_pool", 200))]
    count = len(selected)
    special_count = special_name_count(count)
    special_indices = set(random.sample(range(count), min(special_count, count)))
    flag_weights = [weight for _, weight in FLAGS]
    output_lines = []
    for index, uri in enumerate(selected, start=1):
        flag = random.choices([item[0] for item in FLAGS], weights=flag_weights, k=1)[0]
        display = "@ZERYNXITCOMPUTER" if index - 1 in special_indices else f"ZERYNX {flag}-{index}"
        output_lines.append(rename_uri(uri, display))

    content = "\n".join(output_lines) + "\n"
    app_outputs = {
        app: make_app_subscription(selected, app)
        for app in APP_PROTOCOLS
    }
    if len(output_lines) != count or len(set(selected)) != count:
        raise RuntimeError("Output integrity check failed; previous output preserved")
    if not all(URI_RE.fullmatch(line) for line in output_lines):
        raise RuntimeError("Output contains an invalid URI; previous output preserved")

    status = {
        "status": "ok",
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "last_attempt_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "last_attempt_status": "ok",
        "sources_enabled": len(enabled),
        "sources_failed": len(source_errors),
        "sources_errors": source_errors,
        "source_fetch_stats": source_fetch_stats,
        "fetched_entries": len(fetched),
        "unique_candidates": len(candidates),
        "stable_under_2000ms": len(measurements),
        "probe_outcomes": probe_outcomes,
        "source_probe_outcomes": source_probe_outcomes,
        "probe_timeout_attempts": timeout_attempts_total,
        "probe_timeout_budget": timeout_limit,
        "probe_timeout_previous_budget": previous_timeout_limit,
        "probe_timeout_fresh_budget": fresh_timeout_limit,
        "probe_timeout_previous_attempts": previous_timeout_budget.timeouts,
        "probe_timeout_fresh_attempts": fresh_timeout_budget.timeouts,
        "probe_timeout_guarantee": f"hard cap of {timeout_limit} actual HTTPS-through-proxy probe timeouts per run; {previous_timeout_limit} reserved for rechecking the previous known-good sample and {fresh_timeout_limit} reserved for fresh candidates; TCP preflight no-response is counted separately",
        "preflight_no_response": probe_outcomes.get("preflight_no_response", 0),
        "preflight_tcp_tested": preflight_tested,
        "preflight_tcp_reachable": preflight_tcp_reachable,
        "previous_known_good_candidates": len(previous_candidates),
        "previous_known_good_tested": previous_tested,
        "fresh_candidates_tested": fresh_tested,
        "fresh_candidate_cursor": (fresh_cursor + fresh_tested) % max(1, fresh_eligible_total),
        "fresh_candidate_total": fresh_candidate_total,
        "fresh_preflight_cursor": (preflight_cursor + preflight_window_size) % max(1, fresh_candidate_total),
        "fresh_preflight_candidates_selected": preflight_window_size,
        "fresh_preflight_eligible": fresh_eligible_total,
        "max_preflight_candidates_per_run": preflight_cap,
        "max_deep_candidates_per_run": max(1, int(settings.get("max_deep_candidates_per_run", 3000))),
        "source_priority_ordering": "all unique candidates are collected; reachable nodes are source-balanced and TCP-latency ranked; full sing-box validation rotates across the entire preflighted pool between runs so no source is starved; UDP nodes are deferred to sing-box",
        "probe_timeout_budget_exhausted": timeout_budget_exhausted,
        "published": count,
        "special_names": special_count,
        "app_compatible_counts": {app: len(lines) for app, lines in app_outputs.items()},
        "latency_method": "TCP reachability screening followed by sing-box HTTPS requests through the proxy; five independent rounds across rotating HTTPS targets; at least three successful rounds required; median successful request latency; this is proxy request latency, not ICMP ping",
        "probe_workers": workers,
        "probe_rounds": rounds,
        "required_successful_rounds": required_successes,
        "latency_min_ms": min(measurements[x]["latency_ms"] for x in selected),
        "latency_max_ms": max(measurements[x]["latency_ms"] for x in selected),
        "selected_median_latency_ms": round(sum(measurements[x]["latency_ms"] for x in selected) / count),
        "selected_successful_rounds": sum(measurements[x]["successful_rounds"] for x in selected),
        "selected_jitter_median_ms": sorted(measurements[x]["jitter_ms"] for x in selected)[count // 2],
    }

    # Stage both files before replacing either; output is not touched until all
    # collection, probe, ranking, and integrity checks have succeeded.
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    output_temp = OUTPUT_PATH.with_suffix(".txt.tmp")
    status_temp = STATUS_PATH.with_suffix(".json.tmp")
    staged_app_outputs = {}
    output_temp.write_text(content, encoding="utf-8")
    for app, lines in app_outputs.items():
        if not lines:
            raise RuntimeError(f"No compatible validated configs for {app}; previous outputs preserved")
        destination = OUTPUT_PATH.parent / f"ZERYNX-CONFIG-{app}.txt"
        temp_path = destination.with_suffix(destination.suffix + ".tmp")
        temp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        staged_app_outputs[destination] = temp_path
    status_temp.write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(output_temp, OUTPUT_PATH)
    for destination, temp_path in staged_app_outputs.items():
        os.replace(temp_path, destination)
    os.replace(status_temp, STATUS_PATH)
    print(json.dumps({k: v for k, v in status.items() if k != "sources_errors"}, ensure_ascii=False))


def run_safely():
    """Record fatal run errors without touching the last known-good subscription."""
    try:
        main()
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        error = f"{type(exc).__name__}: {str(exc)[:240]}"
        try:
            previous = {}
            if STATUS_PATH.exists():
                try:
                    loaded = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        previous = loaded
                except Exception:
                    previous = {}
            previous.update({
                "last_attempt_utc": now,
                "last_error": error,
                "previous_subscription_preserved": OUTPUT_PATH.exists(),
                "error_handler": "fatal exceptions are recorded; previous validated output is never replaced on failure",
            })
            if previous.get("last_attempt_status") not in ("insufficient_pool", "source_failure"):
                previous["last_attempt_status"] = "error"
            write_json_atomic(STATUS_PATH, previous)
        except Exception as status_exc:
            print(json.dumps({
                "stage": "fatal_error_status_write",
                "error": error,
                "status_write_error": f"{type(status_exc).__name__}: {str(status_exc)[:160]}",
            }, ensure_ascii=False))
        print(json.dumps({
            "stage": "fatal_error",
            "error": error,
            "previous_subscription_preserved": OUTPUT_PATH.exists(),
        }, ensure_ascii=False))
        raise


if __name__ == "__main__":
    run_safely()
