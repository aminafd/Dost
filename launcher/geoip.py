"""GeoIP auto-match: align timezone/locale/Accept-Language with the
proxy exit IP before launch.

Flow: an HTTP request to an IP-info endpoint is sent THROUGH the local
ProxyForwarder (so it exits via the profile's proxy/Tor circuit), the
JSON reply gives exit IP / country / timezone, and the fingerprint
config for that launch is adjusted. Lookup failure NEVER blocks launch:
the stored fingerprint is used and a warning is returned.

Endpoint is configurable ($DOST_GEOIP_ENDPOINT, default ip-api.com free
JSON endpoint; note that endpoint is plain HTTP on the free tier, so the
lookup itself is visible to the proxy operator -- it contains no profile
data beyond the exit IP they already see). If the optional ``maxminddb``
package and a local database ($DOST_GEOIP_DB) are available, country /
timezone are resolved offline from the exit IP instead of trusting the
endpoint's geo fields.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import time
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

DEFAULT_ENDPOINT = "http://ip-api.com/json/?fields=status,countryCode,timezone,query"

# country -> (locale, default timezone). The endpoint's own timezone
# field wins when present; this table supplies locale + fallback zone.
COUNTRY_LOCALES = {
    "US": ("en-US", "America/New_York"), "GB": ("en-GB", "Europe/London"),
    "CA": ("en-CA", "America/Toronto"), "AU": ("en-AU", "Australia/Sydney"),
    "DE": ("de-DE", "Europe/Berlin"), "FR": ("fr-FR", "Europe/Paris"),
    "ES": ("es-ES", "Europe/Madrid"), "IT": ("it-IT", "Europe/Rome"),
    "NL": ("nl-NL", "Europe/Amsterdam"), "BE": ("nl-BE", "Europe/Brussels"),
    "CH": ("de-CH", "Europe/Zurich"), "AT": ("de-AT", "Europe/Vienna"),
    "SE": ("sv-SE", "Europe/Stockholm"), "NO": ("nb-NO", "Europe/Oslo"),
    "DK": ("da-DK", "Europe/Copenhagen"), "FI": ("fi-FI", "Europe/Helsinki"),
    "IE": ("en-IE", "Europe/Dublin"), "PT": ("pt-PT", "Europe/Lisbon"),
    "PL": ("pl-PL", "Europe/Warsaw"), "CZ": ("cs-CZ", "Europe/Prague"),
    "GR": ("el-GR", "Europe/Athens"), "TR": ("tr-TR", "Europe/Istanbul"),
    "RU": ("ru-RU", "Europe/Moscow"), "UA": ("uk-UA", "Europe/Kyiv"),
    "PK": ("en-PK", "Asia/Karachi"), "IN": ("en-IN", "Asia/Kolkata"),
    "BD": ("bn-BD", "Asia/Dhaka"), "LK": ("en-LK", "Asia/Colombo"),
    "NP": ("ne-NP", "Asia/Kathmandu"), "AE": ("ar-AE", "Asia/Dubai"),
    "SA": ("ar-SA", "Asia/Riyadh"), "QA": ("ar-QA", "Asia/Qatar"),
    "SG": ("en-SG", "Asia/Singapore"), "MY": ("en-MY", "Asia/Kuala_Lumpur"),
    "ID": ("id-ID", "Asia/Jakarta"), "TH": ("th-TH", "Asia/Bangkok"),
    "VN": ("vi-VN", "Asia/Ho_Chi_Minh"), "PH": ("en-PH", "Asia/Manila"),
    "JP": ("ja-JP", "Asia/Tokyo"), "KR": ("ko-KR", "Asia/Seoul"),
    "CN": ("zh-CN", "Asia/Shanghai"), "HK": ("zh-HK", "Asia/Hong_Kong"),
    "TW": ("zh-TW", "Asia/Taipei"), "BR": ("pt-BR", "America/Sao_Paulo"),
    "MX": ("es-MX", "America/Mexico_City"), "AR": ("es-AR", "America/Argentina/Buenos_Aires"),
    "CL": ("es-CL", "America/Santiago"), "CO": ("es-CO", "America/Bogota"),
    "ZA": ("en-ZA", "Africa/Johannesburg"), "NG": ("en-NG", "Africa/Lagos"),
    "EG": ("ar-EG", "Africa/Cairo"), "KE": ("en-KE", "Africa/Nairobi"),
    "NZ": ("en-NZ", "Pacific/Auckland"),
}


@dataclass
class GeoResult:
    ip: str = ""
    country: str = ""
    timezone: str = ""
    locale: str = ""
    checked_at: float = 0.0
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "GeoResult":
        return cls(**{k: data.get(k, "") for k in
                      ("ip", "country", "timezone", "locale", "source")},
                   checked_at=float(data.get("checked_at", 0) or 0))


def geo_from_country(country: str, timezone: str = "", ip: str = "",
                     source: str = "") -> GeoResult:
    country = (country or "").upper()
    locale, default_tz = COUNTRY_LOCALES.get(country, ("en-US", "UTC"))
    return GeoResult(ip=ip, country=country, timezone=timezone or default_tz,
                     locale=locale, checked_at=time.time(), source=source)


def parse_ip_api(payload: dict) -> GeoResult:
    if payload.get("status") not in (None, "success"):
        raise ValueError(f"geoip endpoint error: {payload.get('message', payload)}")
    return geo_from_country(payload.get("countryCode", ""),
                            payload.get("timezone", ""),
                            payload.get("query", ""), source="ip-api")


def offline_lookup(ip: str, db_path: str | None = None) -> GeoResult | None:
    """Resolve country/timezone offline if maxminddb + a DB are present.
    Returns None (caller falls back to endpoint data) otherwise."""
    db_path = db_path or os.environ.get("DOST_GEOIP_DB")
    if not db_path or not ip:
        return None
    try:
        import maxminddb  # optional dependency, degrades gracefully
    except ImportError:
        return None
    try:
        with maxminddb.open_database(db_path) as reader:
            record = reader.get(ip) or {}
    except Exception:
        return None
    country = (record.get("country") or {}).get("iso_code", "")
    timezone = (record.get("location") or {}).get("time_zone", "")
    if not country:
        return None
    return geo_from_country(country, timezone, ip, source="maxminddb")


def _host_header(parts) -> str:
    host = parts.hostname or ""
    default = 443 if parts.scheme == "https" else 80
    if parts.port and parts.port != default:
        return f"{host}:{parts.port}"
    return host


def _fetch_through_forwarder(forwarder_port: int, endpoint: str,
                             timeout: float) -> dict:
    """Fetch the IP-info JSON through the local forwarder.

    http:// endpoints are sent as absolute-URI proxy requests.
    https:// endpoints use CONNECT through the forwarder + TLS, so
    the lookup itself is encrypted end-to-end (the proxy/Tor exit
    sees only the endpoint hostname, not the query)."""
    parts = urlsplit(endpoint)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("geoip endpoint must be http:// or https://")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    port = parts.port or (443 if parts.scheme == "https" else 80)
    with socket.create_connection(("127.0.0.1", forwarder_port),
                                  timeout=timeout) as sock:
        sock.settimeout(timeout)
        if parts.scheme == "https":
            target = f"{parts.hostname}:{port}"
            sock.sendall((f"CONNECT {target} HTTP/1.1\r\n"
                          f"Host: {target}\r\nConnection: close\r\n\r\n").encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                head += chunk
            if b" 200" not in head.split(b"\r\n", 1)[0]:
                raise ConnectionError(
                    f"geoip CONNECT failed: {head.splitlines()[:1]}")
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(sock, server_hostname=parts.hostname) as tls:
                tls.settimeout(timeout)
                tls.sendall((f"GET {path} HTTP/1.1\r\n"
                             f"Host: {_host_header(parts)}\r\n"
                             "Accept: application/json\r\n"
                             "Connection: close\r\n\r\n").encode())
                data = b""
                while True:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    data += chunk
        else:
            request = (f"GET {endpoint} HTTP/1.1\r\n"
                       f"Host: {_host_header(parts)}\r\n"
                       "Accept: application/json\r\nConnection: close\r\n\r\n")
            sock.sendall(request.encode())
            data = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    if b" 200" not in head.split(b"\r\n", 1)[0]:
        raise ConnectionError(f"geoip endpoint replied: {head.splitlines()[0]!r}")
    if b"transfer-encoding: chunked" in head.lower():
        body = _decode_chunked(body)
    return json.loads(body.decode("utf-8", "replace"))


def lookup_direct_geo(endpoint: str | None = None,
                      timeout: float = 8.0, opener=None) -> GeoResult:
    """Geo/IP lookup WITHOUT any proxy (the user's real exit IP).

    Used by the kill-switch gate to prove the profile exit differs
    from the real IP. Raises on failure; the gate treats a failed
    direct lookup as a warning, not a block (documented), because a
    machine whose direct route is firewalled should not be locked
    out of its proxied profiles."""
    endpoint = endpoint or os.environ.get("DOST_GEOIP_ENDPOINT", DEFAULT_ENDPOINT)
    if opener is not None:
        payload = opener(endpoint, timeout)
    else:
        import urllib.request
        req = urllib.request.Request(
            endpoint, headers={"Accept": "application/json",
                               "User-Agent": "Dost-geoip"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    return parse_ip_api(payload)


def _decode_chunked(data: bytes) -> bytes:
    out = b""
    while data:
        line, _, rest = data.partition(b"\r\n")
        size = int(line.strip().split(b";")[0], 16)
        if size == 0:
            break
        out += rest[:size]
        data = rest[size + 2:]
    return out


def lookup_exit_geo(forwarder_port: int, endpoint: str | None = None,
                    timeout: float = 8.0, fetcher=None) -> GeoResult:
    """Look up the exit geo through the local forwarder. Raises on
    failure; callers decide whether to proceed (launch always does)."""
    endpoint = endpoint or os.environ.get("DOST_GEOIP_ENDPOINT", DEFAULT_ENDPOINT)
    payload = (fetcher(forwarder_port, endpoint, timeout) if fetcher
               else _fetch_through_forwarder(forwarder_port, endpoint, timeout))
    result = parse_ip_api(payload)
    offline = offline_lookup(result.ip)
    if offline is not None:  # prefer local DB over endpoint geo fields
        offline.checked_at = result.checked_at
        return offline
    return result


def apply_geo(config: dict, geo: GeoResult) -> dict:
    """Align a fingerprint config dict with the exit geo (in place)."""
    if geo.timezone:
        config["timezone"] = geo.timezone
    if geo.locale:
        lang = geo.locale.split("-")[0]
        config["navigator.language"] = geo.locale
        config["navigator.languages"] = [geo.locale, lang]
        config["headers.Accept-Language"] = f"{geo.locale},{lang};q=0.9"
    return config
