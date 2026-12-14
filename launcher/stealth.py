"""Pre-launch Stealth Score (0-100) with an honest breakdown.

What is scored is only what Dost can actually verify locally: exit IP
distinct from the real IP, GeoIP country/timezone/locale alignment,
remote DNS by construction, WebRTC policy in user.js, proxy latency,
and fingerprint internal coherence.

What is NOT scored (listed, never faked): JA4/TLS fingerprint and
canvas/WebGL behaviour are properties of the Camoufox engine and the
sites you visit; Dost cannot verify them locally, so they are marked
"engine-provided / not scored" instead of inventing points.
"""
from __future__ import annotations


def _check(name, points, maximum, status, detail):
    return {"check": name, "points": points, "max": maximum,
            "status": status, "detail": detail}


def fingerprint_coherent(config: dict) -> tuple[bool, str]:
    ua = config.get("navigator.userAgent", "")
    platform = config.get("navigator.platform", "")
    pairs = [("Windows NT", "Win32"), ("Macintosh", "MacIntel"),
             ("X11; Linux", "Linux x86_64")]
    for ua_mark, plat in pairs:
        if ua_mark in ua:
            if platform != plat:
                return False, f"UA says {ua_mark} but platform is {platform}"
            break
    else:
        return False, "unrecognised UA operating system"
    width, height = config.get("screen.width", 0), config.get("screen.height", 0)
    if not (640 <= width <= 7680 and 480 <= height <= 4320):
        return False, f"implausible screen {width}x{height}"
    lang = config.get("navigator.language", "")
    accept = config.get("headers.Accept-Language", "")
    if lang and lang not in accept:
        return False, "Accept-Language does not contain navigator.language"
    return True, "UA/platform/screen/language consistent"


def compute_score(*, proxy_mode: str, exit_geo=None, direct_ip: str = "",
                  latency_ms: float | None = None, config: dict | None = None,
                  webrtc_disabled: bool = True) -> dict:
    """Pure scoring logic (unit-testable, no network).

    exit_geo: GeoResult-like (ip/country/timezone/locale) or None.
    config: fingerprint config AFTER GeoIP alignment (what will launch).
    """
    config = config or {}
    checks = []
    proxied = proxy_mode != "none"

    # Exit IP distinct from real IP (25)
    if not proxied:
        checks.append(_check("exit_ip_distinct", 0, 25, "fail",
                             "no proxy: sites see your real IP"))
    elif exit_geo is None or not exit_geo.ip:
        checks.append(_check("exit_ip_distinct", 0, 25, "unknown",
                             "exit IP lookup failed"))
    elif direct_ip and exit_geo.ip == direct_ip:
        checks.append(_check("exit_ip_distinct", 0, 25, "fail",
                             f"exit IP {exit_geo.ip} equals your real IP"))
    elif direct_ip:
        checks.append(_check("exit_ip_distinct", 25, 25, "pass",
                             f"exit {exit_geo.ip} != real {direct_ip}"))
    else:
        checks.append(_check("exit_ip_distinct", 15, 25, "partial",
                             f"exit {exit_geo.ip}; real IP lookup failed, "
                             "distinctness unverified"))

    # Timezone match (20) + locale match (10)
    if exit_geo is None:
        checks.append(_check("timezone_match", 0, 20, "unknown",
                             "no GeoIP result"))
        checks.append(_check("locale_match", 0, 10, "unknown",
                             "no GeoIP result"))
    else:
        tz_ok = bool(exit_geo.timezone) and config.get("timezone") == exit_geo.timezone
        checks.append(_check(
            "timezone_match", 20 if tz_ok else 0, 20,
            "pass" if tz_ok else "fail",
            f"fingerprint {config.get('timezone')} vs exit "
            f"{exit_geo.timezone} ({exit_geo.country})"))
        loc_ok = bool(exit_geo.locale) and \
            config.get("navigator.language") == exit_geo.locale
        checks.append(_check(
            "locale_match", 10 if loc_ok else 0, 10,
            "pass" if loc_ok else "fail",
            f"language {config.get('navigator.language')} vs exit "
            f"locale {exit_geo.locale}"))

    # Remote DNS (15): by construction when proxied -- hostnames are
    # sent to the proxy/Tor (SOCKS domain address / absolute-URI /
    # CONNECT), never resolved locally by the forwarder.
    if proxied:
        checks.append(_check("dns_remote", 15, 15, "pass",
                             "hostnames sent to proxy/Tor; no local DNS "
                             "resolution in the forwarder path"))
    else:
        checks.append(_check("dns_remote", 0, 15, "fail",
                             "direct connection: DNS resolves locally"))

    # WebRTC policy (10)
    checks.append(_check(
        "webrtc_disabled", 10 if webrtc_disabled else 0, 10,
        "pass" if webrtc_disabled else "fail",
        "media.peerconnection.enabled=false in profile user.js"
        if webrtc_disabled else "WebRTC not disabled in user.js"))

    # Latency (10)
    if latency_ms is None:
        checks.append(_check("proxy_latency", 0, 10, "unknown",
                             "not measured"))
    elif latency_ms < 300:
        checks.append(_check("proxy_latency", 10, 10, "pass",
                             f"{latency_ms:.0f} ms"))
    elif latency_ms < 1000:
        checks.append(_check("proxy_latency", 6, 10, "partial",
                             f"{latency_ms:.0f} ms"))
    elif latency_ms < 3000:
        checks.append(_check("proxy_latency", 3, 10, "partial",
                             f"{latency_ms:.0f} ms (slow)"))
    else:
        checks.append(_check("proxy_latency", 0, 10, "fail",
                             f"{latency_ms:.0f} ms (very slow)"))

    # Fingerprint coherence (10)
    ok, detail = fingerprint_coherent(config)
    checks.append(_check("fingerprint_coherence", 10 if ok else 0, 10,
                         "pass" if ok else "fail", detail))

    score = sum(c["points"] for c in checks)
    return {
        "score": score,
        "max": sum(c["max"] for c in checks),
        "checks": checks,
        "not_scored": [
            "JA4/TLS fingerprint: engine-provided by Camoufox, cannot "
            "be verified locally -- not scored",
            "Canvas/WebGL/audio behaviour: engine-provided, verify on "
            "a fingerprint test site -- not scored",
            "DNS/WebRTC from inside the browser: use Check Leak in the "
            "profile -- policy is scored, live behaviour is not",
        ],
    }
