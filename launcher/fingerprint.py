"""Deterministic fingerprint generation from a seed.

CAMOU_CONFIG format (verified Dec 2026, see README sources): the browser
reads a JSON fingerprint config from chunked env vars CAMOU_CONFIG_1,
CAMOU_CONFIG_2, ... concatenated in order. Known key families include
``navigator.*``, ``screen.*``, ``headers.Accept-Language`` and
``canvas:aaOffset``.

TODO(verify): exact key names for timezone/locale/fonts/audio in the
installed Camoufox build's properties.json. Unknown keys are expected to be
ignored by MaskConfig, but verify against your build before relying on them.
This generator deliberately does NOT use a statistical fingerprint model
(Camoufox's own fpgen/BrowserForge do that far better); it produces a
small, internally consistent identity per profile seed.
"""
from __future__ import annotations

import hashlib
import json
import random

_OS_PROFILES = {
    "windows": {
        "platform": "Win32",
        "oscpu": "Windows NT 10.0; Win64; x64",
        "ua_os": "Windows NT 10.0; Win64; x64",
        "webgl": [
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ],
        "fonts": ["Arial", "Calibri", "Cambria", "Consolas", "Georgia", "Segoe UI", "Tahoma", "Times New Roman", "Verdana"],
    },
    "macos": {
        "platform": "MacIntel",
        "oscpu": "Intel Mac OS X 10.15",
        "ua_os": "Macintosh; Intel Mac OS X 10.15",
        "webgl": [
            ("Apple", "Apple M1"),
            ("Apple", "Apple M2"),
            ("Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"),
        ],
        "fonts": ["Arial", "Georgia", "Helvetica", "Helvetica Neue", "Menlo", "Times New Roman", "Verdana"],
    },
    "linux": {
        "platform": "Linux x86_64",
        "oscpu": "Linux x86_64",
        "ua_os": "X11; Linux x86_64",
        "webgl": [
            ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630, OpenGL 4.6)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600, OpenGL 4.6)"),
        ],
        "fonts": ["DejaVu Sans", "Liberation Sans", "Liberation Serif", "Noto Sans", "Ubuntu"],
    },
}

_SCREENS = [(1920, 1080), (2560, 1440), (1366, 768), (1536, 864), (1440, 900), (1680, 1050), (1280, 800)]
_LOCALES = [
    ("en-US", "America/New_York"), ("en-GB", "Europe/London"),
    ("en-US", "America/Chicago"), ("en-US", "America/Los_Angeles"),
    ("de-DE", "Europe/Berlin"), ("fr-FR", "Europe/Paris"),
    ("en-PK", "Asia/Karachi"), ("ur-PK", "Asia/Karachi"),
]
_CORES = [4, 6, 8, 12, 16]
# TODO(verify): keep in sync with the installed Camoufox/Firefox major version.
# A UA claiming a different Firefox version than the engine is a fingerprint
# inconsistency. Override per profile if your build differs.
DEFAULT_FIREFOX_VERSION = "128.0"


def _rng(seed: str) -> random.Random:
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def generate_fingerprint(seed: str, os_name: str | None = None,
                         firefox_version: str = DEFAULT_FIREFOX_VERSION) -> dict:
    """Return a CAMOU_CONFIG dict, deterministic for a given seed."""
    rng = _rng(seed)
    os_name = os_name or rng.choice(sorted(_OS_PROFILES))
    if os_name not in _OS_PROFILES:
        raise ValueError(f"unknown OS: {os_name!r} (choose from {sorted(_OS_PROFILES)})")
    spec = _OS_PROFILES[os_name]
    vendor, renderer = rng.choice(spec["webgl"])
    width, height = rng.choice(_SCREENS)
    locale, timezone = rng.choice(_LOCALES)
    ua = (f"Mozilla/5.0 ({spec['ua_os']}; rv:{firefox_version}) "
          f"Gecko/20100101 Firefox/{firefox_version}")
    return {
        "navigator.userAgent": ua,
        "navigator.platform": spec["platform"],
        "navigator.oscpu": spec["oscpu"],
        "navigator.hardwareConcurrency": rng.choice(_CORES),
        "navigator.language": locale,
        "navigator.languages": [locale, locale.split("-")[0]],
        "screen.width": width,
        "screen.height": height,
        "screen.availWidth": width,
        "screen.availHeight": height - rng.choice([0, 40, 48]),
        "screen.colorDepth": 24,
        "webGl:vendor": vendor,
        "webGl:renderer": renderer,
        "canvas:aaOffset": rng.randint(-10, 10),
        "audio:seed": rng.randint(0, 2**31 - 1),
        "fonts": list(spec["fonts"]),
        "headers.Accept-Language": f"{locale},{locale.split('-')[0]};q=0.9",
        "timezone": timezone,
        "_meta": {"os": os_name, "seed": seed, "locale": locale},
    }


def camou_config_env(config: dict, chunk_size: int = 2000) -> dict[str, str]:
    """Encode config as CAMOU_CONFIG_1..N env vars (2000-char chunks are the
    conservative cross-platform size used by Camoufox launchers)."""
    payload = json.dumps(config, separators=(",", ":"), sort_keys=True)
    # CAMOU_CONFIG_1..N is the documented name in current Camoucat
    # docs (Dec 2026); also set CAMOUCAT_CONFIG_1..N so a future
    # rename cannot silently drop the fingerprint.
    env = {}
    for i in range(0, len(payload), chunk_size):
        chunk = payload[i:i + chunk_size]
        env[f"CAMOU_CONFIG_{i // chunk_size + 1}"] = chunk
        env[f"CAMOUCAT_CONFIG_{i // chunk_size + 1}"] = chunk
    return env
