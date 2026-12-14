# Dost

**Dost** — A privacy browser
that's on your side.

Dost turns [Camoufox](https://github.com/daijro/camoufox) — the C++-patched,
anti-fingerprint Firefox — into a daily-driver privacy browser: isolated
profiles with deterministic fingerprints, per-profile Tor circuits or
custom proxies with silent authentication, uBlock Origin via enterprise
policy, vertical tabs, and a lightweight stdlib-only Python launcher.
No Playwright, no automation server: the launcher execs the browser binary
directly with `--profile` and a `CAMOU_CONFIG` environment.

> **Status: v0.1.1, unaudited.** This is a launcher and configuration layer,
> not a new browser engine and not a security product. Read
> [Limitations](#limitations-read-this) before trusting it with anything
> sensitive. For high-risk anonymity, use **Tor Browser** — it is safer
> than this, by design.

## Architecture

```
dost/
├── launcher/                  # Python 3.10+, stdlib only
│   ├── cli.py                 # init / profile / tor / doctor / vault / gui
│   ├── profiles.py            # isolated profiles, template seeding, launch
│   ├── fingerprint.py         # deterministic CAMOU_CONFIG from a seed
│   ├── engine.py              # locate Camoufox binary (never downloads it)
│   ├── proxy_router.py        # local forwarder, silent proxy auth
│   ├── tor_manager.py         # spawn/monitor tor, per-profile circuits
│   ├── vault.py               # encrypted profile-metadata store
│   ├── hibernation.py         # SIGSTOP/SIGCONT idle profiles (POSIX)
│   └── gui.py                 # minimal tkinter profile picker
├── profile_template/
│   ├── user.js                # leak prevention, telemetry off, vertical tabs
│   └── chrome/userChrome.css  # compact dark UI
├── distribution/
│   └── policies.json          # uBlock Origin force-install, telemetry off
└── tests/                     # unittest, stdlib only
```

Data lives in `~/.dost/` (override with `$DOST_HOME` or
`--home`): profile metadata, per-profile Firefox directories, tor data,
vault file. Nothing personal is stored in this repo.

## Install

Requirements: Python 3.10+. The browser and tor are **not bundled**:

```bash
# 1. Camoufox browser (official pip package fetches the paired build)
pip install -U "camoufox[geoip]"
python3 -m camoufox fetch

# 2. Optional but recommended: real AES-256-GCM for the vault
pip install cryptography

# 3. Optional: Tor (Debian/Ubuntu shown; macOS: brew install tor)
sudo apt install tor
```

Then clone this repo and run the launcher from its root. Optionally copy
`distribution/policies.json` into a `distribution/` folder **next to the
Camoufox binary** (Firefox enterprise-policy location) to force-install
uBlock Origin and disable telemetry/updates — verify at `about:policies`.
The launcher does not modify your browser install directory for you.

## Quickstart

```bash
python3 -m launcher init
python3 -m launcher doctor                       # check binary/tor/profiles
python3 -m launcher profile create work --proxy tor
python3 -m launcher profile create personal --os windows
python3 -m launcher profile create shop --proxy custom \
    --proxy-url "http://user:pass@proxy.example.com:8080"
python3 -m launcher profile list
python3 -m launcher profile fingerprint work     # show generated identity
python3 -m launcher profile launch work          # foreground; Ctrl+C stops
python3 -m launcher gui                          # minimal tkinter picker
python3 -m launcher vault export                 # encrypted metadata backup
```

Launch is foreground by default: the launcher supervises the proxy
forwarder / tor daemon for the browser's lifetime and cleans up on exit.

## Feature status (blueprint → reality)

| Blueprint feature | Status |
|---|---|
| Isolated profiles, deterministic fingerprints | **Implemented** — per-profile dir + seeded `CAMOU_CONFIG_1..N` (OS, UA/platform, WebGL pair, screen, locale/timezone, fonts, canvas/audio seeds). Small hand-built identity set, *not* a statistical fingerprint model like Camoufox's fpgen. |
| Per-profile Tor circuits (`IsolateSOCKSAuth`) | **Implemented** — one local tor; the local forwarder presents stable per-profile SOCKS5 credentials to Tor (browser → forwarder → Tor), so isolation does not depend on Firefox SOCKS-auth prefs. |
| Zero IP/DNS/WebRTC leaks | **Partial** — `socks_remote_dns=true`, WebRTC disabled, DNS prefetch/predictor off in `user.js`. Not independently leak-tested; verify yourself (e.g. dnsleaktest, browserleaks) before relying on it. |
| Silent custom-proxy authentication | **Implemented** — local loopback forwarder injects `Proxy-Authorization` (HTTP upstream) or does SOCKS5 user/pass auth (SOCKS5 upstream), handles CONNECT. HTTP/1.1 only. |
| uBlock Origin built-in | **Partial** — `policies.json` force-installs it from addons.mozilla.org, but you must place the file next to the binary yourself; nothing is vendored. |
| Vertical tabs, workspaces, clean UI | **Partial** — `sidebar.verticalTabs` + compact dark `userChrome.css`. No workspaces implementation beyond Firefox's own. |
| Low RAM / hibernation | **Partial** — `browser.tabs.unloadOnLowMemory` set; SIGSTOP/SIGCONT suspend of idle profiles (POSIX only, idle = launcher inactivity, not real focus). No disk-snapshot hibernation. |
| Encrypted vault | **Partial** — AES-256-GCM + scrypt when `cryptography` is installed; otherwise an unaudited stdlib fallback (HMAC-SHA256-CTR + encrypt-then-MAC) with a loud warning. Encrypts profile *metadata* only, not profile directories. |
| Desktop GUI (Tauri/PySide) | **Roadmap** — v0.1 has CLI + minimal tkinter picker. |

## How Camoufox launching works here (verified facts)

- The pip `camoufox` package fetches the paired browser build with
  `python3 -m camoufox fetch`; its data dir is `~/.cache/camoufox` on Linux
  (`camoufox path` prints it). This launcher searches there, plus
  `$CAMOUFOX_PATH` / `$CAMOUFOX_EXECUTABLE_PATH` and `./engine/camoufox/`.
- Fingerprint config reaches the browser as JSON in chunked env vars
  `CAMOU_CONFIG_1`, `CAMOU_CONFIG_2`, … concatenated by the browser's
  MaskConfig. Known key families: `navigator.*`, `screen.*`,
  `headers.Accept-Language`, `canvas:aaOffset`.
- `distribution/policies.json` next to the binary is Firefox's enterprise
  policy mechanism; `DisableTelemetry`, `ExtensionSettings` with
  `force_installed` + AMO `install_url`, etc. are real policy names.

Sources (checked Dec 2026):
[Camoufox repo & per-context docs](https://github.com/daijro/camoufox/blob/main/docs/per-context-patches.md),
[camoufox on PyPI](https://pypi.org/project/camoufox/0.5.9b6/),
[DeepWiki: CAMOU_CONFIG encoding](https://deepwiki.com/daijro/camoufox/4.4-environment-variable-encoding),
[Mozilla policy templates](https://git.p6c8.net/policy-templates.git/blobdiff/003af6ce207f8e0b5efd7d6f5861629360d315c2..HEAD:/README.md).

**TODO/verify on your build:** exact `CAMOU_CONFIG` keys for
timezone/locale/fonts/audio (unknown keys are expected to be ignored, but
confirm against your build's `properties.json`); UA Firefox version vs.
engine version (`--os`/profile
`firefox_version`); `userChrome.css` selectors across Firefox releases.

## Limitations (read this)

- **Not audited.** No security review, no leak-test suite, no fuzzing.
- **Fingerprinting is an arms race.** A deterministic identity makes a
  profile *consistent*, not *invisible*; a rare-but-stable fingerprint can
  itself be a tracking identifier. Camoufox's own statistical generation
  (fpgen) is more realistic than this launcher's small identity set.
- **Not Tor Browser.** No fingerprint uniformity across users, no
  first-party isolation guarantees, no onion-service hardening. High-risk
  use → Tor Browser.
- **Vault scope.** Metadata only; profile directories (cookies, history)
  rely on your OS/disk encryption. Stdlib-fallback crypto is unaudited;
  install `cryptography`. The vault file is written `0o600` on POSIX
  (best-effort on Windows).
- **Plaintext proxy credentials.** Custom-proxy URLs (including any
  password) are stored in plaintext in `~/.dost/profiles.json` — the CLI
  warns when you create such a profile. `dost vault export` writes an
  encrypted copy, but the live profiles.json remains plaintext in v0.1.x;
  protect `~/.dost` with disk encryption and OS account security.
- **Proxy forwarder** is a loopback convenience, HTTP/1.1 only; do not
  expose it beyond 127.0.0.1.
- **Updates are disabled by policy template** (`DisableAppUpdate`) so the
  engine doesn't change under your fingerprints — that also means *you*
  must update Camoufox manually and promptly for security fixes.

## Roadmap

From an external review of v0.1.0 (thanks — the critical bugs it found are
fixed in v0.1.1):

- GeoIP-aligned timezone/locale matching the active proxy exit IP, and
  Camoufox statistical fingerprint generation (fpgen) instead of the
  small hand-built identity pool.
- Dashboard GUI (proxy editing, hibernation toggles) beyond the minimal
  tkinter picker; Tauri/PySide still under consideration.
- Built-in IP/DNS/WebRTC leak check.
- Windows hibernation via Job Objects (suspend/resume are POSIX-only;
  `profile suspend`/`resume` CLI commands exist for POSIX).

## Legal / ethical use

Use this for privacy, research, development, and managing your own
accounts/profiles. Respect the terms of service of sites you visit and the
laws that apply to you; do not use it for fraud, spam, credential stuffing,
or evading bans for abuse. The authors are not responsible for misuse.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE). Camoufox, Firefox, Tor, and uBlock Origin are
separate projects under their own licenses; none are bundled here.
