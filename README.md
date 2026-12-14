# Dost

**Dost** — A privacy browser
that's on your side.

Dost turns [Camoucat](https://github.com/daijro/camoucat) (formerly Camoufox) — the C++-patched,
anti-fingerprint Firefox — into a daily-driver privacy browser: isolated
profiles with deterministic fingerprints, per-profile Tor circuits or
custom proxies with silent authentication, uBlock Origin via enterprise
policy, vertical tabs, and a lightweight stdlib-only Python launcher.
No Playwright, no automation server: the launcher execs the browser binary
directly with `--profile` and a `CAMOU_CONFIG` environment.

> **Status: v0.3.5, unaudited.** This is a launcher and configuration layer,
> not a new browser engine and not a security product. Read
> [Limitations](#limitations-read-this) before trusting it with anything
> sensitive. For high-risk anonymity, use **Tor Browser** — it is safer
> than this, by design.

## Architecture

```
dost/
├── launcher/                  # Python 3.10+, stdlib only
│   ├── cli.py                 # setup / profile / cookies / tor / doctor / vault / gui
│   ├── profiles.py            # isolated profiles, tags/notes, clone, launch
│   ├── fingerprint.py         # deterministic CAMOU_CONFIG from a seed
│   ├── geoip.py               # exit-IP timezone/locale auto-match
│   ├── engine.py              # locate Camoufox binary
│   ├── setup.py               # zero-setup: engine fetch, policies, verified Tor
│   ├── proxy_router.py        # local forwarder, silent auth, HTTP/1.1 keep-alive
│   ├── tor_manager.py         # spawn/monitor tor, per-profile circuits
│   ├── vault.py               # encrypted store (proxy credentials live here)
│   ├── cookies.py             # cookie import/export (JSON + Netscape)
│   ├── hibernation.py         # suspend/resume profile trees (POSIX + Windows)
│   ├── dostpack.py            # encrypted .dostpack export/import (zero-knowledge sync)
│   ├── stealth.py             # pre-launch Stealth Score 0-100 (honest breakdown)
│   ├── routing.py             # URL-to-profile routing rules
│   ├── ram.py                 # live RAM per profile process tree
│   └── gui.py                 # dark tkinter dashboard (stdlib only)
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

## Install (zero-setup)

Requirements: Python 3.10+ (or the release .exe on Windows). One command
fetches everything from official sources:

```bash
python3 -m launcher setup
```

That downloads the Camoucat engine directly (no Python needed for
Dost.exe; from source it pip-installs `camoucat[geoip]` into a venv).
The release download itself is just Dost.exe (~16 MB). On first run,
setup downloads the engine from Dost's slim mirror (the
`mirror-latest` release tag): Camoucat stripped of debug symbols
(`*.pdb`/`*.dbg`) and Mozilla crash-reporter/updater bloat, re-packed
as `camoucat-<platform>.tar.xz`, plus Tor bundles -- each with a
`.sha256` verified before extracting, downloaded resumably
(`.part` + HTTP Range) so a dropped slow connection resumes instead
of restarting. The upstream engine zip is ~1.24 GB; the stripped
`.tar.xz` should be far smaller, but the exact size is only known
after the first mirror run -- we don't claim a number we haven't
measured. This avoids the unauthenticated api.github.com
60-requests/hour rate limit and upstream rename/move breakage;
platforms without a mirrored asset fall back to the previous
per-release mirror zip, then the official upstream source
(`DOST_NO_MIRROR=1` forces upstream, `DOST_MIRROR_BASE` points at a
fork / future dost-engine repo). Camoucat is MPL-2.0, Tor BSD-3-Clause.
(When a separate `aminafd/dost-engine` mirror repo exists, switching
is one line: point `MIRROR_BASE` in `launcher/setup.py` -- or set
`DOST_MIRROR_BASE` -- at its `releases/download/latest`; until then
the default stays this repo's `mirror-latest` tag.)
The Windows release ships two executables from the same entry point:
`Dost.exe` is the double-click GUI (windowed build, no black
command-prompt window behind the dashboard; first-run setup shows a
download progress bar), and `DostCLI.exe` is the console build for
terminal use (`DostCLI.exe doctor`, `DostCLI.exe profile list`).
`Dost.exe` with CLI arguments runs the command silently -- use
`DostCLI.exe` when you want to see output. Both are unsigned, so
Windows SmartScreen shows a one-time "Windows protected your PC ->
More info -> Run anyway" prompt until the binaries are code-signed.
Setup extracts the engine to `%USERPROFILE%\.dost\engine`
(`<DOST_HOME>/engine`), which Dost searches recursively on every
startup, so later launches start immediately with no re-download.
copies `distribution/policies.json` next to the engine binary (Firefox
enterprise-policy location; force-installs uBlock Origin, disables
telemetry/updates — verify at `about:policies`), and downloads a pinned
Tor Expert Bundle into `~/.dost/tor-bundle`, verifying its SHA256
against Tor Project's `sha256sums-signed-build.txt` over HTTPS before
extracting. The GUI offers the same setup on first run, and first
launch / first Tor use auto-fetch what's missing (`DOST_AUTO_SETUP=0`
disables all of this). The browser and Tor are downloaded, **not
bundled** in this repo or the exe.

Optional but recommended: `pip install cryptography` for real
AES-256-GCM vault encryption.

## Quickstart

```bash
python3 -m launcher init
python3 -m launcher doctor                       # check binary/tor/profiles
python3 -m launcher profile create work --proxy tor
python3 -m launcher profile create personal --os windows
export DOST_VAULT_PASSPHRASE="your passphrase"   # encrypts proxy credentials
python3 -m launcher profile create shop --proxy custom \
    --proxy-url "proxy.example.com:8080:user:pass" --tags ads,eu --notes main
python3 -m launcher profile list
python3 -m launcher profile test shop            # exit IP/country/latency
python3 -m launcher profile clone shop shop2 --copy-session
python3 -m launcher cookies export shop --output cookies.json
python3 -m launcher cookies import shop2 --input cookies.json
python3 -m launcher profile fingerprint work     # show generated identity
python3 -m launcher profile launch work          # foreground; Ctrl+C stops
python3 -m launcher profile create clean --proxy tor_then_proxy \
    --proxy-url "resi.example.com:1080:user:pass"  # Tor -> residential exit
python3 -m launcher profile score clean          # Stealth Score 0-100
python3 -m launcher burner                       # ephemeral, shredded on exit
python3 -m launcher profile export-pack shop --output shop.dostpack
python3 -m launcher route add bank.example.com work
python3 -m launcher route default burner
python3 -m launcher open https://bank.example.com/login
python3 -m launcher gui                          # dashboard
python3 -m launcher vault export                 # encrypted metadata backup
```

Launch is foreground by default: the launcher supervises the proxy
forwarder / tor daemon for the browser's lifetime and cleans up on exit.

## Why Dost (vs subscription profile browsers)

Tools like 1Browser, GoLogin and AdsPower are capable, but typically
closed-source, cloud-synced and subscription-gated, with free tiers
limiting profile counts. Dost takes the opposite position:

| | Dost | Typical subscription tools |
|---|---|---|
| Source | 100% open-source (Apache-2.0) | Closed-source |
| Data location | Local only, in `~/.dost` | Cloud-synced accounts |
| Encryption | Your own vault passphrase; proxy credentials encrypted at rest | Vendor-managed |
| Profiles | Unlimited, free | Tiered by plan |
| Tor isolation | Built in, free, per-profile circuits | Usually absent |
| Cost | Free | Subscription |

The trade-off is honest: Dost is unaudited, has no cloud sync/team
features, and its fingerprint set is smaller than commercial statistical
generators. If you need those, a commercial tool may fit better.

## Feature status (blueprint → reality)

| Blueprint feature | Status |
|---|---|
| Isolated profiles, deterministic fingerprints | **Implemented** — per-profile dir + seeded `CAMOU_CONFIG_1..N` (OS, UA/platform, WebGL pair, screen, locale/timezone, fonts, canvas/audio seeds). Small hand-built identity set, *not* a statistical fingerprint model like Camoufox's fpgen. |
| Per-profile Tor circuits (`IsolateSOCKSAuth`) | **Implemented** — one local tor; the local forwarder presents stable per-profile SOCKS5 credentials to Tor (browser → forwarder → Tor), so isolation does not depend on Firefox SOCKS-auth prefs. |
| Zero IP/DNS/WebRTC leaks | **Partial** — `socks_remote_dns=true`, WebRTC disabled, DNS prefetch/predictor off in `user.js`. Not independently leak-tested; verify yourself (e.g. dnsleaktest, browserleaks) before relying on it. |
| Silent custom-proxy authentication | **Implemented** — local loopback forwarder injects `Proxy-Authorization` (HTTP upstream) or does SOCKS5 user/pass auth (SOCKS5 upstream), handles CONNECT, HTTP/1.1 keep-alive with auth re-injected on every request. Paste formats: URL or `host:port:user:pass`. |
| uBlock Origin built-in | **Implemented via setup** — `dost setup` copies `policies.json` next to the engine; it force-installs uBlock Origin from addons.mozilla.org. Nothing is vendored. |
| Vertical tabs, workspaces, clean UI | **Partial** — `sidebar.verticalTabs` + compact dark `userChrome.css`. No workspaces implementation beyond Firefox's own. |
| Low RAM / hibernation | **Partial** — `browser.tabs.unloadOnLowMemory` set; suspend/resume of the whole browser process tree: SIGSTOP/SIGCONT process groups on POSIX, NtSuspendProcess tree suspend on Windows (idle = launcher inactivity, not real focus). No disk-snapshot hibernation; Job Objects are future work. |
| Encrypted vault | **Implemented for credentials** — custom-proxy usernames/passwords are stored only in the encrypted vault when a passphrase is set (`DOST_VAULT_PASSPHRASE` or GUI unlock); legacy plaintext migrates on first unlocked load. AES-256-GCM + scrypt when `cryptography` is installed; otherwise an unaudited stdlib fallback with a loud warning. Profile directories themselves are not encrypted. |
| Desktop GUI | **Implemented (tkinter dashboard)** — profile table with tags/notes, create/edit/clone/delete dialogs, paste-proxy field, Test Proxy (exit IP/country/latency), Check Leak (exit IP + in-browser leak-test page; DNS/WebRTC can only be fully judged inside the browser). Stdlib only, no CustomTkinter/PySide dependency. |
| GeoIP auto-match | **Implemented** — before launch, exit IP/country/timezone are looked up through the profile's own forwarder and timezone/locale/Accept-Language are aligned for that launch (cached per profile). Lookup failure never blocks launch. Endpoint configurable (`DOST_GEOIP_ENDPOINT`); offline MaxMind DB preferred when `maxminddb` + `DOST_GEOIP_DB` are present. |
| Cookie/session tools | **Implemented** — clone profiles (fresh seed, optional cookies/session copy), cookie export/import JSON + Netscape via `cookies.sqlite` (browser must be closed for import). |
| Zero-setup | **Implemented** — `dost setup` / GUI first-run / first-launch auto-fetch: engine, policies, pinned checksum-verified Tor Expert Bundle. |

| Proxy chaining | **Implemented** — `tor_then_proxy`: Browser → Tor (per-profile circuit) → custom proxy → site (ISP sees Tor, site sees clean proxy IP, not a flagged Tor exit). `proxy_then_tor`: Tor itself egresses via the custom proxy (`--Socks5Proxy`/`--HTTPSProxy`; ISP sees only the proxy, proxy sees a Tor entry). Credentials presented at every hop. |
| Kill switch | **Implemented, default on for proxied profiles** — pre-flight gate before launch (exit IP ≠ real IP, GeoIP timezone alignment, remote DNS by construction; failed direct-IP lookup warns, does not block) and mid-session forwarder block (503, auto-recover) if the upstream drops. `--force` overrides the gate. |
| Burner mode | **Implemented** — `dost burner` / GUI 🔥: fresh fingerprint seed + fresh Tor circuit credentials + temp profile dir, never in profiles.json, overwritten + deleted on exit. SSD/CoW overwrite limits documented. |
| .dostpack sync | **Implemented** — encrypted (vault AES-256-GCM/scrypt, your passphrase) bundle of profile + seed + cookies + proxy credentials. Sync the file via Syncthing/Drive/USB; no vendor cloud, no plaintext metadata. |
| Stealth Score + URL routing | **Implemented** — 0–100 pre-launch score with per-check breakdown; JA4/TLS and in-browser DNS/WebRTC explicitly *not scored* (cannot verify locally). Routing rules (`dost route`, `dost open <url>`, GUI editor): domain → profile, unknown → default/burner. |
| Dark UI + RAM controls | **Implemented (stdlib ttk dark theme, no new dependency)** — status dots, live RAM per active profile, Hibernate/Wake per profile. |

## Feature switches (you choose on/off)

Optional features are user-choice switches in `~/.dost/settings.json`
(GUI **Settings** button, or CLI below). Environment variables
`DOST_FEATURE_<NAME>=0/1` override for one run.

| Feature | Default | What it does |
|---|---|---|
| `automation_api` | **off** | `dost serve --port 9222 --token <required>`: loopback-only REST supervisor (`GET /profiles`, `GET /status`, `POST /profiles/<name>/start\|stop`), bearer token required, launches go through the full pipeline (forwarder/Tor/kill switch/receipts). Playwright `wsEndpoint` is honestly `null` for now: upstream `launch_server` needs the Python camoufox/playwright packages (zero-setup is binary-only) and cannot serve a persistent profile context. Start returns pid + forwarder port + reason. |
| `split_tunneling` | **off** | Per-site routes inside one profile/window: `dost profile split <name> add bank.com direct`, `... add shop.example proxy`, `... add forum tor` (GUI **Split Rules**). First match wins; unmatched sites use the profile proxy mode. Kill-switch block applies to proxied routes; explicit `direct` rules stay direct by your choice. |
| `launch_receipts` | **on** | Hash-chained append-only log per profile in `~/.dost/receipts/<profile>.jsonl`: launch/exit, kill-switch pass/block, exit IP/geo, engine stamp, seed *hash* (never seed/credentials). `dost receipts <name> [--verify] [--export file]`. Tamper-evident, not tamper-proof: keep an exported copy elsewhere to anchor it. Burner writes no receipts (zero-trace). |
| `kill_switch` | **on** | Default for newly created profiles; each profile's own setting applies at launch. |

```bash
dost settings list
dost settings set automation_api on
dost settings set split_tunneling off
```

## Proxy chaining, honestly

```
tor_then_proxy:  Browser -> forwarder -> Tor -> custom proxy -> site
                 ISP sees: Tor.  Site sees: custom proxy IP.
                 Proxy sees: a Tor exit connecting to it.
proxy_then_tor:  Browser -> forwarder -> Tor -(via custom proxy)-> Tor network -> site
                 ISP sees: custom proxy.  Proxy sees: Tor entry connection.
                 Site sees: Tor exit IP.
```

`proxy_then_tor` is configured inside Tor itself because a remote
proxy cannot reach your local Tor daemon. Neither mode is Tor
Browser; chaining changes who sees what, it does not add Tor
Browser's fingerprint uniformity or first-party isolation.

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
- **Proxy credentials need a passphrase to be encrypted.** With
  `DOST_VAULT_PASSPHRASE` set (or GUI vault unlock), credentials live
  only in the encrypted vault and legacy plaintext migrates
  automatically. Without a passphrase they remain plaintext in
  `profiles.json` and Dost warns loudly — set a passphrase.
- **Proxy forwarder** is a loopback convenience, HTTP/1.1 only; do not
  expose it beyond 127.0.0.1.
- **Kill switch limits.** The gate checks exit-vs-real IP and timezone
  alignment at launch and blocks (503) when the first hop drops
  mid-session; it cannot see inside the browser (WebRTC/DNS live
  behaviour still needs an in-browser leak test), and a proxy that
  stays up but starts logging/misbehaving is undetectable locally.
- **Burner shredding** overwrites then deletes the temp profile;
  on SSDs and copy-on-write filesystems that is not a guarantee of
  physical erasure. Full-disk encryption is the real protection.
- **Stealth Score** scores only locally verifiable checks; JA4/TLS
  and canvas/WebGL are engine properties and are listed as not
  scored rather than faked.
- **Windows GUI/hibernation/RAM** are logic- and mock-tested plus CI;
  not yet exercised on a real Windows desktop by the authors.
- **Updates are disabled by policy template** (`DisableAppUpdate`) so the
  engine doesn't change under your fingerprints — that also means *you*
  must update Camoufox manually and promptly for security fixes.

## Roadmap

v0.3.0 implemented the standout-features list: proxy chaining both
ways, kill switch, burner mode, .dostpack sync, Stealth Score, URL
routing, dark UI with live RAM + Hibernate/Wake. Remaining:

- Camoufox statistical fingerprint generation (fpgen) instead of the
  small hand-built identity pool.
- Windows Job Objects for hibernation (NtSuspendProcess tree suspend
  ships now).
- GPG verification of the Tor sums file (HTTPS + pinned version +
  SHA256 ships now).
- Bulk proxy import (one profile per line) in the GUI.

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

Apache License 2.0 — see [LICENSE](LICENSE). Camoufox, Firefox, Tor, and uBlock Origin are
separate projects under their own licenses; none are bundled here.
