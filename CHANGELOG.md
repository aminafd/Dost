# Changelog

## v0.3.3 - 2026-12-14

Engine/Tor mirroring on Dost's own GitHub releases:
- CI fetches official Camoucat (win64 + linux64) and Tor Expert
  Bundle (win64 + linux64 + linux-arm64) archives during the release
  build, verifies upstream SHA256 (GitHub release digest / Tor
  sha256sums), and attaches them unmodified with .sha256 files.
- setup.py downloads from releases/latest/download first (no
  api.github.com call, no 60/hr rate limit, immune to upstream
  renames), verifies the attached .sha256, and falls back to the
  official upstream source on mirror 404. Checksum mismatch is a
  hard refusal, never a silent fallback. DOST_NO_MIRROR=1 /
  DOST_MIRROR_BASE override.

## v0.3.0 - 2026-12-14

Standout-features release + every critical/minor bug from the v0.2.0
review fixed (all claims verified real against the code). Stdlib-only
core kept; no new dependencies.

Bug fixes:
- Frozen Dost.exe setup: sys.executable is Dost.exe under PyInstaller,
  so ensure_engine now uses a system Python found on PATH for
  pip/camoufox fetch, or fails with actionable CAMOUFOX_PATH
  instructions. macOS policies path is Contents/Resources/distribution;
  tar extraction falls back safely (member validation) on old Pythons.
- Windows hibernation: HANDLE restype/argtypes set (no 64-bit
  truncation); suspend is best-effort per process with rollback on
  root failure (never half-frozen); close() terminates the whole
  tree children-first instead of orphaning GPU/content children.
- Clone while vault locked is blocked for credential-bearing profiles
  (shared proxy_credential_ref could wipe the other profile's secret
  on delete; delete is now also refcount-guarded). update() switching
  custom->tor/none deletes the orphaned vault secret.
- GUI: clearing the proxy field in Edit actually clears it;
  Check Leak is one popup and Yes launches the checked profile;
  vault unlock verifies by decrypting even with nothing to migrate.
- Keep-alive: response version decides upstream close (HTTP/1.0
  upstreams); idle-closed upstream sockets reconnect + replay once;
  101 Switching Protocols preserves Upgrade headers and switches to
  raw relay. Duplicate Content-Length forwarding fixed.
- Minor: cookies import --input required; vault export counts
  profiles; cookie export copies -wal/-shm; Netscape bad expiry
  tolerated; GeoIP https endpoints via CONNECT+TLS and Host header
  carries non-default ports.

Features:
- Proxy chaining per profile: tor_then_proxy (Browser->Tor->custom
  proxy->site; clean exit IP) and proxy_then_tor (Tor egresses via
  custom proxy; ISP sees only the proxy). Auth at every hop.
- Kill switch (default on, proxied profiles): pre-flight leak gate
  (exit != real IP, timezone alignment, remote DNS by construction;
  direct-lookup failure warns) + mid-session 503 block with
  auto-recovery when the upstream drops. --force overrides the gate.
- Burner mode: fresh seed + fresh Tor circuit + temp profile,
  shredded on exit, never registered. CLI `dost burner`, GUI button.
- .dostpack encrypted export/import (profile+seed+cookies+proxy
  credentials under your passphrase; sync via Syncthing/Drive/USB,
  zero vendor trust, no plaintext metadata).
- Stealth Score 0-100 with honest breakdown (JA4/TLS not scored --
  cannot verify locally) + URL-to-profile routing (`dost route`,
  `dost open`, GUI editor; unknown links can default to burner).
- Modern dark UI (stdlib ttk, no CustomTkinter/PySide): status dots,
  live RAM per active profile, Hibernate/Wake buttons.
- Tests: 80 (was 52).

## v0.2.0 - 2026-12-14

Competitive release (vs 1Browser/GoLogin/AdsPower review): UX, GeoIP,
Windows parity, zero-setup. Stdlib-only core kept; optional deps
(`cryptography`, `maxminddb`) degrade gracefully.

- GUI dashboard (tkinter): profile table with proxy/tags/notes,
  create/edit/delete/clone dialogs, paste-proxy field
  (`host:port:user:pass` and URL forms, parser shared with CLI),
  Test Proxy (exit IP/country/latency), Check Leak (exit IP + offer to
  open in-browser leak-test page; DNS/WebRTC judged in-browser),
  vault unlock, first-run setup prompt. Launch cleanup guarantees kept.
- Encrypted proxy credentials: usernames/passwords move out of
  plaintext profiles.json into the vault when a passphrase is available
  (`DOST_VAULT_PASSPHRASE` / GUI unlock); legacy plaintext migrates on
  first unlocked load; without a passphrase profiles keep working with
  a loud warning.
- GeoIP auto-match (`launcher/geoip.py`): exit IP/country/timezone via
  the profile's own forwarder before launch; timezone/locale/
  Accept-Language aligned per launch, cached per profile; failure never
  blocks launch. Configurable endpoint; offline MaxMind preferred when
  available. `--no-geoip` / `DOST_GEOIP=0` disables.
- Windows hibernation parity: Toolhelp32 process-tree enumeration +
  NtSuspendProcess/NtResumeProcess via ctypes; POSIX killpg unchanged.
  Job Objects remain future work.
- Keep-alive relay: HTTP/1.1 persistent connections parsed/framed per
  request (Content-Length + chunked), Proxy-Authorization re-injected
  on EVERY request, Connection: close honoured from either side,
  ambiguous framing falls back to close-relay. CONNECT unchanged.
- Zero-setup (`dost setup`, GUI first-run, first-launch/first-Tor
  auto-fetch; `DOST_AUTO_SETUP=0` disables): pip camoufox[geoip] +
  fetch, policies.json copied next to engine, pinned Tor Expert Bundle
  16.0.4 downloaded to ~/.dost/tor-bundle with SHA256 verified against
  Tor Project's signed-build sums over HTTPS (no GPG verification).
- Cookie/session tools: profile clone (fresh seed, tags/notes/proxy,
  optional cookies/session copy), cookie export/import JSON + Netscape
  via cookies.sqlite (browser closed for import).
- Tags/notes on profiles; CLI `profile edit/clone/test`, `cookies`,
  `setup`.
- Tests: 52 (was 28).

## v0.1.1 - 2026-12-14

Bug-fix release from an external review of v0.1.0 (all claims verified
against the code; all were real).

- Tor/custom detach refused: detached launch previously killed the tor
  daemon/forwarder in the cleanup finally-block, leaving a dead proxy.
- Tor circuit isolation no longer relies on Firefox SOCKS-auth prefs:
  browser -> local forwarder -> Tor, forwarder presents per-profile
  SOCKS5 credentials (IsolateSOCKSAuth).
- GUI: launch-error dialog no longer NameErrors on the deleted except
  variable; launch threads are non-daemon, window close is blocked while
  a supervised browser runs so tor/forwarder cleanup cannot be skipped.
- Proxy forwarder: injects `Connection: close` (one request per
  connection; keep-alive reuse bypassed auth injection and could hang),
  percent-decodes upstream credentials, clears the 30s handshake timeout
  before relay (idle CONNECT/WebSocket tunnels), closes the socket on
  SOCKS5 handshake failure.
- Hibernation: profile registered while the browser runs (on_started
  callback) instead of after exit; browser launched in its own
  session/process group and suspend/resume signal the whole group
  (POSIX; Windows documented limitation). New CLI:
  `profile suspend` / `profile resume`.
- Tor manager: timeout/early-exit kills the process (no orphan), tor
  output captured to `~/.dost/tor.log`, log tail included in errors.
- Vault: file written 0o600 (POSIX), unknown cipher names rejected.
  CLI warns that custom-proxy credentials sit in plaintext profiles.json.
- CLI: VaultError (wrong passphrase) is a clean error, no traceback.
- user.js: user prefs below the managed block are preserved across
  launches instead of being erased.
- Tests: 28 (was 16), including regression tests for every fix above.

## v0.1.0 - 2026-12-14

Initial release.

- Stdlib-only Python launcher (CLI + minimal tkinter GUI).
- Isolated profiles with deterministic seeded CAMOU_CONFIG fingerprints.
- Per-profile proxy modes: none / Tor (IsolateSOCKSAuth dummy credentials)
  / custom via local auth-injecting forwarder (HTTP + SOCKS5 upstream,
  CONNECT support).
- profile_template: hardened user.js, compact dark userChrome.css,
  vertical tabs.
- distribution/policies.json: uBlock Origin force-install, telemetry and
  app-update policies (manual placement next to the binary).
- Encrypted metadata vault (AES-256-GCM if `cryptography` installed,
  documented unaudited stdlib fallback otherwise).
- POSIX idle-profile suspend/resume (SIGSTOP/SIGCONT).
- 16 unittest tests.


## License change

Dost is now licensed under the Apache License 2.0 (previously MIT).

## v0.3.1 — Oracle server audit fixes (2026-12-14)
- Camoufox renamed Camoucat: engine discovery searches camoucat cache/binary, newest version wins.
- Tor Expert Bundle libraries found via LD_LIBRARY_PATH/DYLD_LIBRARY_PATH.
- Profile test: 30s timeout + one retry on warm Tor circuit; clean CLI errors.
- Verified live: 81 tests on ARM64, Tor circuit isolation (different exit
  countries per profile), Stealth Score 96/100, kill-switch block + burner
  shred, encrypted .dostpack round-trip with no plaintext.

## v0.3.2 — non-expert UX (2026-12-14)
- Dost.exe needs NO Python: direct Camoucat release-archive download
  (GitHub API asset selection, SHA256 verified when metadata provides
  it); WindowsApps fake-python alias ignored in fallback search.
- PEP 668: source setup auto-creates ~/.dost/venv.
- camoufox -> camoucat migration (install, hints, UI); CAMOU_CONFIG
  still documented upstream, CAMOUCAT_CONFIG also set.
- First-launch auto-setup complete: engine + policies + Tor;
  kill-switch gate retries once on slow first Tor circuit.
- GUI: setup progress in status bar + human summary, launch status
  messages, friendly no-selection prompts, first row auto-selected.
- Release workflow reads __version__ (auto tag/name/notes).
