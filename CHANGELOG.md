# Changelog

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
