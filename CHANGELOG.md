# Changelog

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
