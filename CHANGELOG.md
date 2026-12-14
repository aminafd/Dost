# Changelog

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
