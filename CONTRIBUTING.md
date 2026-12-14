# Contributing

Thanks for helping. Ground rules:

- Stdlib-only Python 3.10+ for the launcher; optional deps must degrade
  gracefully and be documented.
- No bundled browser/tor binaries, no committed profiles or secrets.
- Honesty over marketing: README feature claims must match the code;
  mark partial features as partial; conservative security claims only.
- Add/extend unittest tests for behaviour changes:
  `python3 -m unittest discover -s tests -v`
- Small, focused pull requests with a clear description of what was
  verified (and what was not, e.g. untested on Windows/macOS).
