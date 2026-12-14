# Dost for Android

GeckoView (Firefox engine) + embedded Tor browser with isolated
profiles, per-profile proxy/Tor, kill-switch pre-flight, Stealth
Score, burner mode, and .dostpack sync compatible with Dost desktop.

## Honest limits
- No Camoucat C++ fingerprint spoofing on Android (no Android build
  exists). GeckoView resistFingerprinting is weaker than desktop.
- One GeckoRuntime per process: switching profiles may need an app
  restart for full storage isolation.
- SOCKS auth prefs may be ignored by GeckoView; per-profile Tor
  circuit isolation in-browser is not yet guaranteed.
- Unsigned APK: sideload install ("allow unknown apps").

Build: GitHub Actions `android.yml`, or locally with JDK 17 +
Android SDK: `cd android && gradle assembleDebug`
