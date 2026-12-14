// Dost - per-profile user.js template.
// Copied into each new profile. The launcher appends a managed block with
// proxy prefs at launch time; your edits above that block are preserved.
//
// Note: Camoufox spoofs fingerprint surfaces at C++ level via CAMOU_CONFIG.
// We deliberately do NOT enable privacy.resistFingerprinting here: it
// overrides surfaces Camoufox already handles and can create inconsistencies
// between the two layers. Verify on your build if you change this.

// --- Network / leak prevention ---
user_pref("network.proxy.socks_remote_dns", true);   // DNS through proxy/Tor
user_pref("media.peerconnection.enabled", false);    // WebRTC off (IP leak)
user_pref("media.peerconnection.ice.no_host", true);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.prefetch-next", false);
user_pref("network.predictor.enabled", false);

// --- Telemetry / studies / crash reporting off ---
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("app.shield.optoutstudies.enabled", false);
user_pref("browser.discovery.enabled", false);
user_pref("breakpad.reportURL", "");

// --- Fingerprinting surface reduction (non-conflicting) ---
user_pref("dom.battery.enabled", false);
user_pref("dom.gamepad.enabled", false);
user_pref("device.sensors.enabled", false);
user_pref("geo.enabled", false);
user_pref("media.navigator.enabled", false);

// --- Tracking protection ---
user_pref("privacy.trackingprotection.enabled", true);
user_pref("privacy.trackingprotection.socialtracking.enabled", true);
user_pref("network.cookie.cookieBehavior", 5);      // total cookie protection
user_pref("privacy.partition.network_state", true);

// --- Daily-driver UI: vertical tabs + low memory ---
user_pref("sidebar.verticalTabs", true);
user_pref("sidebar.revamp", true);
user_pref("browser.tabs.unloadOnLowMemory", true);
user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true); // userChrome.css
user_pref("browser.compactmode.show", true);

// --- Misc hardening / UX ---
user_pref("browser.safebrowsing.downloads.remote.enabled", false);
user_pref("dom.security.https_only_mode", true);
user_pref("browser.formfill.enable", false);
user_pref("signon.rememberSignons", false);          // use an external password manager
user_pref("browser.startup.homepage", "about:blank");
user_pref("browser.newtabpage.enabled", false);
