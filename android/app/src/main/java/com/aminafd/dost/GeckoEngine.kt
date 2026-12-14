package com.aminafd.dost

import android.content.Context
import android.util.Log
import org.mozilla.geckoview.GeckoResult
import org.mozilla.geckoview.GeckoRuntime
import org.mozilla.geckoview.GeckoRuntimeSettings
import org.mozilla.geckoview.GeckoSession
import org.mozilla.geckoview.GeckoSessionSettings
import org.mozilla.geckoview.WebExtension
import org.mozilla.geckoview.WebExtensionController
import java.io.File

/**
 * GeckoView engine: one [GeckoRuntime] per profile, configured through a
 * YAML config file (Mozilla's GeckoView automation config format) that
 * sets the profile directory argument and the proxy/privacy prefs for
 * the profile's [ProxyMode].
 *
 * Config file format (per Mozilla's GeckoView docs / `GeckoRuntimeSettings`
 * config-file support, originally for automated tests):
 * ```yaml
 * args:
 *   - --profile
 *   - /data/.../profiles/<name>/gecko
 * prefs:
 *   network.proxy.type: 1
 *   network.proxy.socks_remote_dns: true
 * env:
 *   MOZ_LOG: "nsHttp:3"
 * ```
 * UNCERTAINTY: this format is documented for test automation, not as a
 * stable embedding API. The `args`/`prefs`/`env` top-level keys and
 * `GeckoRuntimeSettings.Builder.configFilePath(...)` are as documented,
 * but if a future GeckoView changes the schema, prefs silently stop
 * applying — which for proxy prefs is a privacy failure, not a cosmetic
 * one. That is why [KillSwitch] verifies the actual exit IP before a
 * profile loads pages, and why MainActivity should keep that gate.
 * Prefs are read once at runtime creation; changing a profile's proxy
 * mode requires a new runtime (see single-runtime caveat below).
 * Likewise `--profile <dir>` is the automation way to relocate the
 * Gecko profile; verify on-device that cookies/storage actually land
 * in `profiles/<name>/gecko/` — if GeckoView ignores the arg, all
 * profiles would share one Gecko data directory and profile isolation
 * is broken even though proxy prefs differ.
 *
 * Single-runtime caveat: GeckoView historically supports ONE
 * [GeckoRuntime] per app process. Creating a second runtime for a
 * different profile in the same process may throw or misbehave
 * depending on version. We cache per profile name and log loudly on a
 * second distinct profile; the safe product behaviour is one profile
 * per process lifetime (restart the app process to switch profiles, as
 * Tor Browser / Fenix do with their single runtime). Returning the
 * *wrong* profile's runtime silently would route traffic through the
 * wrong proxy, so we never do that: a second profile attempts a real
 * second runtime and surfaces any exception to the caller.
 *
 * Proxy-mode mapping (prefs):
 *  - NONE: `network.proxy.type=0` (direct).
 *  - TOR / PROXY_THEN_TOR: SOCKS5 to Tor at 127.0.0.1:9050 with the
 *    per-profile IsolateSOCKSAuth credentials as
 *    `network.proxy.socks_username/password`. For PROXY_THEN_TOR the
 *    upstream hop is configured in Tor itself (TorManager torrc), so
 *    Gecko's view is identical to TOR. Caller must have started Tor
 *    with the upstream: `TorManager.start(context, upstream)`.
 *  - CUSTOM: SOCKS5 prefs for a socks5 upstream, HTTP/HTTPS proxy prefs
 *    for an http upstream.
 *  - TOR_THEN_PROXY: **not fully expressible in prefs.** Gecko takes a
 *    single proxy; chaining Tor -> custom proxy needs a local
 *    forwarder that speaks SOCKS5 to Tor (with profile credentials)
 *    and then the custom proxy protocol — exactly desktop Dost's
 *    `ProxyForwarder`. That forwarder is not part of this layer yet, so
 *    for now this mode points Gecko at Tor only: traffic exits via a
 *    Tor exit node, NOT via the custom proxy's IP. [proxyWarning]
 *    returns a user-visible warning for this mode and [KillSwitch]
 *    verifies the *chained* path, so its exit IP will differ from the
 *    browser's until the forwarder lands. Do not ship TOR_THEN_PROXY
 *    as if it were chained; either hide the mode in UI or land the
 *    forwarder first. (Recommended follow-up, mirroring desktop.)
 *
 * SOCKS credentials caveat: desktop Dost routes through a local
 * forwarder precisely because some Firefox builds ignore
 * `network.proxy.socks_username/password`, silently sharing one Tor
 * circuit across profiles. We set the prefs (harmless if honoured,
 * ignored if not) but cannot guarantee GeckoView presents them; if it
 * does not, profiles share a circuit and [KillSwitch]'s per-profile
 * check circuit may differ from the browser's. The local forwarder
 * follow-up above fixes this too.
 *
 * HTTP proxy auth caveat: there is no pref for HTTP proxy passwords.
 * An authenticated http upstream will trigger Gecko's auth prompt
 * (session PromptDelegate, owned by MainActivity); without one,
 * requests fail. SOCKS5 upstreams carry credentials in prefs and do
 * not prompt.
 *
 * Threading: [createRuntime] must be called on the UI thread
 * (GeckoRuntime.create requirement). It does small file IO (writing the
 * config YAML) inline; keep it that way or move config writing earlier.
 */
object GeckoEngine {

    private const val TAG = "DostGecko"

    /** AMO "latest" XPI endpoint for uBlock Origin. */
    const val UBLOCK_XPI_URL =
        "https://addons.mozilla.org/firefox/downloads/latest/ublock-origin/latest.xpi"
    private const val UBLOCK_ID = "uBlock0@raymondhill.net"

    private val runtimes = mutableMapOf<String, GeckoRuntime>()

    /** Directory holding everything for [profile] (config + Gecko data). */
    fun profileDir(context: Context, profile: Profile): File =
        File(context.filesDir, "profiles/${profile.name}")

    /**
     * User-visible warning if [profile]'s proxy mode cannot be honoured
     * exactly by prefs alone (currently TOR_THEN_PROXY), else null.
     * MainActivity should show this before opening the profile.
     */
    fun proxyWarning(profile: Profile): String? = when (profile.proxyMode) {
        ProxyMode.TOR_THEN_PROXY ->
            "Tor-then-proxy chaining is not wired up on Android yet: " +
                "this profile will exit via Tor only, not via your custom proxy."
        else -> null
    }

    /**
     * Create (or return the cached) runtime for [profile], installing
     * uBlock Origin in the background. Throws IllegalArgumentException
     * for an unparseable/missing custom proxy — fail closed, never fall
     * back to a direct connection for a proxied profile.
     */
    fun createRuntime(context: Context, profile: Profile): GeckoRuntime {
        synchronized(runtimes) {
            runtimes[profile.name]?.let { return it }
            if (runtimes.isNotEmpty()) {
                Log.e(
                    TAG,
                    "creating a second GeckoRuntime for '${profile.name}' while " +
                        "${runtimes.keys} exist(s); GeckoView supports one runtime " +
                        "per process — profile switching should restart the process"
                )
            }
        }

        val dir = profileDir(context, profile)
        val geckoDir = File(dir, "gecko").apply { mkdirs() }
        val configFile = File(dir, "geckoview-config.yaml")
        configFile.writeText(buildConfigYaml(geckoDir, profile))

        val settings = GeckoRuntimeSettings.Builder()
            .configFilePath(configFile.absolutePath)
            .build()
        val runtime = GeckoRuntime.create(context.applicationContext, settings)
        synchronized(runtimes) { runtimes[profile.name] = runtime }

        installUBlockOrigin(runtime)
        return runtime
    }

    /**
     * New session on [runtime] with tracking protection on. Delegates
     * (progress/navigation/content/prompt) are MainActivity's to attach
     * — their interfaces change across GeckoView versions and the UI
     * owns the behaviour (URL bar, auth prompts, downloads) — so this
     * layer deliberately sets none. Note the session PromptDelegate is
     * also where HTTP-proxy auth prompts land (see class doc).
     *
     * Not private mode: profile data (cookies/history) persists in the
     * profile directory like desktop Dost. Per-profile isolation comes
     * from separate profile dirs/runtimes, not private browsing.
     */
    fun newSession(runtime: GeckoRuntime): GeckoSession {
        val settings = GeckoSessionSettings.Builder()
            .useTrackingProtection(true)
            .build()
        return GeckoSession(settings)
    }

    /**
     * Install uBlock Origin from AMO into [runtime]'s profile, unless
     * already installed. Asynchronous and non-fatal: failure (offline,
     * AMO down, profile offline-first launch) is logged, and the next
     * runtime creation retries. The XPI is fetched over the profile's
     * own proxy configuration because the fetch happens inside Gecko —
     * for a Tor profile that means the install itself goes via Tor,
     * which is what we want, but also means first launch needs Tor
     * bootstrapped or the install silently defers.
     */
    fun installUBlockOrigin(runtime: GeckoRuntime) {
        val controller = runtime.webExtensionController
        controller.setPromptDelegate(AutoAllowPromptDelegate)
        try {
            controller.list().accept(
                { extensions ->
                    if (extensions?.any { it.id == UBLOCK_ID } == true) {
                        Log.i(TAG, "uBlock Origin already installed")
                    } else {
                        doInstall(controller)
                    }
                },
                { error ->
                    Log.w(TAG, "listing extensions failed, installing anyway", error)
                    doInstall(controller)
                }
            )
        } catch (e: Exception) {
            Log.w(TAG, "webExtensionController.list() threw; installing directly", e)
            doInstall(controller)
        }
    }

    private fun doInstall(controller: WebExtensionController) {
        try {
            controller.install(UBLOCK_XPI_URL).accept(
                { extension -> Log.i(TAG, "uBlock Origin installed: ${extension?.id}") },
                { error -> Log.w(TAG, "uBlock Origin install failed (will retry next launch)", error) }
            )
        } catch (e: Exception) {
            Log.w(TAG, "uBlock Origin install threw (will retry next launch)", e)
        }
    }

    /**
     * Auto-allow install prompts. This is safe here only because the
     * sole install source in the app is our own hardcoded AMO URL for
     * uBlock Origin; there is no web-triggered install path exposed to
     * pages. If a future feature lets users install arbitrary
     * extensions, this delegate must become a real user prompt.
     *
     * UNCERTAINTY: the PromptDelegate signature gained a
     * `dataCollectionPermissions` parameter in newer GeckoView
     * (the 4-arg form below). Older versions use the 3-arg form
     * `onInstallPromptRequest(extension, permissions, origins)`. If the
     * pinned GeckoView is older, this override will not compile —
     * drop the last parameter. InstallPromptResponse(granted,
     * privateBrowsingAllowed, technicalDataAllowed): we allow private
     * browsing so uBlock also covers private sessions, and decline
     * technical-data collection.
     */
    private object AutoAllowPromptDelegate : WebExtensionController.PromptDelegate {
        override fun onInstallPromptRequest(
            extension: WebExtension,
            permissions: Array<out String>,
            origins: Array<out String>,
            dataCollectionPermissions: Array<out String>,
        ): GeckoResult<WebExtensionController.PromptDelegate.InstallPromptResponse> {
            Log.i(TAG, "auto-allowing extension install: ${extension.id}")
            return GeckoResult.fromValue(
                WebExtensionController.PromptDelegate.InstallPromptResponse(
                    true, // permissions granted
                    true, // allowed in private browsing
                    false // no technical data collection
                )
            )
        }
    }

    // ------------------------------------------------------------------
    // Config YAML
    // ------------------------------------------------------------------

    private fun buildConfigYaml(geckoDir: File, profile: Profile): String {
        val prefs = LinkedHashMap<String, Any>()

        // --- proxy prefs per mode ---
        // Remote DNS always on: with a SOCKS proxy, hostnames must be
        // resolved by the proxy/Tor, never locally.
        prefs["network.proxy.socks_remote_dns"] = true
        when (profile.proxyMode) {
            ProxyMode.NONE -> {
                prefs["network.proxy.type"] = 0
            }
            ProxyMode.TOR, ProxyMode.PROXY_THEN_TOR, ProxyMode.TOR_THEN_PROXY -> {
                // TOR_THEN_PROXY: Tor only until the local forwarder
                // lands; see class doc and proxyWarning().
                val (user, password) = TorManager.credentials(profile)
                prefs["network.proxy.type"] = 1
                prefs["network.proxy.socks"] = TorManager.SOCKS_HOST
                prefs["network.proxy.socks_port"] = TorManager.SOCKS_PORT
                prefs["network.proxy.socks_version"] = 5
                prefs["network.proxy.socks_username"] = user
                prefs["network.proxy.socks_password"] = password
                prefs["network.proxy.no_proxies_on"] = "localhost, 127.0.0.1"
            }
            ProxyMode.CUSTOM -> {
                val upstream = parseUpstreamOrThrow(profile)
                prefs["network.proxy.type"] = 1
                prefs["network.proxy.no_proxies_on"] = "localhost, 127.0.0.1"
                if (upstream.scheme == "socks5") {
                    prefs["network.proxy.socks"] = upstream.host
                    prefs["network.proxy.socks_port"] = upstream.port
                    prefs["network.proxy.socks_version"] = 5
                    if (upstream.username.isNotEmpty()) {
                        prefs["network.proxy.socks_username"] = upstream.username
                        prefs["network.proxy.socks_password"] = upstream.password
                    }
                } else {
                    prefs["network.proxy.http"] = upstream.host
                    prefs["network.proxy.http_port"] = upstream.port
                    prefs["network.proxy.ssl"] = upstream.host
                    prefs["network.proxy.ssl_port"] = upstream.port
                    prefs["network.proxy.share_proxy_settings"] = true
                    // No pref exists for HTTP proxy credentials; Gecko
                    // will prompt via the session PromptDelegate.
                }
            }
        }

        // --- privacy / anti-leak prefs (all modes) ---
        // WebRTC can leak the real IP around a proxy; off entirely.
        prefs["media.peerconnection.enabled"] = false
        prefs["media.navigator.enabled"] = false
        // Tracking protection (also enabled per-session in newSession).
        prefs["privacy.trackingprotection.enabled"] = true
        prefs["privacy.trackingprotection.pbmode.enabled"] = true
        prefs["privacy.trackingprotection.socialtracking.enabled"] = true
        // Telemetry / studies / health report: off.
        prefs["toolkit.telemetry.enabled"] = false
        prefs["toolkit.telemetry.unified"] = false
        prefs["datareporting.healthreport.uploadEnabled"] = false
        prefs["datareporting.policy.dataSubmissionEnabled"] = false
        prefs["app.shield.optoutstudies.enabled"] = false
        // HTTPS-only: no plaintext downgrade through the proxy.
        prefs["dom.security.https_only_mode"] = true
        // Resist fingerprinting. Honest comment: this is NOT Tor
        // Browser uniformity. RFP on GeckoView/Android rounds some
        // values (timers, screen, UA) but there is no letterboxing,
        // no uniform font set, and it can break sites (canvas, timezone
        // pinned to UTC, etc.). It reduces casual fingerprinting; it
        // does not make profiles indistinguishable.
        prefs["privacy.resistFingerprinting"] = true
        // Geolocation off; never prompt, never leak.
        prefs["geo.enabled"] = false
        // No saved logins in profile dirs.
        prefs["signon.rememberSignons"] = false
        // DNS-over-HTTPS off: DoH would resolve outside the SOCKS
        // remote-DNS path and can bypass/conflict with proxy DNS.
        // (5 = TRR off by choice.)
        prefs["network.trr.mode"] = 5
        // No speculative connections/prefetch: they can connect outside
        // the intended path or pre-resolve hostnames.
        prefs["network.dns.disablePrefetch"] = true
        prefs["network.prefetch-next"] = false
        prefs["network.http.speculative-parallel-limit"] = 0

        val sb = StringBuilder()
        sb.appendLine("# Generated by Dost GeckoEngine for profile '${profile.name}'")
        sb.appendLine("# (${profile.proxyMode.wire}); edits are overwritten on runtime creation.")
        sb.appendLine("args:")
        sb.appendLine("  - --profile")
        sb.appendLine("  - ${yamlString(geckoDir.absolutePath)}")
        sb.appendLine("prefs:")
        for ((key, value) in prefs) {
            sb.appendLine("  $key: ${yamlScalar(value)}")
        }
        // No env overrides needed today; key omitted rather than empty.
        return sb.toString()
    }

    internal fun parseUpstreamOrThrow(profile: Profile): Upstream {
        if (profile.proxyUrl.isBlank()) {
            throw IllegalArgumentException(
                "profile '${profile.name}' is ${profile.proxyMode.wire} but has no proxy_url"
            )
        }
        return try {
            parseProxyInput(profile.proxyUrl)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException(
                "profile '${profile.name}' has an invalid proxy_url: ${e.message}", e
            )
        }
    }

    private fun yamlScalar(value: Any): String = when (value) {
        is Boolean, is Int, is Long -> value.toString()
        else -> yamlString(value.toString())
    }

    /** Double-quoted YAML string with the escapes YAML requires. */
    private fun yamlString(value: String): String {
        val sb = StringBuilder("\"")
        for (c in value) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (c.code < 0x20) sb.append("\\u%04X".format(c.code)) else sb.append(c)
                }
            }
        }
        return sb.append('"').toString()
    }
}
