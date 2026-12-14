package com.aminafd.dost

/**
 * Pre-launch Stealth Score (0-100), pure-function port of desktop
 * `launcher/stealth.py` `compute_score`. Same checks, weights and
 * thresholds:
 *   exit IP distinct 25, timezone match 20, locale match 10,
 *   remote DNS 15, WebRTC disabled 10, latency 10, coherence 10.
 *
 * What is NOT scored (listed, never faked): JA4/TLS fingerprint and
 * canvas/WebGL behaviour are engine properties; live DNS/WebRTC
 * behaviour inside the browser is not verified here.
 */
object Stealth {

    /** GeoIP result for the exit IP (desktop `geoip.GeoResult`). */
    data class ExitGeo(
        val ip: String = "",
        val country: String = "",
        val timezone: String = "",
        val locale: String = "",
    )

    data class Check(
        val check: String,
        val points: Int,
        val max: Int,
        val status: String, // pass | partial | fail | unknown
        val detail: String,
    )

    data class Result(
        val score: Int,
        val max: Int,
        val checks: List<Check>,
        val notScored: List<String>,
    )

    /**
     * Fingerprint internal coherence. [config] uses the desktop
     * fingerprint keys: "navigator.userAgent", "navigator.platform",
     * "screen.width", "screen.height", "navigator.language",
     * "headers.Accept-Language".
     */
    fun fingerprintCoherent(config: Map<String, Any?>): Pair<Boolean, String> {
        val ua = config["navigator.userAgent"] as? String ?: ""
        val platform = config["navigator.platform"] as? String ?: ""
        val pairs = listOf(
            "Windows NT" to "Win32",
            "Macintosh" to "MacIntel",
            "X11; Linux" to "Linux x86_64",
        )
        var recognised = false
        for ((uaMark, plat) in pairs) {
            if (uaMark in ua) {
                recognised = true
                if (platform != plat) {
                    return false to "UA says $uaMark but platform is $platform"
                }
                break
            }
        }
        if (!recognised) return false to "unrecognised UA operating system"
        val width = (config["screen.width"] as? Number)?.toInt() ?: 0
        val height = (config["screen.height"] as? Number)?.toInt() ?: 0
        if (width !in 640..7680 || height !in 480..4320) {
            return false to "implausible screen ${width}x$height"
        }
        val lang = config["navigator.language"] as? String ?: ""
        val accept = config["headers.Accept-Language"] as? String ?: ""
        if (lang.isNotEmpty() && lang !in accept) {
            return false to "Accept-Language does not contain navigator.language"
        }
        return true to "UA/platform/screen/language consistent"
    }

    /**
     * Pure scoring logic (unit-testable, no network).
     *
     * [exitGeo]: GeoIP of the exit IP, or null if lookup failed.
     * [config]: fingerprint config AFTER GeoIP alignment (what will
     * launch), including "timezone" and "navigator.language".
     */
    fun computeScore(
        proxyMode: ProxyMode,
        exitGeo: ExitGeo? = null,
        directIp: String = "",
        latencyMs: Double? = null,
        config: Map<String, Any?> = emptyMap(),
        webrtcDisabled: Boolean = true,
    ): Result {
        val checks = mutableListOf<Check>()
        val proxied = proxyMode != ProxyMode.NONE

        // Exit IP distinct from real IP (25)
        when {
            !proxied -> checks += Check(
                "exit_ip_distinct", 0, 25, "fail",
                "no proxy: sites see your real IP"
            )
            exitGeo == null || exitGeo.ip.isEmpty() -> checks += Check(
                "exit_ip_distinct", 0, 25, "unknown", "exit IP lookup failed"
            )
            directIp.isNotEmpty() && exitGeo.ip == directIp -> checks += Check(
                "exit_ip_distinct", 0, 25, "fail",
                "exit IP ${exitGeo.ip} equals your real IP"
            )
            directIp.isNotEmpty() -> checks += Check(
                "exit_ip_distinct", 25, 25, "pass",
                "exit ${exitGeo.ip} != real $directIp"
            )
            else -> checks += Check(
                "exit_ip_distinct", 15, 25, "partial",
                "exit ${exitGeo.ip}; real IP lookup failed, " +
                    "distinctness unverified"
            )
        }

        // Timezone match (20) + locale match (10)
        if (exitGeo == null) {
            checks += Check("timezone_match", 0, 20, "unknown", "no GeoIP result")
            checks += Check("locale_match", 0, 10, "unknown", "no GeoIP result")
        } else {
            val tzOk = exitGeo.timezone.isNotEmpty() &&
                config["timezone"] == exitGeo.timezone
            checks += Check(
                "timezone_match", if (tzOk) 20 else 0, 20,
                if (tzOk) "pass" else "fail",
                "fingerprint ${config["timezone"]} vs exit " +
                    "${exitGeo.timezone} (${exitGeo.country})"
            )
            val locOk = exitGeo.locale.isNotEmpty() &&
                config["navigator.language"] == exitGeo.locale
            checks += Check(
                "locale_match", if (locOk) 10 else 0, 10,
                if (locOk) "pass" else "fail",
                "language ${config["navigator.language"]} vs exit " +
                    "locale ${exitGeo.locale}"
            )
        }

        // Remote DNS (15): by construction when proxied -- hostnames are
        // sent to the proxy/Tor, never resolved locally.
        if (proxied) {
            checks += Check(
                "dns_remote", 15, 15, "pass",
                "hostnames sent to proxy/Tor; no local DNS " +
                    "resolution in the forwarder path"
            )
        } else {
            checks += Check(
                "dns_remote", 0, 15, "fail",
                "direct connection: DNS resolves locally"
            )
        }

        // WebRTC policy (10)
        checks += Check(
            "webrtc_disabled", if (webrtcDisabled) 10 else 0, 10,
            if (webrtcDisabled) "pass" else "fail",
            if (webrtcDisabled) {
                "media.peerconnection.enabled=false in profile user.js"
            } else {
                "WebRTC not disabled in user.js"
            }
        )

        // Latency (10)
        when {
            latencyMs == null -> checks += Check(
                "proxy_latency", 0, 10, "unknown", "not measured"
            )
            latencyMs < 300 -> checks += Check(
                "proxy_latency", 10, 10, "pass", "${latencyMs.toInt()} ms"
            )
            latencyMs < 1000 -> checks += Check(
                "proxy_latency", 6, 10, "partial", "${latencyMs.toInt()} ms"
            )
            latencyMs < 3000 -> checks += Check(
                "proxy_latency", 3, 10, "partial", "${latencyMs.toInt()} ms (slow)"
            )
            else -> checks += Check(
                "proxy_latency", 0, 10, "fail", "${latencyMs.toInt()} ms (very slow)"
            )
        }

        // Fingerprint coherence (10)
        val (ok, detail) = fingerprintCoherent(config)
        checks += Check(
            "fingerprint_coherence", if (ok) 10 else 0, 10,
            if (ok) "pass" else "fail", detail
        )

        return Result(
            score = checks.sumOf { it.points },
            max = checks.sumOf { it.max },
            checks = checks,
            notScored = listOf(
                "JA4/TLS fingerprint: engine-provided by Camoufox, cannot " +
                    "be verified locally -- not scored",
                "Canvas/WebGL/audio behaviour: engine-provided, verify on " +
                    "a fingerprint test site -- not scored",
                "DNS/WebRTC from inside the browser: use Check Leak in the " +
                    "profile -- policy is scored, live behaviour is not",
            ),
        )
    }
}
