package com.aminafd.dost

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StealthTest {

    private val goodConfig = mapOf<String, Any?>(
        "timezone" to "Europe/Berlin",
        "navigator.language" to "de-DE",
        "navigator.userAgent" to
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/128.0",
        "navigator.platform" to "Win32",
        "screen.width" to 1920,
        "screen.height" to 1080,
        "headers.Accept-Language" to "de-DE,de;q=0.9",
    )
    private val exitGeo = Stealth.ExitGeo(
        ip = "203.0.113.7", country = "DE",
        timezone = "Europe/Berlin", locale = "de-DE",
    )

    @Test
    fun perfectScoreIs100() {
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.CUSTOM,
            exitGeo = exitGeo,
            directIp = "198.51.100.2",
            latencyMs = 120.0,
            config = goodConfig,
            webrtcDisabled = true,
        )
        assertEquals(100, result.score)
        assertEquals(100, result.max)
        assertTrue(result.checks.all { it.status == "pass" })
        assertEquals(3, result.notScored.size)
    }

    @Test
    fun weightsSumTo100() {
        val result = Stealth.computeScore(ProxyMode.NONE)
        assertEquals(
            listOf(25, 20, 10, 15, 10, 10, 10),
            result.checks.map { it.max },
        )
    }

    @Test
    fun noProxyScoresOnlyWebrtcAndCoherence() {
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.NONE,
            exitGeo = exitGeo,
            directIp = "203.0.113.7",
            latencyMs = null,
            config = goodConfig,
            webrtcDisabled = true,
        )
        // exit 0 + tz 20 + locale 10 + dns 0 + webrtc 10 + latency 0
        // + coherence 10 = 50
        assertEquals(50, result.score)
        val byName = result.checks.associateBy { it.check }
        assertEquals("fail", byName.getValue("exit_ip_distinct").status)
        assertEquals("fail", byName.getValue("dns_remote").status)
        assertEquals("unknown", byName.getValue("proxy_latency").status)
    }

    @Test
    fun exitEqualsDirectIpFails() {
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.TOR,
            exitGeo = exitGeo,
            directIp = "203.0.113.7",
            latencyMs = 100.0,
            config = goodConfig,
        )
        val check = result.checks.first { it.check == "exit_ip_distinct" }
        assertEquals(0, check.points)
        assertEquals("fail", check.status)
        assertEquals(75, result.score)
    }

    @Test
    fun unknownDirectIpIsPartial15() {
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.TOR,
            exitGeo = exitGeo,
            directIp = "",
            latencyMs = 100.0,
            config = goodConfig,
        )
        val check = result.checks.first { it.check == "exit_ip_distinct" }
        assertEquals(15, check.points)
        assertEquals("partial", check.status)
    }

    @Test
    fun missingGeoIsUnknown() {
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.CUSTOM,
            exitGeo = null,
            directIp = "198.51.100.2",
            latencyMs = 100.0,
            config = goodConfig,
        )
        val byName = result.checks.associateBy { it.check }
        assertEquals("unknown", byName.getValue("exit_ip_distinct").status)
        assertEquals("unknown", byName.getValue("timezone_match").status)
        assertEquals("unknown", byName.getValue("locale_match").status)
        // dns 15 + webrtc 10 + latency 10 + coherence 10
        assertEquals(45, result.score)
    }

    @Test
    fun timezoneAndLocaleMismatch() {
        val config = goodConfig + mapOf(
            "timezone" to "America/New_York",
            "navigator.language" to "en-US",
            "headers.Accept-Language" to "en-US,en;q=0.9",
        )
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.CUSTOM,
            exitGeo = exitGeo,
            directIp = "198.51.100.2",
            latencyMs = 100.0,
            config = config,
        )
        val byName = result.checks.associateBy { it.check }
        assertEquals(0, byName.getValue("timezone_match").points)
        assertEquals(0, byName.getValue("locale_match").points)
        assertEquals(70, result.score)
    }

    @Test
    fun latencyBands() {
        fun points(ms: Double?) = Stealth.computeScore(
            proxyMode = ProxyMode.TOR, latencyMs = ms, config = goodConfig,
        ).checks.first { it.check == "proxy_latency" }.points
        assertEquals(10, points(299.0))
        assertEquals(6, points(300.0))
        assertEquals(6, points(999.0))
        assertEquals(3, points(1000.0))
        assertEquals(3, points(2999.0))
        assertEquals(0, points(3000.0))
        assertEquals(0, points(null))
    }

    @Test
    fun webrtcEnabledLoses10() {
        val result = Stealth.computeScore(
            proxyMode = ProxyMode.CUSTOM,
            exitGeo = exitGeo,
            directIp = "198.51.100.2",
            latencyMs = 100.0,
            config = goodConfig,
            webrtcDisabled = false,
        )
        assertEquals(90, result.score)
    }

    @Test
    fun coherenceChecks() {
        assertTrue(Stealth.fingerprintCoherent(goodConfig).first)

        val wrongPlatform = goodConfig + ("navigator.platform" to "MacIntel")
        assertFalse(Stealth.fingerprintCoherent(wrongPlatform).first)

        val tinyScreen = goodConfig + mapOf(
            "screen.width" to 320, "screen.height" to 240,
        )
        assertFalse(Stealth.fingerprintCoherent(tinyScreen).first)

        val langMismatch = goodConfig +
            ("headers.Accept-Language" to "fr-FR,fr;q=0.9")
        assertFalse(Stealth.fingerprintCoherent(langMismatch).first)

        assertFalse(Stealth.fingerprintCoherent(emptyMap()).first)
    }
}
