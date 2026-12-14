package com.aminafd.dost

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProxyParserTest {

    @Test
    fun urlForm() {
        val up = parseProxyInput("http://user:pass@proxy.example.com:8080")
        assertEquals(Upstream("http", "proxy.example.com", 8080, "user", "pass"), up)
    }

    @Test
    fun socks5hNormalisesToSocks5() {
        val up = parseProxyInput("socks5h://user:pass@10.0.0.1:1080")
        assertEquals("socks5", up.scheme)
        assertEquals(1080, up.port)
    }

    @Test
    fun urlCredentialsPercentDecoded() {
        // p%40ss%3Aw%2Brd -> p@ss:w+rd ('+' is literal, not a space)
        val up = parseProxyInput("http://us%40er:p%40ss%3Aw%2Brd@host.example:3128")
        assertEquals("us@er", up.username)
        assertEquals("p@ss:w+rd", up.password)
    }

    @Test
    fun hostPortUserPass() {
        val up = parseProxyInput("proxy.example.com:8080:user:pass")
        assertEquals(Upstream("http", "proxy.example.com", 8080, "user", "pass"), up)
    }

    @Test
    fun hostPortUserPassPasswordMayContainColonAndAt() {
        val up = parseProxyInput("proxy.example.com:8080:user:p@ss:word")
        assertEquals("user", up.username)
        assertEquals("p@ss:word", up.password)
    }

    @Test
    fun userPassAtHostPort() {
        val up = parseProxyInput("user:pass@proxy.example.com:8080")
        assertEquals(Upstream("http", "proxy.example.com", 8080, "user", "pass"), up)
    }

    @Test
    fun userPassAtHostPortPercentDecoded() {
        val up = parseProxyInput("user:p%40ss@proxy.example.com:8080")
        assertEquals("p@ss", up.password)
    }

    @Test
    fun hostPortOnly() {
        val up = parseProxyInput("proxy.example.com:8080")
        assertEquals(Upstream("http", "proxy.example.com", 8080, "", ""), up)
    }

    @Test
    fun defaultSchemeApplied() {
        val up = parseProxyInput("proxy.example.com:1080", defaultScheme = "socks5")
        assertEquals("socks5", up.scheme)
    }

    @Test
    fun whitespaceTrimmed() {
        val up = parseProxyInput("  proxy.example.com:8080  ")
        assertEquals("proxy.example.com", up.host)
    }

    @Test
    fun toUrlRoundTripsAndEncodesCredentials() {
        val up = Upstream("socks5", "proxy.example.com", 1080, "us@er", "p@ss:w+rd")
        val url = up.toUrl()
        assertEquals("socks5://us%40er:p%40ss%3Aw%2Brd@proxy.example.com:1080", url)
        assertEquals(up, Upstream.parse(url))
        assertEquals(
            "socks5://proxy.example.com:1080",
            up.toUrl(includeCredentials = false),
        )
    }

    @Test
    fun invalidInputsThrow() {
        assertThrows(IllegalArgumentException::class.java) { parseProxyInput("") }
        assertThrows(IllegalArgumentException::class.java) { parseProxyInput("hostonly") }
        assertThrows(IllegalArgumentException::class.java) {
            parseProxyInput("host:notaport")
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseProxyInput("host:99999")
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseProxyInput("ftp://user:pass@host:21")
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseProxyInput("http://host-without-port")
        }
    }
}
