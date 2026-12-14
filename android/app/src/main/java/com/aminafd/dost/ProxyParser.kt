package com.aminafd.dost

import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * Upstream proxy endpoint. Port of desktop `launcher/proxy_router.py`
 * `Upstream` + `parse_proxy_input` (the shared CLI/GUI paste parser).
 */
data class Upstream(
    val scheme: String, // "http" or "socks5"
    val host: String,
    val port: Int,
    val username: String = "",
    val password: String = "",
) {
    fun authHeader(): String {
        val token = Base64.getEncoder()
            .encodeToString("$username:$password".toByteArray(Charsets.UTF_8))
        return "Proxy-Authorization: Basic $token\r\n"
    }

    fun toUrl(includeCredentials: Boolean = true): String {
        val auth = if (includeCredentials && username.isNotEmpty()) {
            "${percentEncode(username)}:${percentEncode(password)}@"
        } else ""
        val hostPart = if (":" in host && !host.startsWith("[")) "[$host]" else host
        return "$scheme://$auth$hostPart:$port"
    }

    companion object {
        /**
         * URL form: `scheme://user:pass@host:port` (scheme http, socks5
         * or socks5h; a missing scheme defaults to http). Credentials
         * are percent-decoded, mirroring Python `unquote`.
         */
        fun parse(url: String): Upstream {
            // Manual authority parsing mirroring Python urlsplit
            // (java.net.URI rejects e.g. underscore hostnames that
            // desktop accepts, and nulls the host instead of erroring).
            val withScheme = if ("://" in url) url else "http://$url"
            val scheme = withScheme.substringBefore("://").lowercase()
            require(scheme == "http" || scheme == "socks5" || scheme == "socks5h") {
                "unsupported upstream scheme: '$scheme' (http or socks5)"
            }
            val authority = withScheme.substringAfter("://")
                .substringBefore("/").substringBefore("?").substringBefore("#")
            val userInfo = if ("@" in authority) {
                authority.substringBeforeLast("@")
            } else ""
            val hostPort = authority.substringAfterLast("@")
            val host: String
            val portText: String
            if (hostPort.startsWith("[")) { // [ipv6]:port
                val close = hostPort.indexOf(']')
                require(close > 0) { "upstream must look like http://user:pass@host:port" }
                host = hostPort.substring(1, close)
                portText = hostPort.substring(close + 1).removePrefix(":")
            } else {
                host = hostPort.substringBeforeLast(":", "")
                portText = hostPort.substringAfterLast(":", "")
            }
            val port = portText.toIntOrNull()
            require(host.isNotEmpty() && port != null && port in 1..65535) {
                "upstream must look like http://user:pass@host:port"
            }
            val user = percentDecode(userInfo.substringBefore(":"))
            val pass = if (":" in userInfo) {
                percentDecode(userInfo.substringAfter(":"))
            } else ""
            return Upstream(
                scheme = if (scheme.startsWith("socks")) "socks5" else "http",
                host = host.lowercase(),
                port = port,
                username = user,
                password = pass,
            )
        }
    }
}

/**
 * Parse the proxy formats users actually paste (desktop
 * `parse_proxy_input`): `scheme://user:pass@host:port`,
 * `host:port:user:pass` (password may contain ':' or '@'),
 * `user:pass@host:port`, `host:port`.
 *
 * Note, matching desktop: credentials in the `host:port:user:pass`
 * form are taken raw (no percent-decoding); the URL and `@` forms
 * percent-decode.
 */
fun parseProxyInput(text: String, defaultScheme: String = "http"): Upstream {
    val raw = text.trim()
    require(raw.isNotEmpty()) { "empty proxy" }
    if ("://" in raw) return Upstream.parse(raw)
    val parts = raw.split(":")
    // host:port:user:pass wins over user:pass@host detection when the
    // second field is a port (passwords may contain "@").
    if ("@" in raw && !(parts.size >= 4 && parts[1].isNotEmpty() && parts[1].all { it.isDigit() })) {
        return Upstream.parse("$defaultScheme://$raw")
    }
    val host: String
    val port: String
    var user = ""
    var password = ""
    when {
        parts.size == 2 -> {
            host = parts[0]; port = parts[1]
        }
        parts.size >= 4 -> {
            host = parts[0]; port = parts[1]; user = parts[2]
            password = parts.drop(3).joinToString(":")
        }
        else -> throw IllegalArgumentException(
            "proxy must be host:port, host:port:user:pass, " +
                "user:pass@host:port, or scheme://user:pass@host:port"
        )
    }
    val portI = port.toIntOrNull()
        ?: throw IllegalArgumentException("proxy port is not a number: '$port'")
    require(host.isNotEmpty() && portI in 1..65535) { "proxy host/port invalid" }
    return Upstream(defaultScheme, host, portI, user, password)
}

/** Python `urllib.parse.unquote`: %XX -> UTF-8 bytes; '+' stays literal. */
internal fun percentDecode(value: String): String {
    if ("%" !in value) return value
    val out = ByteArrayOutputStream(value.length)
    var i = 0
    while (i < value.length) {
        val c = value[i]
        if (c == '%' && i + 2 < value.length) {
            val hex = value.substring(i + 1, i + 3).toIntOrNull(16)
            if (hex != null) {
                out.write(hex)
                i += 3
                continue
            }
        }
        out.write(c.toString().toByteArray(Charsets.UTF_8))
        i++
    }
    return String(out.toByteArray(), Charsets.UTF_8)
}

/** Python `urllib.parse.quote(safe='')`: keep only unreserved chars. */
internal fun percentEncode(value: String): String {
    val sb = StringBuilder()
    for (b in value.toByteArray(Charsets.UTF_8)) {
        val c = b.toInt().toChar()
        if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' ||
            c == '_' || c == '.' || c == '-' || c == '~'
        ) {
            sb.append(c)
        } else {
            sb.append('%').append("%02X".format(b.toInt() and 0xFF))
        }
    }
    return sb.toString()
}
