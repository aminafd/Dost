package com.aminafd.dost

import android.util.Log
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64

/**
 * Kill-switch pre-flight gate, mirroring desktop Dost's
 * `kill_switch_gate`: before a proxied profile loads pages, prove that
 * traffic through the profile's proxy path exits from an IP that is not
 * the device's real IP. If the proof fails and the profile has the
 * kill switch on, the launch is blocked ([Result.allowed] = false).
 *
 * How: a manual SOCKS5 handshake (RFC 1928 + RFC 1929 username/password
 * auth, domain-name address type so DNS resolves at Tor/the proxy,
 * never locally) to `ip-api.com:80`, then a plain HTTP GET of its JSON
 * endpoint. The same lookup is done directly (no proxy) for comparison.
 * Manual sockets rather than HttpURLConnection because Android's HTTP
 * stack cannot do per-profile SOCKS credentials or Tor->proxy chaining,
 * and we must control exactly which path each byte takes.
 *
 * Per mode, the exit lookup path is:
 *  - TOR / PROXY_THEN_TOR: SOCKS5 via local Tor with the profile's
 *    IsolateSOCKSAuth credentials. (For PROXY_THEN_TOR the upstream hop
 *    is inside Tor's config; from here it looks like plain Tor. This
 *    check therefore cannot detect a missing upstream config — see
 *    TorForegroundService doc.)
 *  - CUSTOM socks5: SOCKS5 via the custom proxy with its credentials.
 *  - CUSTOM http: HTTP CONNECT via the custom proxy (Basic auth if set).
 *  - TOR_THEN_PROXY: SOCKS5 via Tor to the custom proxy, then the
 *    custom proxy's protocol over that tunnel to ip-api. NOTE: until
 *    the local forwarder lands (see GeckoEngine doc), the browser
 *    itself exits via Tor only, so this verified exit IP is the
 *    *intended* chained exit, not yet the browser's actual exit.
 *  - NONE: no proxy to verify; direct lookup only, always allowed.
 *
 * Semantics, matching desktop:
 *  - Exit lookup fails (after one retry on the now-warm Tor circuit):
 *    blocked if kill switch on, allowed-with-warning if off.
 *  - Exit IP == direct IP: same blocking rule; the proxy is not hiding
 *    the device.
 *  - Direct lookup fails: warning only, never a block — a network that
 *    firewalls direct traffic must not lock the user out of proxied
 *    profiles.
 *  - Kill switch off: the check still runs (so UI can show the exit
 *    IP), but [Result.allowed] is always true.
 *
 * This does NOT start Tor (it has no Context by design): MainActivity
 * must `TorManager.start(...)` and wait for READY before calling
 * [check] for Tor modes, otherwise the check correctly reports the
 * SOCKS port as unreachable and blocks.
 *
 * The direct lookup reveals to the local network/ISP only that
 * ip-api.com was contacted; it carries no profile data. The exit lookup
 * is plain HTTP (ip-api free tier), visible to the exit node/proxy
 * operator, who already sees the exit IP it reports.
 *
 * [check] does blocking network IO (worst case ~2 exit attempts +
 * direct, each with Tor-scale timeouts): call it off the main thread,
 * or use [checkAsync].
 */
object KillSwitch {

    private const val TAG = "DostKillSwitch"

    private const val IP_API_HOST = "ip-api.com"
    private const val IP_API_PORT = 80
    private const val IP_API_PATH =
        "/json/?fields=status,countryCode,timezone,query"

    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 20_000

    data class Result(
        /** May the profile load pages? (Always true if kill switch off.) */
        val allowed: Boolean,
        /** Exit IP seen through the profile's proxy path, if verified. */
        val exitIp: String?,
        /** Device's real IP seen on a direct connection, if verified. */
        val directIp: String?,
        val exitCountry: String?,
        val exitTimezone: String?,
        /** One-line verdict for UI/logs. */
        val reason: String,
        val warnings: List<String> = emptyList(),
    )

    private data class Geo(val ip: String, val country: String, val timezone: String)

    /** Blocking check; see class doc. Never throws. */
    fun check(profile: Profile): Result {
        if (profile.proxyMode == ProxyMode.NONE) {
            val direct = runCatching { lookupDirect() }.getOrNull()
            return Result(
                allowed = true,
                exitIp = direct?.ip,
                directIp = direct?.ip,
                exitCountry = direct?.country,
                exitTimezone = direct?.timezone,
                reason = "no proxy configured; nothing to verify",
                warnings = listOf("profile connects directly; real IP is visible to sites") +
                    (if (direct == null) listOf("direct IP lookup failed") else emptyList()),
            )
        }

        val warnings = mutableListOf<String>()

        // Exit lookup, retry once: Tor's first circuit through a fresh
        // IsolateSOCKSAuth credential can exceed one lookup window
        // (desktop does the same).
        var exit: Geo? = null
        var exitError: Exception? = null
        for (attempt in 1..2) {
            try {
                exit = lookupExit(profile)
                exitError = null
                break
            } catch (e: Exception) {
                exitError = e
                Log.w(TAG, "exit lookup attempt $attempt failed for '${profile.name}'", e)
            }
        }
        if (exit == null) {
            val msg = "exit-IP check through ${profile.proxyMode.wire} failed " +
                "(${exitError?.message ?: "unknown error"})"
            return if (profile.killSwitch) {
                Result(false, null, null, null, null,
                    "kill switch: $msg; launch blocked", warnings)
            } else {
                Result(true, null, null, null, null,
                    "$msg; kill switch off, launching anyway",
                    warnings + "exit IP unverified")
            }
        }

        val direct = try {
            lookupDirect()
        } catch (e: Exception) {
            warnings.add("direct-IP lookup failed (${e.message}); distinctness unverified")
            null
        }

        if (direct != null && direct.ip.isNotEmpty() && direct.ip == exit.ip) {
            val msg = "exit IP ${exit.ip} equals your real IP; " +
                "the proxy is not hiding you"
            return if (profile.killSwitch) {
                Result(false, exit.ip, direct.ip, exit.country, exit.timezone,
                    "kill switch: $msg; launch blocked", warnings)
            } else {
                Result(true, exit.ip, direct.ip, exit.country, exit.timezone,
                    "$msg; kill switch off, launching anyway", warnings)
            }
        }

        return Result(
            allowed = true,
            exitIp = exit.ip,
            directIp = direct?.ip,
            exitCountry = exit.country,
            exitTimezone = exit.timezone,
            reason = "exit IP ${exit.ip} via ${profile.proxyMode.wire}" +
                if (direct != null) " differs from real IP ${direct.ip}" else "",
            warnings = warnings,
        )
    }

    /** [check] on a background thread; callback runs on that thread. */
    fun checkAsync(profile: Profile, onResult: (Result) -> Unit) {
        Thread({ onResult(check(profile)) }, "dost-killswitch").start()
    }

    // ------------------------------------------------------------------
    // Exit / direct lookups
    // ------------------------------------------------------------------

    private fun lookupDirect(): Geo {
        // Local DNS resolution here is intentional: this is the real,
        // unproxied path whose IP we compare against.
        val address = InetAddress.getByName(IP_API_HOST)
        Socket().use { socket ->
            socket.connect(InetSocketAddress(address, IP_API_PORT), CONNECT_TIMEOUT_MS)
            socket.soTimeout = READ_TIMEOUT_MS
            return httpGetIpApi(socket)
        }
    }

    private fun lookupExit(profile: Profile): Geo {
        val socket = when (profile.proxyMode) {
            ProxyMode.TOR, ProxyMode.PROXY_THEN_TOR -> {
                val (user, password) = TorManager.credentials(profile)
                socks5Connect(
                    proxyHost = TorManager.SOCKS_HOST,
                    proxyPort = TorManager.SOCKS_PORT,
                    username = user,
                    password = password,
                    targetHost = IP_API_HOST,
                    targetPort = IP_API_PORT,
                )
            }
            ProxyMode.CUSTOM -> {
                val upstream = GeckoEngine.parseUpstreamOrThrow(profile)
                connectViaUpstream(upstream, via = null)
            }
            ProxyMode.TOR_THEN_PROXY -> {
                val upstream = GeckoEngine.parseUpstreamOrThrow(profile)
                val (user, password) = TorManager.credentials(profile)
                // First hop: Tor SOCKS to the custom proxy itself. The
                // proxy hostname is sent as a domain address, so Tor
                // resolves it — the local network never sees it.
                val tunnel = socks5Connect(
                    proxyHost = TorManager.SOCKS_HOST,
                    proxyPort = TorManager.SOCKS_PORT,
                    username = user,
                    password = password,
                    targetHost = upstream.host,
                    targetPort = upstream.port,
                )
                try {
                    connectViaUpstream(upstream, via = tunnel)
                } catch (e: Exception) {
                    runCatching { tunnel.close() }
                    throw e
                }
            }
            ProxyMode.NONE -> throw IllegalStateException("no exit lookup for direct mode")
        }
        socket.use { return httpGetIpApi(it) }
    }

    /**
     * Open a connection to ip-api through [upstream]. If [via] is given
     * it is an already-connected tunnel to the upstream proxy (the
     * Tor hop of tor_then_proxy) and the upstream protocol is spoken
     * over it; otherwise we connect to the upstream directly (its
     * hostname resolves locally — unavoidable, we must reach the proxy;
     * target hostnames still resolve at the proxy).
     */
    private fun connectViaUpstream(upstream: Upstream, via: Socket?): Socket {
        if (upstream.scheme == "socks5") {
            val socket = via ?: connectTcp(upstream.host, upstream.port)
            try {
                socks5Handshake(
                    socket, upstream.username, upstream.password,
                    IP_API_HOST, IP_API_PORT
                )
                return socket
            } catch (e: Exception) {
                if (via == null) runCatching { socket.close() }
                throw e
            }
        }
        // HTTP proxy: CONNECT tunnel, then plain HTTP inside it.
        val socket = via ?: connectTcp(upstream.host, upstream.port)
        try {
            val out = socket.getOutputStream()
            val sb = StringBuilder()
            sb.append("CONNECT $IP_API_HOST:$IP_API_PORT HTTP/1.1\r\n")
            sb.append("Host: $IP_API_HOST:$IP_API_PORT\r\n")
            if (upstream.username.isNotEmpty()) {
                val token = Base64.getEncoder().encodeToString(
                    "${upstream.username}:${upstream.password}".toByteArray(Charsets.UTF_8)
                )
                sb.append("Proxy-Authorization: Basic $token\r\n")
            }
            sb.append("Connection: close\r\n\r\n")
            out.write(sb.toString().toByteArray(Charsets.US_ASCII))
            out.flush()
            val statusLine = readHttpHead(socket.getInputStream()).lineSequence().firstOrNull()
                ?: throw IOException("HTTP proxy closed during CONNECT")
            if (!statusLine.contains(" 200")) {
                throw IOException("HTTP proxy CONNECT failed: $statusLine")
            }
            return socket
        } catch (e: Exception) {
            if (via == null) runCatching { socket.close() }
            throw e
        }
    }

    private fun connectTcp(host: String, port: Int): Socket {
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
            socket.soTimeout = READ_TIMEOUT_MS
            return socket
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }

    // ------------------------------------------------------------------
    // SOCKS5 (RFC 1928 / 1929)
    // ------------------------------------------------------------------

    private fun socks5Connect(
        proxyHost: String,
        proxyPort: Int,
        username: String,
        password: String,
        targetHost: String,
        targetPort: Int,
    ): Socket {
        val socket = connectTcp(proxyHost, proxyPort)
        try {
            socks5Handshake(socket, username, password, targetHost, targetPort)
            return socket
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }

    /**
     * SOCKS5 greeting + optional username/password auth + CONNECT to
     * [targetHost]:[targetPort] using the domain-name address type, so
     * the proxy/Tor resolves the hostname. On return, [socket] is a
     * stream to the target.
     */
    private fun socks5Handshake(
        socket: Socket,
        username: String,
        password: String,
        targetHost: String,
        targetPort: Int,
    ) {
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        val hasAuth = username.isNotEmpty()

        // Greeting: version 5, methods [no-auth] or [user/pass, no-auth].
        // Offering no-auth alongside user/pass to Tor would let it pick
        // no-auth and silently drop circuit isolation, so with
        // credentials we offer ONLY username/password.
        if (hasAuth) {
            output.write(byteArrayOf(0x05, 0x01, 0x02))
        } else {
            output.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        output.flush()
        val greeting = readExactly(input, 2)
        if (greeting[0] != 0x05.toByte()) {
            throw IOException("SOCKS5 proxy replied with bad version ${greeting[0]}")
        }
        when (greeting[1].toInt() and 0xFF) {
            0x00 -> {
                if (hasAuth) {
                    throw IOException(
                        "SOCKS5 proxy accepted no-auth despite credentials being " +
                            "required; circuit isolation would be lost"
                    )
                }
            }
            0x02 -> {
                if (!hasAuth) throw IOException("SOCKS5 proxy requires auth, none configured")
                val userBytes = username.toByteArray(Charsets.UTF_8)
                val passBytes = password.toByteArray(Charsets.UTF_8)
                require(userBytes.size in 1..255 && passBytes.size in 1..255) {
                    "SOCKS5 credentials must be 1..255 bytes"
                }
                val auth = ByteArrayOutputStream()
                auth.write(0x01) // auth subnegotiation version
                auth.write(userBytes.size)
                auth.write(userBytes)
                auth.write(passBytes.size)
                auth.write(passBytes)
                output.write(auth.toByteArray())
                output.flush()
                val authReply = readExactly(input, 2)
                if (authReply[1] != 0x00.toByte()) {
                    throw IOException("SOCKS5 username/password auth failed")
                }
            }
            0xFF -> throw IOException("SOCKS5 proxy rejected all auth methods")
            else -> throw IOException("SOCKS5 proxy picked unknown auth method ${greeting[1]}")
        }

        // CONNECT request, domain-name address type (remote DNS).
        val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
        require(hostBytes.size in 1..255) { "target hostname too long for SOCKS5" }
        val request = ByteArrayOutputStream()
        request.write(0x05) // version
        request.write(0x01) // CONNECT
        request.write(0x00) // reserved
        request.write(0x03) // domain name
        request.write(hostBytes.size)
        request.write(hostBytes)
        request.write((targetPort ushr 8) and 0xFF)
        request.write(targetPort and 0xFF)
        output.write(request.toByteArray())
        output.flush()

        val head = readExactly(input, 4)
        if (head[0] != 0x05.toByte()) {
            throw IOException("SOCKS5 connect reply has bad version ${head[0]}")
        }
        val replyCode = head[1].toInt() and 0xFF
        if (replyCode != 0x00) {
            throw IOException("SOCKS5 connect failed (reply code $replyCode)")
        }
        // Consume bound address + port according to address type.
        when (head[3].toInt() and 0xFF) {
            0x01 -> readExactly(input, 4 + 2) // IPv4 + port
            0x03 -> {
                val len = readExactly(input, 1)[0].toInt() and 0xFF
                readExactly(input, len + 2) // domain + port
            }
            0x04 -> readExactly(input, 16 + 2) // IPv6 + port
            else -> throw IOException("SOCKS5 reply has bad address type ${head[3]}")
        }
    }

    private fun readExactly(input: InputStream, count: Int): ByteArray {
        val buffer = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(buffer, offset, count - offset)
            if (read < 0) throw IOException("connection closed during SOCKS5 handshake")
            offset += read
        }
        return buffer
    }

    // ------------------------------------------------------------------
    // Minimal HTTP GET of the ip-api JSON endpoint
    // ------------------------------------------------------------------

    private fun httpGetIpApi(socket: Socket): Geo {
        val output = socket.getOutputStream()
        val request = "GET $IP_API_PATH HTTP/1.1\r\n" +
            "Host: $IP_API_HOST\r\n" +
            "Accept: application/json\r\n" +
            "User-Agent: Dost-killswitch\r\n" +
            "Connection: close\r\n\r\n"
        output.write(request.toByteArray(Charsets.US_ASCII))
        output.flush()

        val raw = readAll(socket.getInputStream())
        val headEnd = indexOfHeaderEnd(raw)
        if (headEnd < 0) throw IOException("ip-api reply had no HTTP headers")
        val head = String(raw, 0, headEnd, Charsets.US_ASCII)
        val statusLine = head.lineSequence().firstOrNull() ?: ""
        if (!statusLine.contains(" 200")) {
            throw IOException("ip-api replied: $statusLine")
        }
        var body = raw.copyOfRange(headEnd + 4, raw.size)
        if (head.lowercase().contains("transfer-encoding: chunked")) {
            body = decodeChunked(body)
        }
        val json = JSONObject(String(body, Charsets.UTF_8))
        val status = json.optString("status", "success")
        if (status != "success") {
            throw IOException("ip-api error: ${json.optString("message", status)}")
        }
        val ip = json.optString("query", "")
        if (ip.isEmpty()) throw IOException("ip-api reply had no IP")
        return Geo(
            ip = ip,
            country = json.optString("countryCode", ""),
            timezone = json.optString("timezone", ""),
        )
    }

    /** Read an HTTP response head (up to CRLFCRLF); returns it as text.
     * Used for CONNECT, where any bytes after the head belong to the
     * tunnel — read byte-by-byte so we never over-read into it. */
    private fun readHttpHead(input: InputStream): String {
        val buffer = ByteArrayOutputStream()
        var matched = 0
        val terminator = byteArrayOf(0x0D, 0x0A, 0x0D, 0x0A)
        while (buffer.size() < 64 * 1024) {
            val b = input.read()
            if (b < 0) break
            buffer.write(b)
            matched = if (b.toByte() == terminator[matched]) matched + 1 else 0
            if (matched == terminator.size) break
        }
        return String(buffer.toByteArray(), Charsets.US_ASCII)
    }

    private fun readAll(input: InputStream): ByteArray {
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        while (true) {
            val read = input.read(chunk)
            if (read < 0) break
            buffer.write(chunk, 0, read)
            if (buffer.size() > 1024 * 1024) throw IOException("ip-api reply too large")
        }
        return buffer.toByteArray()
    }

    private fun indexOfHeaderEnd(raw: ByteArray): Int {
        for (i in 0 until raw.size - 3) {
            if (raw[i] == 0x0D.toByte() && raw[i + 1] == 0x0A.toByte() &&
                raw[i + 2] == 0x0D.toByte() && raw[i + 3] == 0x0A.toByte()
            ) return i
        }
        return -1
    }

    private fun decodeChunked(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < data.size) {
            var lineEnd = pos
            while (lineEnd < data.size - 1 &&
                !(data[lineEnd] == 0x0D.toByte() && data[lineEnd + 1] == 0x0A.toByte())
            ) lineEnd++
            if (lineEnd >= data.size - 1) break
            val sizeText = String(data, pos, lineEnd - pos, Charsets.US_ASCII)
                .substringBefore(';').trim()
            val size = sizeText.toIntOrNull(16) ?: break
            pos = lineEnd + 2
            if (size == 0) break
            val end = minOf(pos + size, data.size)
            out.write(data, pos, end - pos)
            pos = end + 2 // chunk data + trailing CRLF
        }
        return out.toByteArray()
    }
}
