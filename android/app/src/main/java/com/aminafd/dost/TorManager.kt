package com.aminafd.dost

import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest

/**
 * Runs the Tor daemon shipped by the tor-android AAR as a child process.
 *
 * Why a process and not tor-android's `TorService`:
 * tor-android (info.guardianproject:tor-android, the library Orbot uses)
 * exposes an Android `Service` (`org.torproject.jni.TorService`) plus a
 * `TorServiceController` for control-port commands. That API has changed
 * across releases (broadcast intents vs. bound service vs. controller
 * callbacks) and we could not verify the exact surface of the version the
 * Gradle build will pin, so this layer does NOT depend on it. Instead it
 * execs the `libtor.so` the AAR drops into the APK's native library
 * directory directly, with a torrc we write ourselves. That is the same
 * approach desktop Dost uses (`launcher/tor_manager.py`) and every knob
 * (SocksPort flags, upstream proxy for proxy_then_tor, log parsing) stays
 * under our control. If a future maintainer wants TorService, the swap is
 * contained in this file: keep [Status], [credentials] and the 9050 SOCKS
 * contract, replace [startLocked]/[stop].
 *
 * Packaging requirements (Gradle/manifest agent, please note):
 *  - `libtor.so` must be *extracted* to disk and executable, otherwise
 *    exec fails with EACCES/ENOENT: set `android:extractNativeLibs="true"`
 *    in the manifest or `packaging { jniLibs { useLegacyPackaging = true } }`
 *    in Gradle. With the modern default (native libs mapped straight from
 *    the APK) there is no executable file at [nativeLibraryDir].
 *  - tor-android ships per-ABI `libtor.so` (and possibly companion `.so`
 *    files it links against). We add the native lib dir to
 *    `LD_LIBRARY_PATH` so those resolve.
 *  - GeoIP: tor runs fine without `geoip`/`geoip6` files (it just cannot
 *    answer country lookups). tor-android has not consistently bundled
 *    them, so we look, in order, in `filesDir/tor/`, in assets (`geoip`,
 *    `tor/geoip`, same for `geoip6`) and in the native lib dir, and only
 *    emit `GeoIPFile`/`GeoIPv6File` torrc lines for files that exist.
 *    Dropping the two files from a Tor Expert Bundle into `assets/` is
 *    enough to enable them.
 *
 * Honesty note, same as desktop: Tor SOCKS + GeckoView is NOT Tor
 * Browser. No fingerprint uniformity, no first-party isolation. For
 * high-risk use, use Tor Browser.
 *
 * Threading: [start] is non-blocking; status changes are delivered on a
 * background thread, so UI callers must hop to the main thread themselves.
 * All public functions are safe to call from any thread.
 */
object TorManager {

    private const val TAG = "DostTor"

    /** Local SOCKS5 port every Tor-mode profile points at. */
    const val SOCKS_HOST = "127.0.0.1"
    const val SOCKS_PORT = 9050

    enum class Status {
        STOPPED,

        /** Process spawned (or being spawned), SOCKS port not open yet. */
        STARTING,

        /** SOCKS port open, Tor still bootstrapping (<100%). */
        BOOTSTRAPPING,

        /** Bootstrapped 100% (or adopted an already-listening daemon). */
        READY,

        /** Start failed or the daemon died; see [lastMessage]. */
        FAILED,
    }

    @Volatile
    var status: Status = Status.STOPPED
        private set

    /** Human-readable detail for the current [status] (UI / logs). */
    @Volatile
    var lastMessage: String = ""
        private set

    /** Last bootstrap percentage parsed from Tor's log, 0..100. */
    @Volatile
    var bootstrapPercent: Int = 0
        private set

    private val lock = Any()
    private var process: Process? = null

    /**
     * Key of the upstream proxy the running daemon was configured with
     * ("" = none). A single daemon on 9050 can only have one egress
     * configuration, so starting with a different upstream restarts it.
     * Desktop Dost instead runs a second daemon on a derived port for
     * proxy_then_tor; on Android we keep one daemon and document that
     * switching between a proxy_then_tor profile and a plain Tor profile
     * restarts Tor (existing circuits drop). See [start] overload.
     */
    private var runningUpstreamKey: String? = null

    /** Last upstream requested via [start]; lets the foreground service
     * restore the same configuration after a service restart. Lost on
     * process death, in which case the service restarts plain Tor and
     * MainActivity must re-apply a proxy_then_tor upstream (see
     * TorForegroundService). */
    @Volatile
    private var lastUpstream: Upstream? = null

    /** True when we adopted a daemon we did not spawn (see startLocked). */
    private var adoptedForeignDaemon = false

    // Listeners are retained for the process lifetime; pass a stable
    // lambda once rather than a fresh one per start() call, or use
    // removeStatusListener when a screen goes away.
    private val listeners = mutableListOf<(Status) -> Unit>()

    fun removeStatusListener(listener: (Status) -> Unit) {
        synchronized(lock) { listeners.remove(listener) }
    }

    /**
     * Per-profile SOCKS credentials for Tor's IsolateSOCKSAuth: each
     * distinct username/password pair gets its own circuit (and usually
     * exit IP). Username is `profile-<name>` (profile names are already
     * restricted to `[A-Za-z0-9_-]` by [Profile.validate], so no escaping
     * is needed); the password is a deterministic hash of the profile
     * seed, so it is stable across restarts but not guessable from the
     * name alone. These are isolation tokens, not real secrets: anyone
     * with local access to 9050 could present them.
     */
    fun credentials(profile: Profile): Pair<String, String> {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("dost-tor-isolate:${profile.name}:${profile.seed}".toByteArray(Charsets.UTF_8))
        val secret = digest.joinToString("") { "%02x".format(it) }.take(24)
        return "profile-${profile.name}" to secret
    }

    /** True if something is accepting TCP connections on the SOCKS port. */
    fun isSocksPortOpen(): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(SOCKS_HOST, SOCKS_PORT), 500) }
        true
    } catch (e: Exception) {
        false
    }

    /**
     * Start Tor (plain, no upstream proxy) if it is not already running.
     * [onStatus] is invoked immediately with the current status and then
     * on every change, on a background thread. Also starts
     * [TorForegroundService] so Android does not kill the daemon while a
     * profile is open; [stop] tears both down.
     */
    fun start(context: Context, onStatus: (Status) -> Unit = {}) =
        start(context, null, onStatus)

    /**
     * Start Tor, optionally egressing through [upstream] before entering
     * the Tor network (proxy_then_tor chaining: the local network/ISP
     * sees only the proxy, the proxy sees a Tor entry connection). This
     * must be done by Tor itself via `Socks5Proxy`/`HTTPSProxy` torrc
     * options, because a remote proxy cannot reach our local daemon.
     *
     * If Tor is already running with a different upstream configuration
     * it is restarted with the new one (single-daemon limitation, see
     * [runningUpstreamKey]); if it is running with the same configuration
     * this is a no-op apart from registering [onStatus].
     */
    fun start(context: Context, upstream: Upstream?, onStatus: (Status) -> Unit = {}) {
        val appContext = context.applicationContext
        synchronized(lock) {
            if (onStatus !in listeners) listeners.add(onStatus)
        }
        lastUpstream = upstream
        onStatus(status)
        // Start the keep-alive service even if Tor is already running:
        // it may have been stopped/killed independently. The service
        // calls back into ensureTorRunning(), which is a no-op when the
        // daemon is already up with this configuration, so this cannot
        // loop or spawn a second daemon.
        startForegroundService(appContext)
        Thread({ startLocked(appContext, upstream) }, "dost-tor-start").start()
    }

    /**
     * Called by [TorForegroundService] on (re)start: make sure the
     * daemon is running with the last requested configuration, without
     * touching the service itself.
     */
    internal fun ensureTorRunning(context: Context) {
        val appContext = context.applicationContext
        Thread({ startLocked(appContext, lastUpstream) }, "dost-tor-ensure").start()
    }

    /** Stop the daemon and the foreground service. Safe if not running. */
    fun stop(context: Context? = null) {
        stopProcess()
        bootstrapPercent = 0
        setStatus(Status.STOPPED, "Tor stopped")
        if (context != null) {
            try {
                context.applicationContext.stopService(
                    Intent(context.applicationContext, TorForegroundService::class.java)
                )
            } catch (e: Exception) {
                Log.w(TAG, "could not stop TorForegroundService", e)
            }
        }
    }

    /** Kill only the daemon process, leaving the service alone. */
    private fun stopProcess() {
        val proc: Process?
        synchronized(lock) {
            proc = process
            process = null
            runningUpstreamKey = null
            adoptedForeignDaemon = false
        }
        if (proc != null) {
            proc.destroy()
            // Give Tor a moment to exit cleanly, then force it. Android's
            // Process has no timed waitFor before API 26 (Java 8
            // Process.waitFor(timeout, unit) arrived with Oreo), so poll.
            val deadline = System.currentTimeMillis() + 5_000
            while (isAlive(proc) && System.currentTimeMillis() < deadline) {
                try {
                    Thread.sleep(100)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
            if (isAlive(proc)) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    proc.destroyForcibly()
                } else {
                    // Pre-Oreo destroy() already sends SIGKILL on Android.
                    proc.destroy()
                }
            }
        }
    }

    // ------------------------------------------------------------------

    private fun isAlive(proc: Process): Boolean = try {
        proc.exitValue()
        false
    } catch (e: IllegalThreadStateException) {
        true
    }

    private fun setStatus(newStatus: Status, message: String) {
        status = newStatus
        lastMessage = message
        Log.i(TAG, "$newStatus: $message")
        val snapshot: List<(Status) -> Unit>
        synchronized(lock) { snapshot = listeners.toList() }
        for (listener in snapshot) {
            try {
                listener(newStatus)
            } catch (e: Exception) {
                Log.w(TAG, "status listener threw", e)
            }
        }
    }

    private fun upstreamKey(upstream: Upstream?): String =
        upstream?.toUrl(includeCredentials = true) ?: ""

    /** Serializes start attempts: public start() and the service's
     * ensureTorRunning() routinely race at launch and must not both
     * spawn a daemon. */
    private val startLock = Any()

    private fun startLocked(context: Context, upstream: Upstream?) {
        synchronized(startLock) { startLockedInner(context, upstream) }
    }

    private fun startLockedInner(context: Context, upstream: Upstream?) {
        val wantedKey = upstreamKey(upstream)
        val alreadyRunning: Boolean
        val configChanged: Boolean
        synchronized(lock) {
            alreadyRunning = process?.let { isAlive(it) } == true ||
                (adoptedForeignDaemon && isSocksPortOpen())
            configChanged = alreadyRunning && runningUpstreamKey != wantedKey
        }
        if (alreadyRunning && !configChanged) return
        if (configChanged) {
            // Single daemon, new egress config: restart it. Only the
            // process is killed; the foreground service stays up.
            Log.w(
                TAG,
                "restarting Tor: upstream config changed " +
                    "(${runningUpstreamKey?.ifEmpty { "none" }} -> ${wantedKey.ifEmpty { "none" }})"
            )
            stopProcess()
            // Wait for the old daemon to release 9050 before respawning,
            // otherwise the adoption check below would adopt the dying
            // process's port.
            val deadline = System.currentTimeMillis() + 5_000
            while (isSocksPortOpen() && System.currentTimeMillis() < deadline) {
                try {
                    Thread.sleep(200)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }

        if (isSocksPortOpen()) {
            // Something already listens on 9050 but we did not spawn it:
            // our own daemon surviving an app-process restart, or another
            // app's Tor (e.g. Orbot). Adopting it means IsolateSOCKSAuth
            // is unverified, so say so loudly instead of silently
            // claiming our configuration. An upstream proxy config
            // (proxy_then_tor) cannot be applied to a foreign daemon at
            // all, so that case fails closed.
            if (upstream != null) {
                setStatus(
                    Status.FAILED,
                    "SOCKS port $SOCKS_PORT is held by a Tor daemon Dost did not start; " +
                        "cannot apply proxy_then_tor upstream config. Stop the other " +
                        "daemon (e.g. Orbot) and retry."
                )
                return
            }
            bootstrapPercent = 100
            synchronized(lock) {
                runningUpstreamKey = wantedKey
                adoptedForeignDaemon = true
            }
            setStatus(
                Status.READY,
                "SOCKS port $SOCKS_PORT already listening (not started by Dost); " +
                    "circuit isolation unverified"
            )
            return
        }

        val nativeDir = context.applicationInfo.nativeLibraryDir
        val torBinary = File(nativeDir, "libtor.so")
        if (!torBinary.exists()) {
            setStatus(
                Status.FAILED,
                "libtor.so not found in $nativeDir; tor-android AAR missing or " +
                    "native libs not extracted (need extractNativeLibs/useLegacyPackaging)"
            )
            return
        }

        val torDir = File(context.filesDir, "tor").apply { mkdirs() }
        val dataDir = File(torDir, "data").apply { mkdirs() }
        val torrc = File(torDir, "torrc")
        try {
            torrc.writeText(buildTorrc(context, torDir, dataDir, upstream))
        } catch (e: Exception) {
            setStatus(Status.FAILED, "could not write torrc: ${e.message}")
            return
        }

        setStatus(Status.STARTING, "starting Tor")
        bootstrapPercent = 0
        val proc: Process = try {
            val builder = ProcessBuilder(torBinary.absolutePath, "-f", torrc.absolutePath)
                .directory(torDir)
                .redirectErrorStream(true)
            // Companion .so files shipped beside libtor.so (if any).
            val env = builder.environment()
            val existing = env["LD_LIBRARY_PATH"]
            env["LD_LIBRARY_PATH"] =
                if (existing.isNullOrEmpty()) nativeDir else "$nativeDir:$existing"
            // Tor wants a writable HOME for nothing in particular, but some
            // builds probe it; point it at our private dir.
            env["HOME"] = torDir.absolutePath
            builder.start()
        } catch (e: Exception) {
            setStatus(
                Status.FAILED,
                "could not exec libtor.so (${e.message}); check extractNativeLibs " +
                    "and that the AAR ships this device's ABI"
            )
            return
        }
        synchronized(lock) {
            process = proc
            runningUpstreamKey = wantedKey
            adoptedForeignDaemon = false
        }
        // Foreground service is started by the public start() entry
        // point (or is the caller, via ensureTorRunning).
        watchProcess(proc)
    }

    /**
     * Drain Tor's stdout/stderr (merged) on a thread: parse bootstrap
     * progress, keep the tail for error reporting, and watch for exit.
     * Readiness = "Bootstrapped 100%" in the log; the SOCKS port opens
     * long before bootstrap finishes, so port polling alone would report
     * READY while circuits still fail. We still poll the port as a
     * cross-check (BOOTSTRAPPING once it accepts) and as a fallback if a
     * future Tor changes its log wording: port open + 100% not seen
     * within the timeout is a failure, not a silent ready.
     */
    private fun watchProcess(proc: Process) {
        val logTail = ArrayDeque<String>()
        val reader = Thread({
            try {
                proc.inputStream.bufferedReader().forEachLine { line ->
                    synchronized(logTail) {
                        logTail.addLast(line)
                        while (logTail.size > 40) logTail.removeFirst()
                    }
                    Log.i(TAG, "tor: $line")
                    val match = BOOTSTRAP_RE.find(line)
                    if (match != null) {
                        val percent = match.groupValues[1].toIntOrNull() ?: 0
                        bootstrapPercent = percent
                        when {
                            percent >= 100 -> setStatus(Status.READY, "Tor bootstrapped 100%")
                            status != Status.READY -> setStatus(
                                Status.BOOTSTRAPPING, "Tor bootstrapping $percent%"
                            )
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "tor log reader ended", e)
            }
        }, "dost-tor-log")
        reader.isDaemon = true
        reader.start()

        Thread({
            val deadline = System.currentTimeMillis() + BOOTSTRAP_TIMEOUT_MS
            while (System.currentTimeMillis() < deadline) {
                if (!isAlive(proc)) {
                    if (status != Status.STOPPED) {
                        val tail = synchronized(logTail) { logTail.joinToString("\n") }
                        synchronized(lock) {
                            if (process === proc) {
                                process = null
                                runningUpstreamKey = null
                            }
                        }
                        setStatus(
                            Status.FAILED,
                            "Tor exited early (code ${runCatching { proc.exitValue() }.getOrNull()}). " +
                                "Log tail:\n$tail"
                        )
                    }
                    return@Thread
                }
                if (status == Status.READY) return@Thread
                if (status == Status.STARTING && isSocksPortOpen()) {
                    setStatus(
                        Status.BOOTSTRAPPING,
                        "SOCKS port open, waiting for bootstrap (log: $bootstrapPercent%)"
                    )
                }
                try {
                    Thread.sleep(500)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return@Thread
                }
            }
            if (status != Status.READY && isAlive(proc)) {
                // Never leave a half-bootstrapped orphan behind: the kill
                // switch would fail against it anyway, and a later start()
                // should get a clean attempt.
                val tail = synchronized(logTail) { logTail.joinToString("\n") }
                setStatus(
                    Status.FAILED,
                    "Tor did not finish bootstrapping in ${BOOTSTRAP_TIMEOUT_MS / 1000}s " +
                        "(stuck at $bootstrapPercent%); check network/firewall. Log tail:\n$tail"
                )
                proc.destroy()
                synchronized(lock) {
                    if (process === proc) {
                        process = null
                        runningUpstreamKey = null
                    }
                }
            }
        }, "dost-tor-watch").apply { isDaemon = true }.start()
    }

    private fun buildTorrc(
        context: Context,
        torDir: File,
        dataDir: File,
        upstream: Upstream?,
    ): String {
        val lines = mutableListOf(
            "# Generated by Dost TorManager; edits are overwritten on start.",
            "ClientOnly 1",
            "SocksPort $SOCKS_HOST:$SOCKS_PORT IsolateSOCKSAuth",
            "DataDirectory ${dataDir.absolutePath}",
            "Log notice stdout",
            // No control port: we manage the process directly, and an open
            // control port is one more local attack surface.
            "ControlPort 0",
            "AvoidDiskWrites 1",
        )
        geoIpFile(context, torDir, "geoip")?.let { lines.add("GeoIPFile ${it.absolutePath}") }
        geoIpFile(context, torDir, "geoip6")?.let { lines.add("GeoIPv6File ${it.absolutePath}") }
        if (upstream != null) {
            lines.addAll(upstreamTorrcLines(upstream))
        }
        return lines.joinToString("\n", postfix = "\n")
    }

    /**
     * torrc lines to egress through [upstream] before Tor
     * (proxy_then_tor), mirroring desktop `tor_proxy_args`. Values are
     * validated to contain no whitespace: torrc is line-based, so a
     * crafted proxy password containing a newline could otherwise inject
     * arbitrary torrc directives.
     */
    private fun upstreamTorrcLines(upstream: Upstream): List<String> {
        fun clean(value: String, what: String): String {
            require(value.none { it.isWhitespace() }) {
                "proxy $what contains whitespace, cannot put it in torrc"
            }
            return value
        }
        val hostPort = "${clean(upstream.host, "host")}:${upstream.port}"
        return if (upstream.scheme == "socks5") {
            val lines = mutableListOf("Socks5Proxy $hostPort")
            if (upstream.username.isNotEmpty()) {
                lines.add("Socks5ProxyUsername ${clean(upstream.username, "username")}")
                lines.add("Socks5ProxyPassword ${clean(upstream.password, "password")}")
            }
            lines
        } else {
            val lines = mutableListOf("HTTPSProxy $hostPort")
            if (upstream.username.isNotEmpty()) {
                lines.add(
                    "HTTPSProxyAuthenticator " +
                        "${clean(upstream.username, "username")}:${clean(upstream.password, "password")}"
                )
            }
            lines
        }
    }

    /**
     * Locate a GeoIP data file: existing copy in filesDir/tor, then
     * assets (`<name>` or `tor/<name>`, copied out because Tor needs a
     * real path), then the native lib dir. Returns null if absent; Tor
     * works without it.
     */
    private fun geoIpFile(context: Context, torDir: File, name: String): File? {
        val local = File(torDir, name)
        if (local.exists() && local.length() > 0) return local
        for (assetPath in listOf(name, "tor/$name")) {
            try {
                context.assets.open(assetPath).use { input ->
                    local.outputStream().use { output -> input.copyTo(output) }
                }
                if (local.length() > 0) return local
            } catch (e: Exception) {
                // Not in assets under this path; try the next location.
            }
        }
        val inNativeDir = File(context.applicationInfo.nativeLibraryDir, name)
        if (inNativeDir.exists()) return inNativeDir
        return null
    }

    private fun startForegroundService(context: Context) {
        try {
            val intent = Intent(context, TorForegroundService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        } catch (e: Exception) {
            // E.g. ForegroundServiceStartNotAllowedException if start() was
            // called from the background on Android 12+. Tor still runs;
            // it just loses the keep-alive protection. MainActivity should
            // call start() while foregrounded.
            Log.w(TAG, "could not start TorForegroundService; Tor runs unprotected", e)
        }
    }

    private val BOOTSTRAP_RE = Regex("""Bootstrapped\s+(\d+)%""")
    private const val BOOTSTRAP_TIMEOUT_MS = 120_000L
}
