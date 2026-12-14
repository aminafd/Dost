package com.aminafd.dost

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log

/**
 * Foreground service whose only job is to keep the app process (and
 * therefore the Tor child process [TorManager] spawned) alive while a
 * Tor profile is open, with the mandatory persistent notification.
 *
 * It does not own the Tor process: [TorManager] does, in the same app
 * process. If Android kills and restarts this service (START_STICKY),
 * [onStartCommand] re-asks [TorManager] to start Tor, which is a no-op
 * if the daemon survived and a fresh start if it did not.
 *
 * Manifest requirements (Gradle/manifest agent, please note):
 * ```xml
 * <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
 * <!-- Android 14+ also needs the type-specific permission matching
 *      foregroundServiceType below, e.g. FOREGROUND_SERVICE_DATA_SYNC,
 *      or FOREGROUND_SERVICE_SPECIAL_USE with the subtype property. -->
 * <service
 *     android:name=".TorForegroundService"
 *     android:exported="false"
 *     android:foregroundServiceType="dataSync" />
 * ```
 * Which type Play policy accepts for a Tor daemon is a policy question,
 * not a code one: `dataSync` has runtime limits on Android 15+
 * (6h/day), `specialUse` needs a declared subtype and Play review.
 * The code below tries the typed `startForeground` first and falls back
 * to the untyped call, so either manifest choice works at runtime on
 * most versions; a mismatch on Android 14+ throws and is logged.
 *
 * No wake lock is held: Tor only needs CPU when traffic flows, and a
 * partial wake lock would drain battery for every open profile. Doze
 * may delay circuit maintenance while the screen is off; that is the
 * same trade-off Orbot makes without its wake-lock option.
 */
class TorForegroundService : Service() {

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Log.i(TAG, "stop requested from notification")
            // TorManager.stop also stopService()s us; guard against the
            // resulting re-entry by stopping ourselves first.
            stopForegroundCompat()
            stopSelf()
            TorManager.stop(applicationContext)
            return START_NOT_STICKY
        }
        startForegroundCompat(buildNotification())
        // No-op if already running with the current config; restarts the
        // daemon if this service was recreated after a kill. Within the
        // same process TorManager remembers the last upstream, so a
        // proxy_then_tor configuration is restored too. After a full
        // process death that memory is gone and this restarts *plain*
        // Tor: if the open profile is proxy_then_tor, MainActivity must
        // re-call TorManager.start(context, upstream) on resume before
        // loading pages, because until then traffic goes straight to
        // Tor entry nodes instead of via the proxy (and the kill-switch
        // exit-IP check would still pass: the exit is a Tor exit either
        // way).
        TorManager.ensureTorRunning(applicationContext)
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        // Deliberately do NOT stop Tor here: onDestroy also runs when the
        // system tears the service down under memory pressure, and
        // TorManager.stop() is the explicit user-facing off switch.
        // If the whole process is being killed, the Tor child gets
        // SIGPIPE/reaped with it anyway.
        super.onDestroy()
    }

    // ------------------------------------------------------------------

    private fun buildNotification(): Notification {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this, 0, it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, TorForegroundService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("Dost Tor is running")
            .setContentText("SOCKS5 on ${TorManager.SOCKS_HOST}:${TorManager.SOCKS_PORT}")
            // System drawable: the app icon resource name belongs to the
            // Gradle/UI agents; swap for R.mipmap.ic_launcher when known.
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setOngoing(true)
            .setContentIntent(contentIntent)
            .addAction(
                Notification.Action.Builder(null, "Stop Tor", stopIntent).build()
            )
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                "Tor daemon",
                // LOW: persistent but silent, no heads-up.
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shown while the Tor daemon is running"
                setShowBadge(false)
            }
        )
    }

    private fun startForegroundCompat(notification: Notification) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // Typed overload (API 29+). Type must match the manifest's
                // foregroundServiceType; see class doc.
                startForeground(
                    NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            Log.w(TAG, "typed startForeground failed, retrying untyped", e)
            try {
                startForeground(NOTIFICATION_ID, notification)
            } catch (e2: Exception) {
                // Android 12+ background-start restrictions or a missing
                // FOREGROUND_SERVICE permission. Tor keeps running
                // unprotected; surface in logcat, do not crash the app.
                Log.e(TAG, "startForeground failed; Tor runs unprotected", e2)
            }
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    companion object {
        private const val TAG = "DostTorService"
        private const val CHANNEL_ID = "dost_tor"
        private const val NOTIFICATION_ID = 9050
        const val ACTION_STOP = "com.aminafd.dost.action.STOP_TOR"
    }
}
