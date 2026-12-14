package com.aminafd.dost

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.view.KeyEvent
import android.view.ViewGroup
import android.widget.*
import org.mozilla.geckoview.GeckoSession
import org.mozilla.geckoview.GeckoView

/** Minimal GeckoView browsing: address bar, back/forward/reload. */
class BrowserActivity : Activity() {
    private lateinit var session: GeckoSession
    private lateinit var urlBar: EditText
    private var burner = false
    private var profileName = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        profileName = intent.getStringExtra("profile") ?: "default"
        burner = intent.getBooleanExtra("burner", false)
        val profile = Profile(
            name = profileName,
            seed = intent.getStringExtra("seed") ?: profileName,
            proxyMode = ProxyMode.fromWire(intent.getStringExtra("mode")),
            proxyUrl = intent.getStringExtra("proxyUrl") ?: "")

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#14161c"))
        }
        val bar = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val back = Button(this).apply { text = "←" }
        val fwd = Button(this).apply { text = "→" }
        val reload = Button(this).apply { text = "⟳" }
        urlBar = EditText(this).apply {
            hint = "Search or enter address"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            setSingleLine(true)
        }
        bar.addView(back); bar.addView(fwd); bar.addView(reload)
        bar.addView(urlBar, LinearLayout.LayoutParams(0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(bar)

        val runtime = GeckoEngine.createRuntime(this, profile)
        GeckoEngine.installUBlockOrigin(runtime)
        session = GeckoEngine.newSession(runtime)
        session.navigationDelegate = object : GeckoSession.NavigationDelegate {
            override fun onLocationChange(
                s: GeckoSession, url: String?,
                perms: MutableList<GeckoSession.PermissionDelegate.ContentPermission>,
                hasUserGesture: Boolean) {
                if (url != null) urlBar.setText(url)
            }
            override fun onCanGoBack(s: GeckoSession, canGoBack: Boolean) {
                back.isEnabled = canGoBack
            }
            override fun onCanGoForward(s: GeckoSession, canGoForward: Boolean) {
                fwd.isEnabled = canGoForward
            }
        }
        session.open(runtime)
        val view = GeckoView(this)
        view.setSession(session)
        root.addView(view, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)

        back.setOnClickListener { session.goBack() }
        fwd.setOnClickListener { session.goForward() }
        reload.setOnClickListener { session.reload() }
        urlBar.setOnKeyListener { _, key, event ->
            if (key == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN) {
                load(urlBar.text.toString()); true
            } else false
        }
        session.loadUri("about:blank")
    }

    private fun load(input: String) {
        val q = input.trim()
        val url = when {
            q.startsWith("http://") || q.startsWith("https://") ||
                q.startsWith("about:") -> q
            q.contains(".") && !q.contains(" ") -> "https://$q"
            else -> "https://duckduckgo.com/?q=" +
                java.net.URLEncoder.encode(q, "UTF-8")
        }
        session.loadUri(url)
    }

    override fun onDestroy() {
        try { session.close() } catch (e: Exception) { /* already closed */ }
        if (burner) {
            // Shred ephemeral profile dir (best-effort overwrite+delete).
            val dir = java.io.File(filesDir, "profiles/$profileName")
            dir.walkBottomUp().forEach { f ->
                if (f.isFile) try {
                    f.outputStream().use { it.write(ByteArray(f.length().toInt())) }
                } catch (e: Exception) { /* ignore */ }
                f.delete()
            }
        }
        super.onDestroy()
    }
}
