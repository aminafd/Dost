package com.aminafd.dost

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.ViewGroup
import android.widget.*

/**
 * Dost Android dashboard: dark profile list matching desktop Dost.
 * Launch flow: start Tor (if needed) -> wait READY -> kill-switch
 * gate -> BrowserActivity. Fail closed on any gate failure.
 */
class MainActivity : Activity() {
    private lateinit var store: ProfileStore
    private lateinit var listView: ListView
    private lateinit var status: TextView
    private var profiles: List<Profile> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = ProfileStore(filesDir)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#14161c"))
            setPadding(32, 48, 32, 32)
        }
        root.addView(TextView(this).apply {
            text = "Dost — a privacy browser that's on your side"
            setTextColor(Color.WHITE); textSize = 20f
        })
        status = TextView(this).apply {
            text = "Tor: ${TorManager.status}"
            setTextColor(Color.parseColor("#9aa3b2")); textSize = 13f
        }
        root.addView(status)
        listView = ListView(this)
        root.addView(listView, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Button(this).apply {
            text = "New profile"; setOnClickListener { createDialog() }
        })
        row.addView(Button(this).apply {
            text = "🔥 Burner"; setOnClickListener { launchBurner() }
        })
        row.addView(Button(this).apply {
            text = "Stop Tor"; setOnClickListener {
                TorManager.stop(this@MainActivity); refreshStatus()
            }
        })
        root.addView(row)
        setContentView(root)
        listView.setOnItemClickListener { _, _, pos, _ -> launch(profiles[pos]) }
        listView.setOnItemLongClickListener { _, _, pos, _ ->
            profileMenu(profiles[pos]); true
        }
        refresh()
    }

    private fun refreshStatus() {
        status.text = "Tor: ${TorManager.status} ${TorManager.lastMessage}"
    }

    private fun refresh() {
        profiles = store.list()
        listView.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_2,
            android.R.id.text1, profiles.map {
                "${it.name}  [${it.proxyMode.wire}]" +
                    if (it.tags.isEmpty()) "" else "  ${it.tags.joinToString(",")}"
            })
        refreshStatus()
    }

    private fun createDialog() {
        val name = EditText(this).apply { hint = "Profile name" }
        val proxy = EditText(this).apply {
            hint = "Proxy (optional): host:port:user:pass or URL"
        }
        val modes = arrayOf("tor", "none", "custom", "tor_then_proxy", "proxy_then_tor")
        val spinner = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity,
                android.R.layout.simple_spinner_dropdown_item, modes)
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(name); addView(spinner); addView(proxy)
        }
        AlertDialog.Builder(this).setTitle("New profile").setView(box)
            .setPositiveButton("Save") { _, _ ->
                try {
                    store.create(Profile(
                        name = name.text.toString().trim(),
                        seed = name.text.toString().trim(),
                        proxyMode = ProxyMode.fromWire(modes[spinner.selectedItemPosition]),
                        proxyUrl = proxy.text.toString().trim()))
                    refresh()
                } catch (e: Exception) { toast(e.message ?: "error") }
            }.setNegativeButton("Cancel", null).show()
    }

    private fun profileMenu(p: Profile) {
        val items = arrayOf("Launch", "Stealth Score", "Export .dostpack", "Delete")
        AlertDialog.Builder(this).setTitle(p.name).setItems(items) { _, i ->
            when (i) {
                0 -> launch(p)
                1 -> stealth(p)
                2 -> exportPack(p)
                3 -> { store.delete(p.name); refresh() }
            }
        }.show()
    }

    private fun stealth(p: Profile) {
        status.text = "Checking exit IP…"
        KillSwitch.checkAsync(p) { r ->
            runOnUiThread {
                status.text = if (r.allowed) "Exit: ${r.exitIp} (${r.exitCountry})"
                              else "Blocked: ${r.reason}"
            }
        }
    }

    private fun exportPack(p: Profile) {
        val pass = EditText(this).apply {
            hint = "Pack passphrase"; inputType = 129 // password
        }
        AlertDialog.Builder(this).setTitle("Export .dostpack").setView(pass)
            .setPositiveButton("Export") { _, _ ->
                Thread {
                    try {
                        val text = DostPack.exportPack(p, "[]", pass.text.toString())
                        val f = java.io.File(getExternalFilesDir(null), "${p.name}.dostpack")
                        f.writeText(text)
                        runOnUiThread { toast("Saved ${f.absolutePath}") }
                    } catch (e: Exception) {
                        runOnUiThread { toast(e.message ?: "export failed") }
                    }
                }.start()
            }.setNegativeButton("Cancel", null).show()
    }

    private fun launchBurner() {
        val p = Profile(name = "burner", seed = "burner-${System.nanoTime()}",
            proxyMode = ProxyMode.TOR)
        launch(p, burner = true)
    }

    private fun launch(p: Profile, burner: Boolean = false) {
        GeckoEngine.proxyWarning(p)?.let { toast(it) }
        val needsTor = p.proxyMode != ProxyMode.NONE && p.proxyMode != ProxyMode.CUSTOM
        fun gateAndOpen() {
            status.text = "Verifying exit IP…"
            KillSwitch.checkAsync(p) { r ->
                runOnUiThread {
                    if (!r.allowed) {
                        status.text = "Kill switch blocked launch: ${r.reason}"
                        return@runOnUiThread
                    }
                    status.text = "Exit: ${r.exitIp} (${r.exitCountry})"
                    startActivity(Intent(this, BrowserActivity::class.java).apply {
                        putExtra("profile", p.name)
                        putExtra("seed", p.seed)
                        putExtra("mode", p.proxyMode.wire)
                        putExtra("proxyUrl", p.proxyUrl)
                        putExtra("burner", burner)
                    })
                }
            }
        }
        if (!needsTor) { gateAndOpen(); return }
        status.text = "Starting Tor…"
        val upstream = if (p.proxyMode == ProxyMode.PROXY_THEN_TOR)
            try { parseProxyInput(p.proxyUrl) } catch (e: Exception) { null } else null
        TorManager.start(this, upstream) { st ->
            runOnUiThread {
                refreshStatus()
                if (st == TorManager.Status.READY) gateAndOpen()
                else if (st == TorManager.Status.FAILED)
                    status.text = "Tor failed: ${TorManager.lastMessage}"
            }
        }
    }

    private fun toast(msg: String) =
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
