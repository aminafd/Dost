package com.aminafd.dost

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ProfileTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun crudRoundTrip() {
        val store = ProfileStore(tmp.newFolder("dost"))
        val created = store.create(
            name = "alpha",
            proxyMode = ProxyMode.CUSTOM,
            proxyUrl = "http://proxy.example.com:8080",
            tags = listOf("a", "b"),
            notes = "note",
        )
        assertEquals("alpha", created.seed) // seed defaults to name
        assertTrue(created.killSwitch)

        store.create(name = "beta", proxyMode = ProxyMode.TOR)
        assertEquals(listOf("alpha", "beta"), store.list().map { it.name })
        assertEquals(created, store.get("alpha"))

        val updated = store.update(created.copy(notes = "changed", killSwitch = false))
        assertEquals("changed", store.get("alpha").notes)
        assertEquals(updated, store.get("alpha"))

        store.delete("beta")
        assertEquals(listOf("alpha"), store.list().map { it.name })
        assertThrows(NoSuchElementException::class.java) { store.get("beta") }
        assertThrows(NoSuchElementException::class.java) { store.delete("beta") }
    }

    @Test
    fun duplicateAndInvalidRejected() {
        val store = ProfileStore(tmp.newFolder("dost"))
        store.create(name = "alpha")
        assertThrows(IllegalArgumentException::class.java) {
            store.create(name = "alpha")
        }
        assertThrows(IllegalArgumentException::class.java) {
            store.create(name = "bad name!")
        }
        assertThrows(IllegalArgumentException::class.java) {
            store.create(name = "gamma", proxyMode = ProxyMode.CUSTOM)
        }
        assertThrows(IllegalArgumentException::class.java) {
            store.create(name = "delta", proxyMode = ProxyMode.PROXY_THEN_TOR)
        }
    }

    @Test
    fun cloneGetsFreshSeedSameSettings() {
        val store = ProfileStore(tmp.newFolder("dost"))
        store.create(
            name = "alpha", seed = "fixed-seed",
            proxyMode = ProxyMode.TOR, tags = listOf("x"), notes = "n",
        )
        val clone = store.clone("alpha", "alpha-copy")
        assertEquals("alpha-copy", clone.name)
        assertNotEquals("fixed-seed", clone.seed)
        assertTrue(clone.seed.startsWith("alpha-copy-"))
        assertEquals(ProxyMode.TOR, clone.proxyMode)
        assertEquals(listOf("x"), clone.tags)
        assertEquals(clone, store.get("alpha-copy"))
    }

    @Test
    fun jsonUsesDesktopSnakeCaseKeys() {
        val profile = Profile(
            name = "alpha", seed = "s", proxyMode = ProxyMode.TOR_THEN_PROXY,
            proxyUrl = "http://h:1", tags = listOf("t"), notes = "n",
            killSwitch = false,
        )
        val json = profile.toJson()
        assertEquals("tor_then_proxy", json.getString("proxy_mode"))
        assertEquals("http://h:1", json.getString("proxy_url"))
        assertEquals(false, json.getBoolean("kill_switch"))
        assertEquals(profile, Profile.fromJson(json))
    }

    @Test
    fun fromJsonIgnoresDesktopOnlyKeys() {
        // Shape produced by desktop dataclasses.asdict(Profile).
        val json = JSONObject(
            """
            {"name": "alpha", "seed": "s", "os_name": null,
             "proxy_mode": "custom", "proxy_url": "http://h:8080",
             "proxy_credential_ref": "alpha", "firefox_version": "128.0",
             "tags": ["t"], "notes": "n", "kill_switch": true,
             "geo_cache": {}, "created_at": 1700000000.0}
            """.trimIndent()
        )
        val profile = Profile.fromJson(json)
        assertEquals("alpha", profile.name)
        assertEquals(ProxyMode.CUSTOM, profile.proxyMode)
        assertEquals(listOf("t"), profile.tags)
    }
}
