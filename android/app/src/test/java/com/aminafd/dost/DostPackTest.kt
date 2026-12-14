package com.aminafd.dost

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DostPackTest {

    private val profile = Profile(
        name = "work",
        seed = "work-seed-123",
        proxyMode = ProxyMode.TOR_THEN_PROXY,
        proxyUrl = "http://user:pass@proxy.example.com:8080",
        tags = listOf("job", "eu"),
        notes = "main work profile",
        killSwitch = true,
    )
    private val cookiesJson = """
        [{"name": "session", "value": "abc123", "domain": ".example.com",
          "path": "/", "expiry": 1893456000, "secure": true,
          "httpOnly": true, "sameSite": 1}]
    """.trimIndent()

    @Test
    fun exportImportRoundTrip() {
        val pack = DostPack.exportPack(
            profile, cookiesJson, "pack-passphrase",
            userJs = "user_pref(\"media.peerconnection.enabled\", false);\n",
        )
        // Outer shape matches desktop: magic/version/vault, no plaintext.
        val outer = JSONObject(pack)
        assertEquals("dostpack", outer.getString("magic"))
        assertEquals(1, outer.getInt("version"))
        assertTrue(outer.has("vault"))
        assertTrue("work" !in pack)
        assertTrue("abc123" !in pack)

        val result = DostPack.importPack(pack, "pack-passphrase")
        assertEquals(profile, result.profile)
        assertEquals(cookiesJson, result.cookiesJson)
        assertTrue("media.peerconnection.enabled" in result.userJs)
    }

    @Test
    fun importWithoutUserJs() {
        val pack = DostPack.exportPack(profile, "[]", "pw")
        val result = DostPack.importPack(pack, "pw")
        assertEquals(profile, result.profile)
        assertEquals("[]", result.cookiesJson)
        assertEquals("", result.userJs)
    }

    @Test
    fun nameClashGetsSuffix() {
        val pack = DostPack.exportPack(profile, cookiesJson, "pw")
        val first = DostPack.importPack(pack, "pw", existingNames = setOf("work"))
        assertEquals("work-2", first.profile.name)
        val second = DostPack.importPack(
            pack, "pw", existingNames = setOf("work", "work-2"),
        )
        assertEquals("work-3", second.profile.name)
        // Other fields survive the rename.
        assertEquals(profile.seed, second.profile.seed)
        assertEquals(profile.proxyUrl, second.profile.proxyUrl)
    }

    @Test
    fun explicitNewNameAlsoClashChecked() {
        val pack = DostPack.exportPack(profile, cookiesJson, "pw")
        val result = DostPack.importPack(
            pack, "pw", existingNames = setOf("renamed"), newName = "renamed",
        )
        assertEquals("renamed-2", result.profile.name)
    }

    @Test
    fun wrongPassphraseThrows() {
        val pack = DostPack.exportPack(profile, cookiesJson, "pw")
        assertThrows(VaultException::class.java) {
            DostPack.importPack(pack, "wrong")
        }
    }

    @Test
    fun badMagicAndGarbageThrow() {
        assertThrows(VaultException::class.java) {
            DostPack.importPack("{\"magic\": \"nope\"}", "pw")
        }
        assertThrows(VaultException::class.java) {
            DostPack.importPack("not json at all", "pw")
        }
    }

    @Test
    fun emptyPassphraseExportThrows() {
        assertThrows(IllegalArgumentException::class.java) {
            DostPack.exportPack(profile, cookiesJson, "")
        }
    }
}
