package com.aminafd.dost

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class VaultCryptoTest {

    private val passphrase = "dost-test-passphrase"
    private val plaintext = "dost vault test vector plaintext"

    /**
     * Desktop-generated AES-256-GCM vector: produced by
     * `launcher.vault.encrypt("dost-test-passphrase",
     * b"dost vault test vector plaintext")` with the `cryptography`
     * package installed (AES path). Salt/nonce are random per run;
     * this captured blob must decrypt to the plaintext above.
     */
    private val desktopAesBlob = """
        {"version": 1, "cipher": "aes-256-gcm+scrypt",
         "salt": "F5GFdKN3JUsxiIBYqw/JlQ==", "nonce": "Agj5EdmFDq1glZsD",
         "ciphertext": "gx7JIJ5+4RUrJHVtOUwQEifza0x1ZxVxqLBfI9XK7p76fGjSNqYNTU4IUIsBhZlg"}
    """.trimIndent()

    /**
     * Desktop-generated stdlib-fallback vector: same call without the
     * `cryptography` package (hmac-sha256-ctr path). Must also decrypt
     * to the plaintext above.
     */
    private val desktopHmacBlob = """
        {"version": 1, "cipher": "hmac-sha256-ctr+scrypt (stdlib fallback, unaudited)",
         "salt": "bi/ZVuxTCh9zFbDzzYfb0A==", "nonce": "Nxmzk2w5B0E2SBs0",
         "ciphertext": "VTkhlCMi0O2JHEhXzK1x9soT8Dn3oioCJDL/bW853vw=",
         "tag": "ykIoxwJXG3ixKQQm3EXxfO+zR7eVCREUrBe1/Aszt8E="}
    """.trimIndent()

    @Test
    fun decryptsDesktopAesGcmVector() {
        val out = VaultCrypto.decrypt(passphrase, JSONObject(desktopAesBlob))
        assertEquals(plaintext, String(out, Charsets.UTF_8))
    }

    @Test
    fun decryptsDesktopHmacFallbackVector() {
        val out = VaultCrypto.decrypt(passphrase, JSONObject(desktopHmacBlob))
        assertEquals(plaintext, String(out, Charsets.UTF_8))
    }

    @Test
    fun encryptDecryptRoundTrip() {
        val blob = VaultCrypto.encrypt(passphrase, plaintext.toByteArray())
        assertEquals(1, blob.getInt("version"))
        assertEquals("aes-256-gcm+scrypt", blob.getString("cipher"))
        val out = VaultCrypto.decrypt(passphrase, blob)
        assertEquals(plaintext, String(out, Charsets.UTF_8))
    }

    @Test
    fun wrongPassphraseThrows() {
        assertThrows(VaultException::class.java) {
            VaultCrypto.decrypt("wrong-passphrase", JSONObject(desktopAesBlob))
        }
        assertThrows(VaultException::class.java) {
            VaultCrypto.decrypt("wrong-passphrase", JSONObject(desktopHmacBlob))
        }
    }

    @Test
    fun malformedAndUnknownCipherThrow() {
        assertThrows(VaultException::class.java) {
            VaultCrypto.decrypt(passphrase, JSONObject("{}"))
        }
        val blob = JSONObject(desktopAesBlob).put("cipher", "rot13+scrypt")
        assertThrows(VaultException::class.java) {
            VaultCrypto.decrypt(passphrase, blob)
        }
    }

    /**
     * scrypt against Python `hashlib.scrypt` at the exact vault
     * parameters: password "dost-test-passphrase", salt 00..0f,
     * n=32768, r=8, p=1, dklen=64.
     */
    @Test
    fun scryptMatchesHashlibAtVaultParams() {
        val salt = ByteArray(16) { it.toByte() }
        val dk = Scrypt.derive(
            passphrase.toByteArray(Charsets.UTF_8), salt,
            n = 32768, r = 8, p = 1, dkLen = 64,
        )
        assertEquals(
            "7d1883bb921c785c613436379f522b44ecda0ef88e45092e81d9b1a99e4f030c" +
                "be5504ee867c651e829e8499f152172518517582fd2938b1f8f84b0799b657dc",
            dk.toHex(),
        )
    }

    /** RFC 7914 / hashlib small vector: empty password and salt. */
    @Test
    fun scryptMatchesHashlibSmallVector() {
        val dk = Scrypt.derive(ByteArray(0), ByteArray(0), n = 16, r = 1, p = 1, dkLen = 64)
        assertEquals(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442f" +
                "cd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
            dk.toHex(),
        )
        assertArrayEquals(dk, Scrypt.derive(ByteArray(0), ByteArray(0), 16, 1, 1, 64))
    }

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }
}
