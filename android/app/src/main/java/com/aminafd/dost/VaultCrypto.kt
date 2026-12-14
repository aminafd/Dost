package com.aminafd.dost

import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class VaultException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * Encrypted vault blob, byte-compatible with desktop `launcher/vault.py`:
 *
 *   key material = scrypt(passphrase, salt16, n=32768, r=8, p=1, dklen=64)
 *   AES-256-GCM key = material[0..32], nonce = 12 random bytes,
 *   ciphertext includes the 16-byte GCM tag appended (as in Python
 *   `cryptography` AESGCM and JCA "AES/GCM/NoPadding" alike).
 *
 *   blob = {"version":1, "cipher":"aes-256-gcm+scrypt",
 *           "salt":b64, "nonce":b64, "ciphertext":b64}
 *
 * Decrypt also accepts the desktop stdlib fallback cipher
 * "hmac-sha256-ctr+scrypt (stdlib fallback, unaudited)":
 * enc_key = material[0..32], mac_key = material[32..64],
 * keystream block i = HMAC-SHA256(enc_key, nonce || i as u64 BE),
 * tag = HMAC-SHA256(mac_key, salt || nonce || ciphertext).
 * Encrypt always writes AES-256-GCM (always available in Android JCA).
 */
object VaultCrypto {

    const val CIPHER_AES = "aes-256-gcm+scrypt"
    const val CIPHER_HMAC_FALLBACK =
        "hmac-sha256-ctr+scrypt (stdlib fallback, unaudited)"

    // Desktop _SCRYPT = dict(n=2**15, r=8, p=1, dklen=64)
    private const val SCRYPT_N = 32768
    private const val SCRYPT_R = 8
    private const val SCRYPT_P = 1
    private const val SCRYPT_DKLEN = 64

    fun encrypt(passphrase: String, plaintext: ByteArray): JSONObject {
        val random = SecureRandom()
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val material = derive(passphrase, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(material.copyOfRange(0, 32), "AES"),
            GCMParameterSpec(128, nonce),
        )
        val ciphertext = cipher.doFinal(plaintext)
        return JSONObject()
            .put("version", 1)
            .put("cipher", CIPHER_AES)
            .put("salt", b64e(salt))
            .put("nonce", b64e(nonce))
            .put("ciphertext", b64e(ciphertext))
    }

    fun decrypt(passphrase: String, blob: JSONObject): ByteArray {
        val salt: ByteArray
        val nonce: ByteArray
        val ciphertext: ByteArray
        val cipherName: String
        try {
            salt = b64d(blob.getString("salt"))
            nonce = b64d(blob.getString("nonce"))
            ciphertext = b64d(blob.getString("ciphertext"))
            cipherName = blob.getString("cipher")
        } catch (e: Exception) {
            throw VaultException("malformed vault file", e)
        }
        if (cipherName != CIPHER_AES && cipherName != CIPHER_HMAC_FALLBACK) {
            throw VaultException("unknown vault cipher: '$cipherName'")
        }
        val material = derive(passphrase, salt)
        return if (cipherName == CIPHER_AES) {
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(material.copyOfRange(0, 32), "AES"),
                    GCMParameterSpec(128, nonce),
                )
                cipher.doFinal(ciphertext)
            } catch (e: Exception) {
                throw VaultException("wrong passphrase or corrupted vault", e)
            }
        } else {
            val encKey = material.copyOfRange(0, 32)
            val macKey = material.copyOfRange(32, 64)
            val expected = hmacSha256(macKey, salt + nonce + ciphertext)
            val tag = try {
                b64d(blob.optString("tag", ""))
            } catch (e: Exception) {
                ByteArray(0)
            }
            if (!MessageDigest.isEqual(expected, tag)) {
                throw VaultException("wrong passphrase or corrupted vault")
            }
            stdlibCrypt(encKey, nonce, ciphertext)
        }
    }

    private fun derive(passphrase: String, salt: ByteArray): ByteArray =
        Scrypt.derive(
            passphrase.toByteArray(Charsets.UTF_8), salt,
            SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN,
        )

    /** Desktop `_stdlib_crypt`: HMAC-SHA256 counter-mode keystream XOR. */
    private fun stdlibCrypt(key: ByteArray, nonce: ByteArray, data: ByteArray): ByteArray {
        val out = ByteArray(data.size)
        var counter = 0L
        var offset = 0
        while (offset < data.size) {
            val counterBytes = ByteArray(8) { i ->
                (counter ushr (56 - 8 * i)).toByte()
            }
            val block = hmacSha256(key, nonce + counterBytes)
            val take = minOf(block.size, data.size - offset)
            for (i in 0 until take) {
                out[offset + i] = (data[offset + i].toInt() xor block[i].toInt()).toByte()
            }
            offset += take
            counter++
        }
        return out
    }

    internal fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun b64e(raw: ByteArray): String = Base64.getEncoder().encodeToString(raw)
    private fun b64d(text: String): ByteArray = Base64.getDecoder().decode(text)
}

/**
 * Pure-Kotlin scrypt (RFC 7914). Android's JCA has no scrypt provider,
 * so this implements PBKDF2-HMAC-SHA256 (via javax.crypto.Mac),
 * Salsa20/8 core, BlockMix and ROMix directly.
 *
 * Verified against Python `hashlib.scrypt` vectors in VaultCryptoTest.
 */
object Scrypt {

    fun derive(
        password: ByteArray,
        salt: ByteArray,
        n: Int,
        r: Int,
        p: Int,
        dkLen: Int,
    ): ByteArray {
        require(n > 1 && (n and (n - 1)) == 0) { "scrypt n must be a power of two > 1" }
        require(r > 0 && p > 0 && dkLen > 0) { "scrypt r/p/dkLen must be positive" }

        val blockSize = 128 * r
        val b = pbkdf2HmacSha256(password, salt, 1, p * blockSize)
        val x = IntArray(32 * r)
        val y = IntArray(32 * r)
        // V holds n blocks of 32r ints: for the vault params
        // (n=32768, r=8) that is 8M ints = 32 MiB, same as desktop.
        val v = IntArray(n * 32 * r)
        for (i in 0 until p) {
            bytesToInts(b, i * blockSize, x)
            roMix(x, y, v, n, r)
            intsToBytes(x, b, i * blockSize)
        }
        return pbkdf2HmacSha256(password, b, 1, dkLen)
    }

    private fun roMix(x: IntArray, y: IntArray, v: IntArray, n: Int, r: Int) {
        val blockInts = 32 * r
        for (i in 0 until n) {
            System.arraycopy(x, 0, v, i * blockInts, blockInts)
            blockMix(x, y, r)
        }
        val mask = n - 1 // n is a power of two
        repeat(n) {
            // Integerify: little-endian u64 at start of last 64-byte block.
            val last = blockInts - 16
            val j = (x[last].toLong() and 0xFFFFFFFFL) and mask.toLong()
            val vOffset = j.toInt() * blockInts
            for (k in 0 until blockInts) x[k] = x[k] xor v[vOffset + k]
            blockMix(x, y, r)
        }
    }

    /** BlockMix with Salsa20/8: B (2r blocks) -> Y, result back into [b]. */
    private fun blockMix(b: IntArray, y: IntArray, r: Int) {
        val x = IntArray(16)
        System.arraycopy(b, (2 * r - 1) * 16, x, 0, 16)
        for (i in 0 until 2 * r) {
            for (k in 0 until 16) x[k] = x[k] xor b[i * 16 + k]
            salsa208(x)
            System.arraycopy(x, 0, y, i * 16, 16)
        }
        // B' = (Y0, Y2, ..., Y_{2r-2}, Y1, Y3, ..., Y_{2r-1})
        for (i in 0 until r) {
            System.arraycopy(y, (2 * i) * 16, b, i * 16, 16)
            System.arraycopy(y, (2 * i + 1) * 16, b, (r + i) * 16, 16)
        }
    }

    /** Salsa20/8 core, in place, including the final feed-forward add. */
    private fun salsa208(b: IntArray) {
        var x0 = b[0]; var x1 = b[1]; var x2 = b[2]; var x3 = b[3]
        var x4 = b[4]; var x5 = b[5]; var x6 = b[6]; var x7 = b[7]
        var x8 = b[8]; var x9 = b[9]; var x10 = b[10]; var x11 = b[11]
        var x12 = b[12]; var x13 = b[13]; var x14 = b[14]; var x15 = b[15]
        repeat(4) { // 8 rounds = 4 double rounds
            x4 = x4 xor Integer.rotateLeft(x0 + x12, 7)
            x8 = x8 xor Integer.rotateLeft(x4 + x0, 9)
            x12 = x12 xor Integer.rotateLeft(x8 + x4, 13)
            x0 = x0 xor Integer.rotateLeft(x12 + x8, 18)
            x9 = x9 xor Integer.rotateLeft(x5 + x1, 7)
            x13 = x13 xor Integer.rotateLeft(x9 + x5, 9)
            x1 = x1 xor Integer.rotateLeft(x13 + x9, 13)
            x5 = x5 xor Integer.rotateLeft(x1 + x13, 18)
            x14 = x14 xor Integer.rotateLeft(x10 + x6, 7)
            x2 = x2 xor Integer.rotateLeft(x14 + x10, 9)
            x6 = x6 xor Integer.rotateLeft(x2 + x14, 13)
            x10 = x10 xor Integer.rotateLeft(x6 + x2, 18)
            x3 = x3 xor Integer.rotateLeft(x15 + x11, 7)
            x7 = x7 xor Integer.rotateLeft(x3 + x15, 9)
            x11 = x11 xor Integer.rotateLeft(x7 + x3, 13)
            x15 = x15 xor Integer.rotateLeft(x11 + x7, 18)
            x1 = x1 xor Integer.rotateLeft(x0 + x3, 7)
            x2 = x2 xor Integer.rotateLeft(x1 + x0, 9)
            x3 = x3 xor Integer.rotateLeft(x2 + x1, 13)
            x0 = x0 xor Integer.rotateLeft(x3 + x2, 18)
            x6 = x6 xor Integer.rotateLeft(x5 + x4, 7)
            x7 = x7 xor Integer.rotateLeft(x6 + x5, 9)
            x4 = x4 xor Integer.rotateLeft(x7 + x6, 13)
            x5 = x5 xor Integer.rotateLeft(x4 + x7, 18)
            x11 = x11 xor Integer.rotateLeft(x10 + x9, 7)
            x8 = x8 xor Integer.rotateLeft(x11 + x10, 9)
            x9 = x9 xor Integer.rotateLeft(x8 + x11, 13)
            x10 = x10 xor Integer.rotateLeft(x9 + x8, 18)
            x12 = x12 xor Integer.rotateLeft(x15 + x14, 7)
            x13 = x13 xor Integer.rotateLeft(x12 + x15, 9)
            x14 = x14 xor Integer.rotateLeft(x13 + x12, 13)
            x15 = x15 xor Integer.rotateLeft(x14 + x13, 18)
        }
        b[0] += x0; b[1] += x1; b[2] += x2; b[3] += x3
        b[4] += x4; b[5] += x5; b[6] += x6; b[7] += x7
        b[8] += x8; b[9] += x9; b[10] += x10; b[11] += x11
        b[12] += x12; b[13] += x13; b[14] += x14; b[15] += x15
    }

    private fun pbkdf2HmacSha256(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        dkLen: Int,
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        // HMAC with an empty key: SecretKeySpec rejects zero-length keys,
        // but HMAC pads short keys with zeros to the block size, so a
        // single zero byte is equivalent to an empty key.
        mac.init(SecretKeySpec(if (password.isEmpty()) byteArrayOf(0) else password, "HmacSHA256"))
        val out = ByteArray(dkLen)
        var offset = 0
        var blockIndex = 1
        while (offset < dkLen) {
            mac.update(salt)
            mac.update(
                byteArrayOf(
                    (blockIndex ushr 24).toByte(), (blockIndex ushr 16).toByte(),
                    (blockIndex ushr 8).toByte(), blockIndex.toByte(),
                )
            )
            var u = mac.doFinal()
            val t = u.copyOf()
            repeat(iterations - 1) {
                u = mac.doFinal(u)
                for (i in t.indices) t[i] = (t[i].toInt() xor u[i].toInt()).toByte()
            }
            val take = minOf(t.size, dkLen - offset)
            System.arraycopy(t, 0, out, offset, take)
            offset += take
            blockIndex++
        }
        return out
    }

    private fun bytesToInts(bytes: ByteArray, offset: Int, ints: IntArray) {
        for (i in ints.indices) {
            val o = offset + i * 4
            ints[i] = (bytes[o].toInt() and 0xFF) or
                ((bytes[o + 1].toInt() and 0xFF) shl 8) or
                ((bytes[o + 2].toInt() and 0xFF) shl 16) or
                ((bytes[o + 3].toInt() and 0xFF) shl 24)
        }
    }

    private fun intsToBytes(ints: IntArray, bytes: ByteArray, offset: Int) {
        for (i in ints.indices) {
            val o = offset + i * 4
            val v = ints[i]
            bytes[o] = v.toByte()
            bytes[o + 1] = (v ushr 8).toByte()
            bytes[o + 2] = (v ushr 16).toByte()
            bytes[o + 3] = (v ushr 24).toByte()
        }
    }
}
