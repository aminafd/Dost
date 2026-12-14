package com.aminafd.dost

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * .dostpack export/import, byte-compatible with desktop
 * `launcher/dostpack.py`:
 *
 *   outer JSON: {"magic":"dostpack","version":1,"vault":{...vault blob...}}
 *   vault plaintext: zip containing
 *     manifest.json {"magic":"dostpack","version":1,
 *                    "profile":{...snake_case profile...},
 *                    "cookie_count":N}
 *     cookies.json  JSON list of cookie objects (desktop cookies.py format)
 *     user.js       optional
 *
 * Pure JVM: the caller supplies/keeps the cookies JSON and user.js text
 * (no browser profile directory access here).
 */
object DostPack {

    const val MAGIC = "dostpack"
    const val FORMAT_VERSION = 1

    data class ImportResult(
        val profile: Profile,
        val cookiesJson: String,
        val userJs: String,
    )

    /** Returns the outer .dostpack JSON text, ready to write to a file. */
    fun exportPack(
        profile: Profile,
        cookiesJson: String,
        passphrase: String,
        userJs: String? = null,
    ): String {
        require(passphrase.isNotEmpty()) { ".dostpack export needs a passphrase" }
        profile.validate()
        // Include the desktop-only profile fields so a desktop import
        // sees the same shape `dataclasses.asdict(Profile)` produces.
        val profileJson = profile.toJson()
            .put("os_name", JSONObject.NULL)
            .put("proxy_credential_ref", "")
            .put("firefox_version", "128.0")
            .put("geo_cache", JSONObject())
            .put("created_at", System.currentTimeMillis() / 1000.0)
        val manifest = JSONObject()
            .put("magic", MAGIC)
            .put("version", FORMAT_VERSION)
            .put("profile", profileJson)
            .put("cookie_count", countCookies(cookiesJson))

        val zipBytes = ByteArrayOutputStream().also { buf ->
            ZipOutputStream(buf).use { zip ->
                zip.putNextEntry(ZipEntry("manifest.json"))
                zip.write(manifest.toString(2).toByteArray(Charsets.UTF_8))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("cookies.json"))
                zip.write(cookiesJson.toByteArray(Charsets.UTF_8))
                zip.closeEntry()
                if (userJs != null) {
                    zip.putNextEntry(ZipEntry("user.js"))
                    zip.write(userJs.toByteArray(Charsets.UTF_8))
                    zip.closeEntry()
                }
            }
        }.toByteArray()

        val outer = JSONObject()
            .put("magic", MAGIC)
            .put("version", FORMAT_VERSION)
            .put("vault", VaultCrypto.encrypt(passphrase, zipBytes))
        return outer.toString(2)
    }

    /**
     * Decrypt and parse a .dostpack. If the profile name clashes with
     * [existingNames] it is renamed name-2, name-3, ... (desktop
     * behaviour), unless [newName] is given, in which case the clash
     * rule applies to that name instead.
     *
     * Throws [VaultException] on bad magic, wrong passphrase, unsafe
     * zip entries, or corrupt contents — mirroring desktop.
     */
    fun importPack(
        packText: String,
        passphrase: String,
        existingNames: Set<String> = emptySet(),
        newName: String? = null,
    ): ImportResult {
        val blob = try {
            JSONObject(packText)
        } catch (e: Exception) {
            throw VaultException("not a .dostpack file: ${e.message}", e)
        }
        if (blob.optString("magic") != MAGIC || !blob.has("vault")) {
            throw VaultException("not a .dostpack file (bad magic)")
        }
        val raw = VaultCrypto.decrypt(passphrase, blob.getJSONObject("vault"))

        val entries = mutableMapOf<String, ByteArray>()
        try {
            ZipInputStream(ByteArrayInputStream(raw)).use { zip ->
                var entry = zip.nextEntry
                while (entry != null) {
                    val name = entry.name
                    // No path traversal on import (desktop check).
                    if (name.startsWith("/") || name.split("/").contains("..")) {
                        throw VaultException("unsafe entry in pack: '$name'")
                    }
                    entries[name] = zip.readBytes()
                    entry = zip.nextEntry
                }
            }
        } catch (e: VaultException) {
            throw e
        } catch (e: Exception) {
            throw VaultException("corrupt .dostpack contents: ${e.message}", e)
        }

        val manifestBytes = entries["manifest.json"]
            ?: throw VaultException("corrupt .dostpack contents: no manifest.json")
        val cookiesBytes = entries["cookies.json"]
            ?: throw VaultException("corrupt .dostpack contents: no cookies.json")
        val manifest = try {
            JSONObject(String(manifestBytes, Charsets.UTF_8))
        } catch (e: Exception) {
            throw VaultException("corrupt .dostpack contents: ${e.message}", e)
        }
        if (manifest.optString("magic") != MAGIC) {
            throw VaultException("corrupt .dostpack manifest")
        }
        val profileData = manifest.optJSONObject("profile")
            ?: throw VaultException("corrupt .dostpack manifest: no profile")

        var profile = try {
            Profile.fromJson(profileData)
        } catch (e: Exception) {
            throw VaultException("corrupt .dostpack profile: ${e.message}", e)
        }
        var name = newName ?: profile.name.ifEmpty { "imported" }
        val base = name
        var suffix = 2
        while (name in existingNames) { // clash -> name-2, name-3, ...
            name = "$base-$suffix"
            suffix++
        }
        profile = profile.copy(name = name)
        return ImportResult(
            profile = profile,
            cookiesJson = String(cookiesBytes, Charsets.UTF_8),
            userJs = entries["user.js"]?.let { String(it, Charsets.UTF_8) } ?: "",
        )
    }

    private fun countCookies(cookiesJson: String): Int = try {
        val trimmed = cookiesJson.trim()
        when {
            trimmed.startsWith("[") -> JSONArray(trimmed).length()
            trimmed.startsWith("{") ->
                JSONObject(trimmed).optJSONArray("cookies")?.length() ?: 0
            else -> 0
        }
    } catch (e: Exception) {
        0
    }
}
