package com.aminafd.dost

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

/**
 * Browser profile metadata, mirroring desktop `launcher/profiles.py`.
 *
 * JSON keys are snake_case (name, seed, proxy_mode, proxy_url, tags,
 * notes, kill_switch) so profiles.json / .dostpack manifests stay
 * interchangeable with the desktop app. Unknown desktop-only keys
 * (os_name, proxy_credential_ref, firefox_version, geo_cache,
 * created_at) are ignored on read, like desktop `Profile.from_dict`.
 */
enum class ProxyMode(val wire: String) {
    NONE("none"),
    TOR("tor"),
    CUSTOM("custom"),
    TOR_THEN_PROXY("tor_then_proxy"),
    PROXY_THEN_TOR("proxy_then_tor");

    /** Modes that need a custom proxy_url as well as Tor (desktop CHAIN_MODES). */
    val isChain: Boolean get() = this == TOR_THEN_PROXY || this == PROXY_THEN_TOR

    /** Modes that need a proxy_url at all. */
    val needsProxyUrl: Boolean get() = this == CUSTOM || isChain

    companion object {
        fun fromWire(value: String?): ProxyMode =
            values().firstOrNull { it.wire == value?.lowercase() }
                ?: throw IllegalArgumentException(
                    "proxy_mode must be one of ${values().map { it.wire }}"
                )
    }
}

data class Profile(
    val name: String,
    val seed: String = name,
    val proxyMode: ProxyMode = ProxyMode.NONE,
    val proxyUrl: String = "",
    val tags: List<String> = emptyList(),
    val notes: String = "",
    val killSwitch: Boolean = true,
) {
    fun validate() {
        require(NAME_RE.matches(name)) {
            "profile name must be 1-64 chars: letters, digits, - or _"
        }
        require(!proxyMode.needsProxyUrl || proxyUrl.isNotEmpty()) {
            "${proxyMode.wire} proxy mode needs proxy_url"
        }
    }

    fun toJson(): JSONObject = JSONObject()
        .put("name", name)
        .put("seed", seed)
        .put("proxy_mode", proxyMode.wire)
        .put("proxy_url", proxyUrl)
        .put("tags", JSONArray(tags))
        .put("notes", notes)
        .put("kill_switch", killSwitch)

    companion object {
        private val NAME_RE = Regex("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

        fun fromJson(data: JSONObject): Profile {
            val name = data.optString("name", "")
            val tagsJson = data.optJSONArray("tags")
            val tags = if (tagsJson == null) emptyList() else
                List(tagsJson.length()) { tagsJson.optString(it) }
            return Profile(
                name = name,
                seed = data.optString("seed", "").ifEmpty { name },
                proxyMode = ProxyMode.fromWire(data.optString("proxy_mode", "none")),
                proxyUrl = data.optString("proxy_url", ""),
                tags = tags,
                notes = data.optString("notes", ""),
                killSwitch = data.optBoolean("kill_switch", true),
            )
        }
    }
}

/**
 * Metadata store in `<dir>/profiles.json`: a JSON object mapping
 * profile name -> profile object, exactly like the desktop index.
 * Pure JVM (org.json + java.io.File); no Android dependencies.
 */
class ProfileStore(private val dir: File) {

    private val indexFile: File get() = File(dir, "profiles.json")

    private fun loadIndex(): JSONObject =
        if (indexFile.exists()) JSONObject(indexFile.readText()) else JSONObject()

    private fun saveIndex(index: JSONObject) {
        dir.mkdirs()
        // Write-then-rename so a crash mid-write cannot truncate the index.
        val tmp = File(dir, "profiles.json.tmp")
        tmp.writeText(index.toString(2))
        if (!tmp.renameTo(indexFile)) {
            tmp.copyTo(indexFile, overwrite = true)
            tmp.delete()
        }
    }

    fun list(): List<Profile> {
        val index = loadIndex()
        return index.keys().asSequence()
            .sorted()
            .map { Profile.fromJson(index.getJSONObject(it)) }
            .toList()
    }

    fun get(name: String): Profile {
        val index = loadIndex()
        if (!index.has(name)) throw NoSuchElementException("no such profile: $name")
        return Profile.fromJson(index.getJSONObject(name))
    }

    fun exists(name: String): Boolean = loadIndex().has(name)

    fun create(profile: Profile): Profile {
        profile.validate()
        val index = loadIndex()
        require(!index.has(profile.name)) { "profile already exists: ${profile.name}" }
        index.put(profile.name, profile.toJson())
        saveIndex(index)
        return profile
    }

    fun create(
        name: String,
        seed: String? = null,
        proxyMode: ProxyMode = ProxyMode.NONE,
        proxyUrl: String = "",
        tags: List<String> = emptyList(),
        notes: String = "",
        killSwitch: Boolean = true,
    ): Profile = create(
        Profile(
            name = name,
            seed = seed?.ifEmpty { null } ?: name,
            proxyMode = proxyMode,
            proxyUrl = proxyUrl,
            tags = tags,
            notes = notes,
            killSwitch = killSwitch,
        )
    )

    /** Replace an existing profile (matched by name). */
    fun update(profile: Profile): Profile {
        profile.validate()
        val index = loadIndex()
        if (!index.has(profile.name)) {
            throw NoSuchElementException("no such profile: ${profile.name}")
        }
        index.put(profile.name, profile.toJson())
        saveIndex(index)
        return profile
    }

    fun delete(name: String) {
        val index = loadIndex()
        if (!index.has(name)) throw NoSuchElementException("no such profile: $name")
        index.remove(name)
        saveIndex(index)
    }

    /**
     * Duplicate a profile under [newName]: fresh fingerprint seed
     * ("<newName>-<8 hex>", as on desktop), same proxy/tags/notes/
     * kill-switch.
     */
    fun clone(name: String, newName: String): Profile {
        val source = get(name)
        val suffix = ByteArray(4).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        return create(
            source.copy(
                name = newName,
                seed = "$newName-$suffix",
                tags = source.tags.toList(),
            )
        )
    }
}
