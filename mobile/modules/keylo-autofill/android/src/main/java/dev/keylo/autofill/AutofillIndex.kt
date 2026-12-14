package dev.keylo.autofill

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A login the service can offer by name: never its password. `sites`: its hosts' sites, by the Public
 * Suffix List; `related`: other sites that share its login (keylo-core's related list: "live.com" for
 * a microsoft.com login).
 */
data class IndexedLogin(val name: String, val title: String, val username: String?, val hosts: List<String>, val apps: List<String>, val sites: List<String>, val related: List<String> = emptyList(), val hasCode: Boolean = false)

/** A login that fits a form. `possible`: only guessed from the app's package name, which any app can take. */
data class IndexedMatch(val login: IndexedLogin, val possible: Boolean)

/** A Web profile: its plain fields by id ("full_name", "postal_code"…). Never its private notes. */
data class IndexedProfile(val name: String, val title: String, val values: Map<String, String>)

/**
 * What the autofill service knows while Keylo is locked, so it can offer matching logins by name
 * under a form: each login's name, username and addresses, and the logins picked for each app or
 * site. No passwords. Written by the app whenever it's unlocked and something changed (keylo-ffi's
 * Vault.autofillIndex), kept in Keylo's private files encrypted with an Android Keystore key that
 * needs no fingerprint (it must work while Keylo is locked), and dropped when the person turns
 * "Show matching logins" off.
 *
 * Matching follows Vault.autofillMatches in crates/keylo-ffi/src/autofill.rs: the person's picks for
 * this site, or this app (its package and signing certificate), then the same address, the same site
 * (by the Public Suffix List), a site that shares its login, and a guess from the app's package (a
 * known app's site from the index, else read from the package: a possible match only).
 */
object AutofillIndex {
  private const val TAG = "KeyloAutofill"
  private const val FILE = "autofill-index.bin"
  private const val KEY_ALIAS = "dev.keylo.autofill.index"
  private const val PREFS = "keylo-autofill"
  private const val SHOW = "showMatches"

  fun showsMatches(context: Context): Boolean = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(SHOW, true)

  fun setShowsMatches(context: Context, show: Boolean) {
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(SHOW, show).apply()
    if (!show) clear(context)
  }

  fun write(context: Context, json: String) {
    if (!showsMatches(context)) return
    seal(context, FILE, json)
  }

  /** Writes `text` to a private file, encrypted with the Keystore key. */
  internal fun seal(context: Context, name: String, text: String) {
    try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key())
      val sealed = cipher.doFinal(text.toByteArray(Charsets.UTF_8))
      val iv = cipher.iv
      val tmp = File(context.noBackupFilesDir, "$name.tmp")
      tmp.writeBytes(byteArrayOf(iv.size.toByte()) + iv + sealed)
      tmp.renameTo(File(context.noBackupFilesDir, name))
    } catch (e: Exception) {
      Log.w(TAG, "Couldn't write $name", e)
    }
  }

  /** Reads a file [seal] wrote; null when there's none or it can't be read. */
  internal fun unseal(context: Context, name: String): String? {
    val file = File(context.noBackupFilesDir, name)
    if (!file.exists()) return null
    return try {
      val bytes = file.readBytes()
      val ivLen = bytes[0].toInt()
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 1, ivLen))
      String(cipher.doFinal(bytes, 1 + ivLen, bytes.size - 1 - ivLen), Charsets.UTF_8)
    } catch (e: Exception) {
      Log.w(TAG, "Couldn't read $name", e)
      null
    }
  }

  fun clear(context: Context) {
    File(context.noBackupFilesDir, FILE).delete()
    FormMemory.clear(context)
  }

  private class Index(val logins: List<IndexedLogin>, val picks: Map<String, List<String>>, val profiles: List<IndexedProfile>, val knownApps: Map<String, String>)

  private fun read(context: Context): Index? {
    if (!showsMatches(context)) return null
    val text = unseal(context, FILE) ?: return null
    return try {
      val json = JSONObject(text)
      val logins = json.optJSONArray("logins").objects().map {
        val hosts = it.optJSONArray("hosts").strings()
        IndexedLogin(
          name = it.getString("name"),
          title = it.optString("title", it.getString("name")),
          username = it.optString("username").takeIf { u -> u.isNotEmpty() },
          hosts = hosts,
          apps = it.optJSONArray("apps").strings(),
          // Written by the Rust core; an index from before it had sites works them out here.
          sites = it.optJSONArray("sites").strings().ifEmpty { hosts.map(::siteOf).distinct() },
          related = it.optJSONArray("related").strings(),
          // It has a one-time code (never the code itself): offered for a site's code field.
          hasCode = it.optBoolean("hasCode", it.optBoolean("has_code", false)),
        )
      }
      val picks = json.optJSONArray("picks").objects().associate { it.getString("key") to it.optJSONArray("names").strings() }
      val profiles = json.optJSONArray("profiles").objects().map {
        IndexedProfile(
          name = it.getString("name"),
          title = it.optString("title", it.getString("name")),
          values = it.optJSONArray("values").objects().associate { v -> v.getString("field") to v.optString("value") }.filterValues { v -> v.isNotEmpty() },
        )
      }.filter { it.values.isNotEmpty() }
      // Apps whose package doesn't read as their site ("com.infonow.bofa" → "bankofamerica.com").
      val knownApps = (json.optJSONArray("knownApps") ?: json.optJSONArray("known_apps")).objects()
        .associate { it.optString("package").lowercase() to it.optString("site") }
        .filter { it.key.isNotEmpty() && it.value.isNotEmpty() }
      Index(logins, picks, profiles, knownApps)
    } catch (e: Exception) {
      Log.w(TAG, "Couldn't read the autofill index", e)
      null
    }
  }

  /** The Web profiles, for address and contact forms. */
  fun profiles(context: Context): List<IndexedProfile> = read(context)?.profiles.orEmpty()

  /**
   * The logins that fit this form, best first, at most `limit`. `webDomain` only from a verified
   * browser; `cert`: the app's signing certificate (base64url SHA-256), which its remembered picks
   * are keyed on.
   */
  fun matches(context: Context, webDomain: String?, packageName: String, cert: String?, limit: Int = 3): List<IndexedMatch> {
    val index = read(context) ?: return emptyList()
    val host = webDomain?.let(::hostOf)
    val pkg = packageName.trim().lowercase()
    val guess = if (host == null) index.knownApps[pkg] ?: siteFromPackage(pkg) else null
    val key = pickKey(host, pkg, cert)
    val chosen = key?.let { index.picks[it] }.orEmpty()
    val site = host?.let(::siteOf)

    fun fit(l: IndexedLogin): Pair<Int, Int>? {
      val picked = chosen.indexOfFirst { it.equals(l.name, ignoreCase = true) }
      if (picked >= 0) return 0 to picked
      if (host == null && l.apps.contains(pkg)) return 1 to 0
      if (host != null) {
        if (l.hosts.contains(host)) return 1 to 0
        if (l.sites.contains(site)) return 2 to 0
        if (l.related.contains(site)) return 3 to 0
      }
      if (guess != null && (l.sites.contains(guess) || l.related.contains(guess))) return 4 to 0
      return null
    }

    return index.logins
      .mapNotNull { l -> fit(l)?.let { l to it } }
      .sortedWith(compareBy({ it.second.first }, { it.second.second }, { it.first.title.lowercase() }))
      .take(limit)
      .map { IndexedMatch(it.first, possible = it.second.first == 4) }
  }

  /** Whether the person filled a login from Keylo into this app (its package and certificate) before. */
  fun isConfirmedApp(context: Context, packageName: String, cert: String?): Boolean {
    val key = pickKey(null, packageName.trim().lowercase(), cert) ?: return false
    return read(context)?.picks?.get(key).orEmpty().isNotEmpty()
  }

  /** As keylo-ffi's key(): "web:<site>", or "app:<package>#<certificate>"; none for a bare package. */
  private fun pickKey(host: String?, pkg: String, cert: String?): String? = when {
    host != null -> "web:${siteOf(host)}"
    !cert.isNullOrEmpty() && pkg.isNotEmpty() -> "app:$pkg#$cert"
    else -> null
  }

  // --- The same rules as keylo-ffi's autofill.rs (site_of, host_of, site_from_package).

  /**
   * The site a host belongs to, by the Public Suffix List (ICANN and private sections), as
   * keylo-ffi's site_of: "you.github.io" and "them.github.io" are different sites. The list is
   * OkHttp's copy, which React Native already ships; the logins' own sites come from the Rust core.
   */
  fun siteOf(host: String): String {
    val h = host.trim().trimEnd('.').lowercase()
    if (!h.contains('.') || h.all { it.isDigit() || it == '.' } || h.contains(':')) return h
    return "https://$h/".toHttpUrlOrNull()?.topPrivateDomain() ?: h
  }

  fun hostOf(url: String): String? {
    val rest = url.substringAfter("://", url)
    val host = rest.split('/', '?', '#').first().substringAfterLast('@').substringBefore(':').trim().removePrefix("www.").lowercase()
    // A dotted name, or localhost (a site under development), as keylo-ffi's host_of.
    return host.takeIf { it.isNotEmpty() && (it.contains('.') || it == "localhost") }
  }

  fun siteFromPackage(pkg: String): String? {
    val parts = pkg.split('.')
    val tlds = setOf("com", "org", "net", "io", "dev", "app", "co", "me", "ai", "uk", "de", "fr", "us", "ca", "au")
    return if (parts.size >= 2 && parts[0] in tlds && parts[1].length > 1) "${parts[1]}.${parts[0]}" else null
  }

  // --- Key and JSON helpers

  private fun key(): SecretKey {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    gen.init(
      KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .build(),
    )
    return gen.generateKey()
  }

  private fun JSONArray?.objects(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }

  private fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it).takeIf { s -> s.isNotEmpty() } }
}
