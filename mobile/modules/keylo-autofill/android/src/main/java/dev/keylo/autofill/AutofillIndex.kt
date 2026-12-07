package dev.keylo.autofill

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** A login the service can offer by name: never its password. */
data class IndexedLogin(val name: String, val title: String, val username: String?, val hosts: List<String>, val apps: List<String>)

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
 * this app or site, then the same address, the same site, and a guess from the app's package.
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

  private class Index(val logins: List<IndexedLogin>, val picks: Map<String, List<String>>, val profiles: List<IndexedProfile>)

  private fun read(context: Context): Index? {
    if (!showsMatches(context)) return null
    val text = unseal(context, FILE) ?: return null
    return try {
      val json = JSONObject(text)
      val logins = json.optJSONArray("logins").objects().map {
        IndexedLogin(
          name = it.getString("name"),
          title = it.optString("title", it.getString("name")),
          username = it.optString("username").takeIf { u -> u.isNotEmpty() },
          hosts = it.optJSONArray("hosts").strings(),
          apps = it.optJSONArray("apps").strings(),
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
      Index(logins, picks, profiles)
    } catch (e: Exception) {
      Log.w(TAG, "Couldn't read the autofill index", e)
      null
    }
  }

  /** The Web profiles, for address and contact forms. */
  fun profiles(context: Context): List<IndexedProfile> = read(context)?.profiles.orEmpty()

  /** The logins that fit this form, best first, at most `limit`. */
  fun matches(context: Context, webDomain: String?, packageName: String, limit: Int = 3): List<IndexedLogin> {
    val index = read(context) ?: return emptyList()
    val host = webDomain?.let(::hostOf)
    val pkg = packageName.trim().lowercase()
    val guess = if (host == null) siteFromPackage(pkg) else null
    val key = if (host != null) "web:${siteOf(host)}" else "app:$pkg"
    val chosen = index.picks[key].orEmpty()

    fun fit(l: IndexedLogin): Pair<Int, Int>? {
      val picked = chosen.indexOfFirst { it.equals(l.name, ignoreCase = true) }
      if (picked >= 0) return 0 to picked
      if (host == null && l.apps.contains(pkg)) return 1 to 0
      if (host != null) {
        if (l.hosts.contains(host)) return 1 to 0
        if (l.hosts.any { siteOf(it) == siteOf(host) }) return 2 to 0
      }
      if (guess != null && l.hosts.any { siteOf(it) == guess }) return 3 to 0
      return null
    }

    return index.logins
      .mapNotNull { l -> fit(l)?.let { l to it } }
      .sortedWith(compareBy({ it.second.first }, { it.second.second }, { it.first.title.lowercase() }))
      .take(limit)
      .map { it.first }
  }

  // --- The same rules as keylo-ffi's autofill.rs (site_of, host_of, site_from_package).

  fun siteOf(host: String): String {
    val labels = host.trim().trimEnd('.').lowercase().split('.').filter { it.isNotEmpty() }
    if (labels.size <= 2) return labels.joinToString(".")
    val n = labels.size
    val take = if (labels[n - 1].length == 2 && labels[n - 2] in setOf("co", "com", "org", "net", "ac", "gov", "edu", "ne", "or")) 3 else 2
    return labels.takeLast(take).joinToString(".")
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
