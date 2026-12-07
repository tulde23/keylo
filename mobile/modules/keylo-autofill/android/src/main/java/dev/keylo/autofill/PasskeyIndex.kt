package dev.keylo.autofill

import android.content.Context
import org.json.JSONArray

/** A passkey the system can offer while Keylo is locked: its name and site, never its key. */
data class IndexedPasskey(val name: String, val rpId: String, val userName: String, val displayName: String, val credentialId: String)

/**
 * The passkeys Android's passkey screen offers under "Sign in with" while Keylo is locked: keylo-ffi's
 * Vault.passkeyEntries as JSON (names, sites, usernames and passkey ids, which websites already know).
 * Sealed like the autofill index (AutofillIndex.seal), but kept whatever "Show matching logins" says:
 * without it there's nothing to offer. Written by the app whenever it's unlocked.
 */
object PasskeyIndex {
  private const val FILE = "passkey-index.bin"

  fun write(context: Context, json: String) = AutofillIndex.seal(context, FILE, json)

  fun clear(context: Context) {
    java.io.File(context.noBackupFilesDir, FILE).delete()
  }

  fun read(context: Context): List<IndexedPasskey> {
    val text = AutofillIndex.unseal(context, FILE) ?: return emptyList()
    return try {
      val a = JSONArray(text)
      (0 until a.length()).map { i ->
        val o = a.getJSONObject(i)
        IndexedPasskey(
          name = o.optString("name"),
          rpId = o.optString("rpId"),
          userName = o.optString("userName"),
          displayName = o.optString("displayName"),
          credentialId = o.optString("credentialId"),
        )
      }.filter { it.name.isNotEmpty() && it.rpId.isNotEmpty() }
    } catch (_: Exception) {
      emptyList()
    }
  }

  /** This site's passkeys, and only the ones it asked for when it named any (the request's allowCredentials). */
  fun matching(context: Context, rpId: String, allow: List<String>): List<IndexedPasskey> =
    read(context).filter { it.rpId.equals(rpId, ignoreCase = true) && (allow.isEmpty() || it.credentialId in allow) }
}
