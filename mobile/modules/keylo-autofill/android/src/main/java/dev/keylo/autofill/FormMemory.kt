package dev.keylo.autofill

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/** A form Keylo has filled with a profile before: which profile, and which profile field went where. */
data class RememberedForm(val profile: String, val fields: Map<String, String>)

/**
 * Remembers the profile picked for each contact or address form, so the next time only that profile
 * is offered, filled the same way. A form is known by a hash of its site (or app) and the attributes
 * of its fields, and each field by a hash of its own attributes, so the file never lists the sites or
 * the forms. The file is encrypted with the autofill index's Keystore key, and dropped with the index.
 */
object FormMemory {
  private const val FILE = "autofill-forms.bin"
  private const val LIMIT = 500

  /** The form's hash: who's asking (the site, or the app) and its fields' attributes, in order. */
  fun formKey(form: SignInForm): String {
    val who = form.webDomain?.let(AutofillIndex::hostOf)?.let { "web:${AutofillIndex.siteOf(it)}" } ?: "app:${form.packageName.lowercase()}"
    return hash(who + "\n" + form.shape.joinToString("\n"))
  }

  /** A field's hash, from its attributes. */
  fun fieldKey(field: ProfileField): String = hash(field.key)

  fun recall(context: Context, formKey: String): RememberedForm? {
    val entry = load(context).optJSONObject(formKey) ?: return null
    val fields = entry.optJSONObject("fields") ?: JSONObject()
    return RememberedForm(entry.optString("profile"), fields.keys().asSequence().associateWith { fields.optString(it) })
  }

  fun remember(context: Context, formKey: String, form: RememberedForm) {
    if (!AutofillIndex.showsMatches(context)) return
    val all = load(context)
    all.remove(formKey)
    all.put(formKey, JSONObject().put("profile", form.profile).put("fields", JSONObject(form.fields)).put("at", System.currentTimeMillis()))
    // Keep the most recent ones.
    if (all.length() > LIMIT) {
      val oldest = all.keys().asSequence().toList().sortedBy { all.optJSONObject(it)?.optLong("at") ?: 0 }
      oldest.take(all.length() - LIMIT).forEach { all.remove(it) }
    }
    AutofillIndex.seal(context, FILE, all.toString())
  }

  fun clear(context: Context) {
    File(context.noBackupFilesDir, FILE).delete()
  }

  private fun load(context: Context): JSONObject =
    AutofillIndex.unseal(context, FILE)?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject()

  private fun hash(text: String): String =
    MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}
