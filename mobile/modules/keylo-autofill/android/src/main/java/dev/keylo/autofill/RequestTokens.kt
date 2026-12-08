package dev.keylo.autofill

import android.content.Context
import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Proof that a request to the fill screen came from Keylo itself: its autofill service, its passkey
 * service, or its own credential-transfer check. Each intent Keylo makes carries an HMAC of what it
 * asks (mode, app, site, login) and when, with a random key kept in Keylo's private files; the fill
 * screen refuses any request without a valid one. The screen isn't exported, so this is a second
 * lock: an intent that reached it some other way, or had its details changed, is turned away.
 */
object RequestTokens {
  private const val PREFS = "keylo-autofill-tokens"
  private const val KEY = "key"
  /** Suggestions can sit under a form for a while; a day is plenty. */
  private const val MAX_AGE_MS = 24 * 60 * 60 * 1000L

  fun sign(context: Context, mode: String, pkg: String?, domain: String?, name: String?, issuedAt: Long): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key(context), "HmacSHA256"))
    val text = listOf(mode, pkg.orEmpty(), domain.orEmpty(), name.orEmpty(), issuedAt.toString()).joinToString("\u0000")
    return Base64.encodeToString(mac.doFinal(text.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
  }

  fun verify(context: Context, token: String?, mode: String, pkg: String?, domain: String?, name: String?, issuedAt: Long): Boolean {
    if (token.isNullOrEmpty() || issuedAt <= 0) return false
    val age = System.currentTimeMillis() - issuedAt
    if (age < -60_000 || age > MAX_AGE_MS) return false
    val want = sign(context, mode, pkg, domain, name, issuedAt)
    return MessageDigest.isEqual(want.toByteArray(), token.toByteArray())
  }

  @Synchronized
  private fun key(context: Context): ByteArray {
    val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    prefs.getString(KEY, null)?.let { return Base64.decode(it, Base64.NO_WRAP) }
    val bytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
    prefs.edit().putString(KEY, Base64.encodeToString(bytes, Base64.NO_WRAP)).commit()
    return bytes
  }
}
