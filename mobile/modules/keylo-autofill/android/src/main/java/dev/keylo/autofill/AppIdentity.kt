package dev.keylo.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.util.Base64
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Who an app really is, beyond the package name it claims. Any app can put any web address in its
 * screen (AssistStructure's webDomain) and take any package name not already installed, so:
 *
 * - A website counts only from a browser on Android's own list of trusted browsers
 *   (res/raw/keylo_privileged_browsers.json, the one passkeys use), signed with a certificate listed
 *   there. Anywhere else, the app is matched by its package.
 * - An app is remembered by its package and the SHA-256 of its signing certificate, so another app
 *   with the same name later isn't taken for it.
 */
object AppIdentity {
  @Volatile private var browsers: Map<String, Set<String>>? = null

  /** Whether `pkg` is a browser on the trusted list, signed with one of its listed certificates. */
  fun isTrustedBrowser(context: Context, pkg: String): Boolean {
    val allowed = browserList(context)[pkg] ?: return false
    return certs(context, pkg).any { hex(it) in allowed }
  }

  /** The SHA-256 of the app's (original) signing certificate, base64url, as in "android:apk-key-hash:"; null if unknown. */
  fun certOf(context: Context, pkg: String): String? = certs(context, pkg).firstOrNull()?.let {
    Base64.encodeToString(it, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
  }

  /** The SHA-256 of each certificate the app is signed with (its rotation history, oldest first). */
  private fun certs(context: Context, pkg: String): List<ByteArray> {
    val pm = context.packageManager
    val signatures: Array<Signature> = try {
      if (Build.VERSION.SDK_INT >= 28) {
        val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo ?: return emptyList()
        (if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory) ?: return emptyList()
      } else {
        @Suppress("DEPRECATION")
        pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures ?: return emptyList()
      }
    } catch (_: Exception) {
      return emptyList()
    }
    val sha = MessageDigest.getInstance("SHA-256")
    return signatures.map { sha.digest(it.toByteArray()) }
  }

  private fun hex(bytes: ByteArray) = bytes.joinToString(":") { "%02X".format(it) }

  /** Package name → its listed certificate fingerprints ("F0:FD:…"), read once. */
  private fun browserList(context: Context): Map<String, Set<String>> {
    browsers?.let { return it }
    val map = try {
      val json = context.resources.openRawResource(R.raw.keylo_privileged_browsers).bufferedReader().use { it.readText() }
      val apps = JSONObject(json).optJSONArray("apps")
      buildMap<String, Set<String>> {
        for (i in 0 until (apps?.length() ?: 0)) {
          val info = apps?.optJSONObject(i)?.optJSONObject("info") ?: continue
          val pkg = info.optString("package_name").takeIf { it.isNotEmpty() } ?: continue
          val sigs = info.optJSONArray("signatures")
          val fps = (0 until (sigs?.length() ?: 0)).mapNotNull { sigs?.optJSONObject(it)?.optString("cert_fingerprint_sha256")?.uppercase()?.takeIf { f -> f.isNotEmpty() } }
          put(pkg, (get(pkg).orEmpty() + fps).toSet())
        }
      }
    } catch (_: Exception) {
      emptyMap()
    }
    browsers = map
    return map
  }
}
