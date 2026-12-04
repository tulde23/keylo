package dev.keylo.keys

import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The key is refused right now: not authenticated in the last few seconds, no screen lock, or invalidated. */
class KeyUnavailableException(message: String) : CodedException("E_KEY_UNAVAILABLE", message, null)

class KeyFailedException(message: String, cause: Throwable?) : CodedException("E_KEY_FAILED", message, cause)

/**
 * Keylo's hardware key on Android: an AES-256-GCM key in the Android Keystore (StrongBox where the
 * phone has one) that works only for a few seconds after the person authenticated with a strong
 * biometric or the screen lock. The app authenticates (BiometricPrompt, through
 * expo-local-authentication) and then unlocks, which unwraps Keylo's vault key with it. The key
 * never leaves the secure hardware.
 *
 * Also the clipboard: copies marked sensitive (kept out of the clipboard preview) and cleared after a
 * while if they're still there.
 */
class KeyloKeysModule : Module() {
  private val alias = "dev.keylo.app.vault-wrap"
  private val validitySeconds = 15
  private val clipLabel = "Keylo"
  private var copiedAt: Long = 0L
  private val main = Handler(Looper.getMainLooper())

  private val context: Context
    get() = appContext.reactContext ?: throw KeyFailedException("No Android context.", null)

  override fun definition() = ModuleDefinition {
    Name("KeyloKeys")

    Function("kind") { "android-keystore" }

    /** Keylo's folder: app-private and left out of backups (the key that opens it never leaves this phone). */
    Function("dataDir") {
      val dir = java.io.File(context.noBackupFilesDir, "keylo")
      dir.mkdirs()
      dir.absolutePath
    }

    /** Whether the phone has a screen lock (without one the Keystore can't gate the key). */
    Function("isDeviceSecure") {
      (context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager).isDeviceSecure
    }

    Function("wrap") { plain: String ->
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      guarded { cipher.init(Cipher.ENCRYPT_MODE, key(create = true)) }
      val body = cipher.doFinal(Base64.decode(plain, Base64.NO_WRAP))
      Base64.encodeToString(cipher.iv + body, Base64.NO_WRAP)
    }

    Function("unwrap") { wrapped: String ->
      val data = Base64.decode(wrapped, Base64.NO_WRAP)
      if (data.size < 12 + 16) throw KeyFailedException("Keylo's wrapped key is damaged.", null)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      guarded { cipher.init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(128, data, 0, 12)) }
      val plain = try {
        cipher.doFinal(data, 12, data.size - 12)
      } catch (e: Exception) {
        throw KeyFailedException("Keylo's vault key didn't unwrap: ${e.message}", e)
      }
      Base64.encodeToString(plain, Base64.NO_WRAP)
    }

    /** Copies `text` marked sensitive; clears it after `seconds` if it's still Keylo's. */
    Function("copySecret") { text: String, seconds: Int ->
      val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
      val clip = ClipData.newPlainText(clipLabel, text)
      clip.description.extras = PersistableBundle().apply {
        // ClipDescription.EXTRA_IS_SENSITIVE (Android 13): no preview of the value in the system UI.
        putBoolean("android.content.extra.IS_SENSITIVE", true)
      }
      cm.setPrimaryClip(clip)
      copiedAt = cm.primaryClipDescription?.timestamp ?: 0L
      val mine = copiedAt
      if (seconds > 0) main.postDelayed({ clearIfMine(mine) }, seconds * 1000L)
      true
    }

    /** Clears the clipboard if it still holds Keylo's last copy (for when the timer fired in the background). */
    Function("clearClipboardIfOurs") { clearIfMine(copiedAt) }
  }

  /** True when it cleared (or there was nothing of Keylo's); false when it couldn't tell (in the background). */
  private fun clearIfMine(mine: Long): Boolean {
    if (mine == 0L) return true
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val desc: ClipDescription = cm.primaryClipDescription ?: return false
    if (desc.label == clipLabel && desc.timestamp == mine) {
      if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
    }
    if (mine == copiedAt) copiedAt = 0L
    return true
  }

  private fun guarded(init: () -> Unit) {
    try {
      init()
    } catch (e: UserNotAuthenticatedException) {
      throw KeyUnavailableException("Unlock with your fingerprint, face or screen lock first.")
    } catch (e: KeyPermanentlyInvalidatedException) {
      throw KeyUnavailableException("This phone's key for Keylo was invalidated (the screen lock was removed).")
    } catch (e: CodedException) {
      throw e
    } catch (e: Exception) {
      throw KeyFailedException("The Android Keystore refused: ${e.message}", e)
    }
  }

  private fun key(create: Boolean): SecretKey {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (ks.getKey(alias, null) as? SecretKey)?.let { return it }
    if (!create) throw KeyUnavailableException("This phone's key for Keylo is missing; the vault can't be opened here.")
    val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    if (!keyguard.isDeviceSecure) throw KeyUnavailableException("Set a screen lock (PIN, pattern or password) first: Keylo's key needs it.")
    return try {
      generate(strongBox = Build.VERSION.SDK_INT >= 28)
    } catch (e: StrongBoxUnavailableException) {
      generate(strongBox = false)
    }
  }

  private fun generate(strongBox: Boolean): SecretKey {
    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setKeySize(256)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setUserAuthenticationRequired(true)
      // Kept across a newly enrolled fingerprint: with no sync or recovery passphrase yet, an
      // invalidated key would lose the vault. (Removing the screen lock still invalidates it.)
      .setInvalidatedByBiometricEnrollment(false)
      .apply {
        if (Build.VERSION.SDK_INT >= 30) {
          setUserAuthenticationParameters(validitySeconds, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
          @Suppress("DEPRECATION")
          setUserAuthenticationValidityDurationSeconds(validitySeconds)
        }
        if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true)
      }
      .build()
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    gen.init(spec)
    return gen.generateKey()
  }
}
