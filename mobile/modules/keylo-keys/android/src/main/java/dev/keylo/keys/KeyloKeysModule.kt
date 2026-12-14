package dev.keylo.keys

import android.app.Activity
import android.app.AlarmManager
import android.app.KeyguardManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.SystemClock
import android.view.WindowManager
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
import java.lang.ref.WeakReference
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
 * while, even when Keylo is in the background or was closed (an alarm, [KeyloAlarmReceiver]).
 *
 * Biometrics only (Settings → Require biometrics): a key usable only after a strong biometric (no
 * screen lock), invalidated when a fingerprint or face is added. Changing the choice makes a new key
 * under a second alias ([prepareKey]), the vault's keys are wrapped again under it, then the old key
 * is deleted ([commitKey]). Alias "…vault-wrap" is the one the screen lock opens too, "…vault-wrap.1"
 * the biometrics-only one; which is in use is kept in the module's preferences. While both exist,
 * unwrapping tries the other when the one in use can't open something.
 *
 * And the screen: Keylo's window is kept out of screenshots, screen recordings and the recent-apps
 * preview (FLAG_SECURE; not in a debug build), and `scheduleLock` tells the app when it's been away
 * long enough to lock, even if it's never brought back.
 */
class KeyloKeysModule : Module() {
  private val baseAlias = "dev.keylo.app.vault-wrap"
  /** While the guard is being changed: the slot of the new key, which `wrap` uses. */
  private var pendingSlot: Int? = null
  private val validitySeconds = 15
  private val main = Handler(Looper.getMainLooper())
  private val lockTimer = Runnable { lockDue() }

  private val context: Context
    get() = appContext.reactContext ?: throw KeyFailedException("No Android context.", null)

  override fun definition() = ModuleDefinition {
    Name("KeyloKeys")

    /** The app's lock time ran out while it was away: the JS side locks the vault. */
    Events("onLockDue")

    OnCreate {
      live = WeakReference(this@KeyloKeysModule)
      appContext.currentActivity?.let(::secure)
    }

    OnActivityEntersForeground {
      appContext.currentActivity?.let(::secure)
    }

    /**
     * Keylo went to the background: lock after `seconds` even if it's never reopened. A timer while
     * the app runs, and an alarm in case Android pauses it (the alarm wakes it to lock).
     */
    Function("scheduleLock") { seconds: Int ->
      main.removeCallbacks(lockTimer)
      main.postDelayed(lockTimer, seconds.coerceAtLeast(0) * 1000L)
      alarm(ACTION_LOCK, seconds)
      true
    }

    /** Back in front before the lock time: nothing to do. */
    Function("cancelLock") {
      main.removeCallbacks(lockTimer)
      cancelAlarm(ACTION_LOCK)
      true
    }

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
      guarded { cipher.init(Cipher.ENCRYPT_MODE, key(pendingSlot ?: currentSlot(), create = true)) }
      val body = cipher.doFinal(Base64.decode(plain, Base64.NO_WRAP))
      Base64.encodeToString(cipher.iv + body, Base64.NO_WRAP)
    }

    /** Opens with the key in use; when that can't, with the other slot's key if there is one. */
    Function("unwrap") { wrapped: String ->
      val data = Base64.decode(wrapped, Base64.NO_WRAP)
      if (data.size < 12 + 16) throw KeyFailedException("Keylo's wrapped key is damaged.", null)
      val plain = try {
        open(data, currentSlot())
      } catch (e: CodedException) {
        val other = 1 - currentSlot()
        if (!keyExists(other)) throw e
        try { open(data, other) } catch (_: Exception) { throw e }
      }
      Base64.encodeToString(plain, Base64.NO_WRAP)
    }

    /** Whether the key opens only with a strong biometric (Settings → Require biometrics). */
    Function("biometricsOnly") { currentSlot() == 1 }

    /** Changing that: a new key guarded the new way, which `wrap` uses until committed or aborted. */
    Function("prepareKey") { biometricsOnly: Boolean ->
      val slot = if (biometricsOnly) 1 else 0
      if (slot == currentSlot()) throw KeyFailedException("Keylo's key already works that way.", null)
      if (biometricsOnly && Build.VERSION.SDK_INT < 30) throw KeyUnavailableException("Requiring biometrics needs Android 11 or later.")
      val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
      if (ks.containsAlias(alias(slot))) ks.deleteEntry(alias(slot))
      guarded { key(slot, create = true) }
      pendingSlot = slot
      true
    }

    /** The vault's keys are wrapped under the new key: keep it, delete the old one. */
    Function("commitKey") {
      pendingSlot?.let { slot ->
        val old = currentSlot()
        prefs(context).edit().putBoolean(BIOMETRICS_ONLY, slot == 1).commit()
        pendingSlot = null
        deleteKey(old)
      }
      true
    }

    /** The change failed: delete the new key. */
    Function("abortKey") {
      pendingSlot?.let { slot ->
        pendingSlot = null
        deleteKey(slot)
      }
      true
    }

    /**
     * Starting a new vault in place of one whose key is gone: deletes the key in use (and any key a
     * change left pending), so the next wrap makes a fresh one. An invalidated key stays in the
     * Keystore otherwise, and every new vault would fail on it. Only for a vault being replaced.
     */
    Function("resetKey") {
      pendingSlot?.let { deleteKey(it) }
      pendingSlot = null
      deleteKey(currentSlot())
      true
    }

    /** Copies `text` marked sensitive; clears it after `seconds` if it's still Keylo's. */
    Function("copySecret") { text: String, seconds: Int ->
      val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
      val clip = ClipData.newPlainText(CLIP_LABEL, text)
      clip.description.extras = PersistableBundle().apply {
        // ClipDescription.EXTRA_IS_SENSITIVE (Android 13): no preview of the value in the system UI.
        putBoolean("android.content.extra.IS_SENSITIVE", true)
      }
      cm.setPrimaryClip(clip)
      // Keylo's own record of its copy: the clipboard's description can't be read in the background.
      val mine = cm.primaryClipDescription?.timestamp?.takeIf { it > 0 } ?: System.currentTimeMillis()
      prefs(context).edit().putLong(COPIED_AT, mine).apply()
      if (seconds > 0) {
        main.postDelayed({ clearClipboard(context, mine) }, seconds * 1000L)
        alarm(ACTION_CLEAR_CLIPBOARD, seconds)
      }
      true
    }

    /** Clears the clipboard if it still holds Keylo's last copy (for when the timer fired in the background). */
    Function("clearClipboardIfOurs") { clearClipboard(context, prefs(context).getLong(COPIED_AT, 0L)) }
  }

  private fun lockDue() {
    cancelAlarm(ACTION_LOCK)
    sendEvent("onLockDue", emptyMap<String, Any>())
  }

  private fun alarmIntent(action: String): PendingIntent =
    PendingIntent.getBroadcast(context, action.hashCode(), Intent(context, KeyloAlarmReceiver::class.java).setAction(action), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

  /** An inexact alarm (no special permission), allowed while the phone dozes. */
  private fun alarm(action: String, seconds: Int) {
    val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
    am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + seconds.coerceAtLeast(0) * 1000L, alarmIntent(action))
  }

  private fun cancelAlarm(action: String) {
    (context.getSystemService(Context.ALARM_SERVICE) as AlarmManager).cancel(alarmIntent(action))
  }

  companion object {
    const val ACTION_LOCK = "dev.keylo.keys.LOCK"
    const val ACTION_CLEAR_CLIPBOARD = "dev.keylo.keys.CLEAR_CLIPBOARD"
    private const val CLIP_LABEL = "Keylo"
    private const val PREFS = "keylo-keys"
    private const val COPIED_AT = "copiedAt"
    private const val BIOMETRICS_ONLY = "biometricsOnly"

    /** The module while the app runs, for the alarm. */
    @Volatile internal var live: WeakReference<KeyloKeysModule>? = null

    internal fun lockFromAlarm() {
      val m = live?.get() ?: return
      m.main.post { m.lockDue() }
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Keeps the window out of screenshots, recordings and the recent-apps preview (not in a debug build). */
    fun secure(activity: Activity) {
      if (activity.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) return
      activity.runOnUiThread { activity.window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE) }
    }

    /**
     * Clears Keylo's copy `mine` (its timestamp). In front, the clipboard's description says whether
     * it's still Keylo's. In the background Android won't let any app read it, so Keylo goes by its
     * own record: its copy is still the last one it made. (If you copied something else since,
     * outside Keylo, that's cleared too: better than leaving a password there.)
     */
    internal fun clearClipboard(context: Context, mine: Long): Boolean {
      if (mine == 0L || prefs(context).getLong(COPIED_AT, 0L) != mine) return true
      val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
      val desc: ClipDescription? = try { cm.primaryClipDescription } catch (_: Exception) { null }
      val readable = desc != null
      if (!readable || (desc!!.label == CLIP_LABEL && desc.timestamp == mine)) {
        try {
          if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
        } catch (_: Exception) {
          return false
        }
      }
      prefs(context).edit().remove(COPIED_AT).apply()
      return true
    }
  }

  private fun alias(slot: Int) = if (slot == 0) baseAlias else "$baseAlias.$slot"

  /** Slot 1 holds the biometrics-only key, slot 0 the one the screen lock opens too. */
  private fun currentSlot() = if (prefs(context).getBoolean(BIOMETRICS_ONLY, false)) 1 else 0

  private fun keyExists(slot: Int): Boolean =
    try { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(alias(slot)) } catch (_: Exception) { false }

  private fun deleteKey(slot: Int) {
    try { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias(slot)) } catch (_: Exception) {}
  }

  private fun open(data: ByteArray, slot: Int): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    guarded { cipher.init(Cipher.DECRYPT_MODE, key(slot, create = false), GCMParameterSpec(128, data, 0, 12)) }
    return try {
      cipher.doFinal(data, 12, data.size - 12)
    } catch (e: Exception) {
      throw KeyFailedException("Keylo's vault key didn't unwrap: ${e.message}", e)
    }
  }

  private fun guarded(init: () -> Unit) {
    try {
      init()
    } catch (e: UserNotAuthenticatedException) {
      throw KeyUnavailableException("Unlock with your fingerprint, face or screen lock first.")
    } catch (e: KeyPermanentlyInvalidatedException) {
      throw KeyUnavailableException("This phone's key for Keylo was invalidated (the screen lock was removed, or with Require biometrics on, a fingerprint or face was added).")
    } catch (e: CodedException) {
      throw e
    } catch (e: Exception) {
      throw KeyFailedException("The Android Keystore refused: ${e.message}", e)
    }
  }

  private fun key(slot: Int, create: Boolean): SecretKey {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (ks.getKey(alias(slot), null) as? SecretKey)?.let { return it }
    if (!create) throw KeyUnavailableException("This phone's key for Keylo is missing; the vault can't be opened here.")
    val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    if (!keyguard.isDeviceSecure) throw KeyUnavailableException("Set a screen lock (PIN, pattern or password) first: Keylo's key needs it.")
    return try {
      generate(slot, strongBox = Build.VERSION.SDK_INT >= 28)
    } catch (e: StrongBoxUnavailableException) {
      generate(slot, strongBox = false)
    }
  }

  /** Slot 1: a strong biometric only (Android 11 and later), invalidated when one is added. */
  private fun generate(slot: Int, strongBox: Boolean): SecretKey {
    val biometricsOnly = slot == 1
    val spec = KeyGenParameterSpec.Builder(alias(slot), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setKeySize(256)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setUserAuthenticationRequired(true)
      // By default kept across a newly enrolled fingerprint: an invalidated key would lose the vault.
      // (Removing the screen lock still invalidates it.) Biometrics only asks for exactly that.
      .setInvalidatedByBiometricEnrollment(biometricsOnly)
      .apply {
        if (Build.VERSION.SDK_INT >= 30) {
          val allowed = if (biometricsOnly) KeyProperties.AUTH_BIOMETRIC_STRONG else KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
          setUserAuthenticationParameters(validitySeconds, allowed)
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
