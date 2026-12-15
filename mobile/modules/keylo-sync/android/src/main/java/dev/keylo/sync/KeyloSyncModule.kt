package dev.keylo.sync

import android.app.Activity
import android.content.IntentSender
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import expo.modules.kotlin.Promise
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

class DriveException(code: String, message: String, cause: Throwable? = null) : CodedException(code, message, cause)

/**
 * Keylo's sync folder on Android: an access token for the person's Google Drive, from Google
 * Identity's AuthorizationClient. The app calls the Drive REST API with it (see src/sync/drive.ts).
 *
 * The scope is the full Drive scope: the sync folder's files are written by Keylo on a computer
 * (through Google Drive for desktop), and the narrower drive.file scope only reaches files this app
 * made or was handed one by one. Nothing is stored here: the token is asked for each time (Google
 * Play services caches it) and kept in memory by the app. There's no client secret; Google matches
 * the app to its Android OAuth client by package name and signing certificate (SHA-1).
 */
class KeyloSyncModule : Module() {
  private val requestCode = 0x4b59
  private val driveScope = Scope("https://www.googleapis.com/auth/drive")
  private var pending: Promise? = null

  override fun definition() = ModuleDefinition {
    Name("KeyloSync")

    /**
     * A Drive access token. `interactive`: may show Google's account chooser and consent screen
     * (from a button); otherwise fails with E_DRIVE_SIGN_IN when the person would have to act.
     */
    AsyncFunction("authorizeDrive") { interactive: Boolean, promise: Promise ->
      val activity = appContext.currentActivity
      if (activity == null) {
        promise.reject(DriveException("E_DRIVE_FAILED", "Keylo isn't on screen."))
        return@AsyncFunction
      }
      val request = AuthorizationRequest.builder().setRequestedScopes(listOf(driveScope)).build()
      Identity.getAuthorizationClient(activity)
        .authorize(request)
        .addOnSuccessListener { result: AuthorizationResult ->
          if (!result.hasResolution()) {
            resolveToken(result, promise)
            return@addOnSuccessListener
          }
          if (!interactive) {
            promise.reject(DriveException("E_DRIVE_SIGN_IN", "Sign in to Google Drive again in Settings → Sync."))
            return@addOnSuccessListener
          }
          val intent = result.pendingIntent
          if (intent == null) {
            promise.reject(DriveException("E_DRIVE_FAILED", "Google didn't offer a way to sign in."))
            return@addOnSuccessListener
          }
          pending?.reject(DriveException("E_DRIVE_CANCELED", "Canceled."))
          pending = promise
          try {
            activity.startIntentSenderForResult(intent.intentSender, requestCode, null, 0, 0, 0, null)
          } catch (e: IntentSender.SendIntentException) {
            pending = null
            promise.reject(DriveException("E_DRIVE_FAILED", "Couldn't open Google sign-in: ${e.message}", e))
          }
        }
        .addOnFailureListener { e -> promise.reject(driveError(e)) }
    }

    OnActivityResult { activity, payload ->
      if (payload.requestCode != requestCode) return@OnActivityResult
      val promise = pending ?: return@OnActivityResult
      pending = null
      if (payload.data == null) {
        promise.reject(DriveException("E_DRIVE_CANCELED", "Canceled."))
        return@OnActivityResult
      }
      // Not OK isn't always the person backing out: when Google refuses this build (its signing
      // certificate isn't registered), the screen closes the same way. The result says which, and
      // reading it throws Google's status, so a refusal is explained instead of looking like a
      // cancel the person then retries forever.
      try {
        resolveToken(Identity.getAuthorizationClient(activity).getAuthorizationResultFromIntent(payload.data), promise)
      } catch (e: Exception) {
        promise.reject(driveError(e))
      }
    }
  }

  private fun resolveToken(result: AuthorizationResult, promise: Promise) {
    val token = result.accessToken
    if (token.isNullOrEmpty()) {
      promise.reject(DriveException("E_DRIVE_FAILED", "Google didn't give Keylo access to Drive."))
    } else {
      promise.resolve(token)
    }
  }

  /** Google's failures in words; a build without a matching OAuth client says so plainly. */
  private fun driveError(e: Exception): DriveException {
    val status = (e as? ApiException)?.statusCode
    val unregistered = e.message?.contains("UNREGISTERED_ON_API_CONSOLE") == true
    return when {
      status == CommonStatusCodes.DEVELOPER_ERROR || unregistered ->
        DriveException(
          "E_DRIVE_NOT_CONFIGURED",
          "Google sign-in isn't set up for this build of Keylo: Google Cloud has no Android OAuth client for package dev.keylo.app with this build's signing certificate (SHA-1).",
          e,
        )
      status == CommonStatusCodes.NETWORK_ERROR -> DriveException("E_DRIVE_OFFLINE", "Couldn't reach Google. Check the connection and try again.", e)
      status == CommonStatusCodes.CANCELED -> DriveException("E_DRIVE_CANCELED", "Canceled.", e)
      else -> DriveException("E_DRIVE_FAILED", "Google sign-in failed: ${e.message ?: "unknown error"}", e)
    }
  }
}
