package dev.keylo.autofill

import android.app.PendingIntent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/**
 * Keylo in Android's passkey screen (Credential Manager, Android 14+). Android asks first, before the
 * person picks anything: "create" gets one "Keylo" entry, and "sign in" gets this site's passkeys by
 * name, from [PasskeyIndex] (it works while Keylo is locked). Picking one opens Keylo's screen
 * (AutofillActivity, in a passkey mode), which confirms it's the person, makes or signs with the
 * passkey in the vault (keylo-ffi's passkey_create / passkey_get), and hands Android the reply.
 */
@RequiresApi(34)
class KeyloPasskeyService : CredentialProviderService() {
  override fun onBeginCreateCredentialRequest(
    request: BeginCreateCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
  ) {
    if (request !is BeginCreatePublicKeyCredentialRequest) {
      callback.onError(CreateCredentialUnknownException("Keylo makes passkeys only."))
      return
    }
    val intent = AutofillActivity.passkeyIntent(this, AutofillActivity.MODE_PASSKEY_CREATE, request.callingAppInfo?.packageName, null)
    val pending = PendingIntent.getActivity(this, nextCode(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    val entry = CreateEntry.Builder("Keylo", pending).setDescription("Keylo keeps this passkey with your other secrets.").build()
    callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
  }

  override fun onBeginGetCredentialRequest(
    request: BeginGetCredentialRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
  ) {
    val response = BeginGetCredentialResponse.Builder()
    for (option in request.beginGetCredentialOptions) {
      if (option !is BeginGetPublicKeyCredentialOption) continue
      val (rpId, allow) = try {
        val json = JSONObject(option.requestJson)
        val list = json.optJSONArray("allowCredentials")
        json.optString("rpId") to (0 until (list?.length() ?: 0)).mapNotNull { list?.optJSONObject(it)?.optString("id")?.trimEnd('=') }
      } catch (_: Exception) {
        continue
      }
      if (rpId.isEmpty()) continue
      for (p in PasskeyIndex.matching(this, rpId, allow)) {
        val intent = AutofillActivity.passkeyIntent(this, AutofillActivity.MODE_PASSKEY_GET, request.callingAppInfo?.packageName, p.name)
        val pending = PendingIntent.getActivity(this, nextCode(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val entry = PublicKeyCredentialEntry.Builder(this, p.userName.ifEmpty { p.displayName.ifEmpty { p.rpId } }, pending, option)
          .setDisplayName(p.displayName.ifEmpty { null })
          .build()
        response.addCredentialEntry(entry)
      }
    }
    callback.onResult(response.build())
  }

  override fun onClearCredentialStateRequest(
    request: ProviderClearCredentialStateRequest,
    cancellationSignal: CancellationSignal,
    callback: OutcomeReceiver<Void?, ClearCredentialException>,
  ) {
    // Keylo keeps no sign-in state to forget.
    callback.onResult(null)
  }

  companion object {
    // Each entry needs its own PendingIntent: a fresh request code keeps Android from merging them.
    private val codes = AtomicInteger((System.currentTimeMillis() and 0xffff).toInt())
    private fun nextCode() = codes.incrementAndGet()
  }
}
