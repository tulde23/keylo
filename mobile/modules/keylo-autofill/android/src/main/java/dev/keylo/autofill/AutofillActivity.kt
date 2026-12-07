package dev.keylo.autofill

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.util.Base64
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.providerevents.IntentHandler
import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.exception.ImportCredentialsUnknownErrorException
import androidx.credentials.providerevents.transfer.ImportCredentialsResponse
import androidx.credentials.providerevents.transfer.ProviderImportCredentialsRequest
import java.security.MessageDigest
import com.facebook.react.ReactActivity
import com.facebook.react.ReactActivityDelegate
import com.facebook.react.defaults.DefaultNewArchitectureEntryPoint.fabricEnabled
import com.facebook.react.defaults.DefaultReactActivityDelegate

/** What the fill screen was opened for. */
data class AutofillRequest(
  val mode: String,
  val packageName: String,
  val webDomain: String?,
  val appLabel: String,
  val usernameId: AutofillId?,
  val passwordId: AutofillId?,
  val username: String?,
  val password: String?,
  /** "fill": the login the person tapped in the suggestions, to fill without a list. Passkey sign-in: the passkey. */
  val name: String?,
  /** Passkeys: the website's request (WebAuthn options as JSON). */
  val passkeyRequest: String? = null,
  /** Passkeys: "https://site" from a browser Android trusts, else the app's "android:apk-key-hash:…". */
  val origin: String? = null,
  /** Passkeys from a browser: the SHA-256 of its clientDataJSON, base64url. */
  val clientDataHash: String? = null,
  /** "card": the payment form's fields. */
  val card: List<CardField> = emptyList(),
)

/**
 * Keylo's fill screen: the "autofill" React Native component (src/autofill/AutofillScreen.tsx) in
 * its own activity, sharing the app's JS runtime and vault. Android opens it from the service's
 * "Fill with Keylo" (to fill) or after a sign-in (to save). The JS side finishes it through the
 * KeyloAutofill module: fill() hands Android the values for the form's fields.
 */
class AutofillActivity : ReactActivity() {
  var request: AutofillRequest? = null
    private set

  override fun getMainComponentName(): String = "autofill"

  override fun createReactActivityDelegate(): ReactActivityDelegate = DefaultReactActivityDelegate(this, mainComponentName, fabricEnabled)

  override fun onCreate(savedInstanceState: Bundle?) {
    request = read(intent)
    super.onCreate(null)
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    transfer = null
    request = read(intent)
    answered = false
  }

  /** "export": another app's request to bring in Keylo's logins (Android's credential transfer). */
  private var transfer: ProviderImportCredentialsRequest? = null

  private fun read(intent: Intent): AutofillRequest? {
    if (intent.action == ACTION_IMPORT_CREDENTIALS) return readTransfer(intent)
    val mode = intent.getStringExtra(EXTRA_MODE)
    if (mode == MODE_PASSKEY_CREATE || mode == MODE_PASSKEY_GET) return readPasskey(intent, mode)
    val pkg = intent.getStringExtra(EXTRA_PACKAGE) ?: return null
    return AutofillRequest(
      mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_FILL,
      packageName = pkg,
      webDomain = intent.getStringExtra(EXTRA_DOMAIN),
      appLabel = labelOf(pkg),
      usernameId = parcel(intent, EXTRA_USERNAME_ID),
      passwordId = parcel(intent, EXTRA_PASSWORD_ID),
      username = intent.getStringExtra(EXTRA_USERNAME),
      password = intent.getStringExtra(EXTRA_PASSWORD),
      name = intent.getStringExtra(EXTRA_NAME),
      card = readCard(intent),
    )
  }

  private fun readCard(intent: Intent): List<CardField> {
    val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) intent.getParcelableArrayListExtra(EXTRA_CARD, Bundle::class.java)
      else @Suppress("DEPRECATION") intent.getParcelableArrayListExtra(EXTRA_CARD)
    return list.orEmpty().mapNotNull { b ->
      val id = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) b.getParcelable("id", AutofillId::class.java) else @Suppress("DEPRECATION") b.getParcelable("id")
      val kind = runCatching { CardKind.valueOf(b.getString("kind") ?: "") }.getOrNull()
      if (id == null || kind == null) null else CardField(id, kind, b.getInt("max"), b.getStringArrayList("options"))
    }
  }

  /** Another password manager asking for Keylo's logins: who it is, checked by Android. */
  private fun readTransfer(intent: Intent): AutofillRequest? {
    val r = runCatching { IntentHandler.retrieveProviderImportCredentialsRequest(intent) }.getOrNull() ?: return null
    transfer = r
    val pkg = r.callingAppInfo.packageName
    return AutofillRequest(
      mode = MODE_EXPORT,
      packageName = pkg,
      webDomain = null,
      appLabel = labelOf(pkg),
      usernameId = null,
      passwordId = null,
      username = null,
      password = null,
      name = null,
    )
  }

  /** Hands the other app Keylo's logins (CXF JSON), written to the file Android gave, and closes. */
  fun exportSend(json: String) {
    val t = transfer ?: return cancel()
    val result = Intent()
    try {
      IntentHandler.setImportCredentialsResponse(this, t.uri, result, ImportCredentialsResponse(json))
    } catch (e: Exception) {
      IntentHandler.setImportCredentialsException(result, ImportCredentialsUnknownErrorException("Keylo couldn't send its logins."))
    }
    finishWith(Activity.RESULT_OK, result)
  }

  /** Hands Android the card for the payment form, each field in the shape it takes, and closes. */
  fun fillCard(title: String, number: String, name: String?, month: String?, year: String?, code: String?) {
    if (answered) return
    val r = request ?: return cancel()
    val builder = Dataset.Builder(KeyloAutofillService.presentation(this, title))
    var any = false
    for (f in r.card) {
      val value = CardFill.value(f, number, name, month, year, code) ?: continue
      builder.setValue(f.id, value)
      any = true
    }
    if (!any) return cancel()
    finishWith(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build()))
  }

  /** A passkey request Android passed through the PendingIntent (KeyloPasskeyService). */
  private fun readPasskey(intent: Intent, mode: String): AutofillRequest? {
    if (Build.VERSION.SDK_INT < 34) return null
    val (json, hash, app) = if (mode == MODE_PASSKEY_CREATE) {
      val r = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return null
      val req = r.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
      Triple(req.requestJson, req.clientDataHash, r.callingAppInfo)
    } else {
      val r = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return null
      val option = r.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: return null
      Triple(option.requestJson, option.clientDataHash, r.callingAppInfo)
    }
    val browser = browserOrigin(app)
    return AutofillRequest(
      mode = mode,
      packageName = app.packageName,
      webDomain = browser?.removePrefix("https://")?.substringBefore('/'),
      appLabel = labelOf(app.packageName),
      usernameId = null,
      passwordId = null,
      username = null,
      password = null,
      name = intent.getStringExtra(EXTRA_NAME),
      passkeyRequest = json,
      origin = browser ?: appOrigin(app),
      // Only a browser Android vouches for makes its own client data; an app's is Keylo's to make.
      clientDataHash = if (browser != null) hash?.let(::b64url) else null,
    )
  }

  /** The website, when the caller is a browser on Android's trusted list (res/raw/keylo_privileged_browsers.json). */
  private fun browserOrigin(app: CallingAppInfo): String? = try {
    val allowlist = resources.openRawResource(R.raw.keylo_privileged_browsers).bufferedReader().use { it.readText() }
    app.getOrigin(allowlist)?.trimEnd('/')
  } catch (_: Exception) {
    null
  }

  /** An app's origin: "android:apk-key-hash:" and the SHA-256 of its signing certificate, which the site checks. */
  private fun appOrigin(app: CallingAppInfo): String? {
    val info = app.signingInfo
    val cert = (if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory)?.firstOrNull() ?: return null
    return "android:apk-key-hash:" + b64url(MessageDigest.getInstance("SHA-256").digest(cert.toByteArray()))
  }

  private fun b64url(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

  /** Hands Android the new passkey's reply (WebAuthn registration JSON), and closes. */
  fun passkeyCreated(responseJson: String) {
    if (Build.VERSION.SDK_INT < 34) return cancel()
    val result = Intent()
    PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(responseJson))
    finishWith(Activity.RESULT_OK, result)
  }

  /** Hands Android the sign-in reply (WebAuthn assertion JSON), and closes. */
  fun passkeySigned(responseJson: String) {
    if (Build.VERSION.SDK_INT < 34) return cancel()
    val result = Intent()
    PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(responseJson)))
    finishWith(Activity.RESULT_OK, result)
  }

  /** Tells the app or website why there's no passkey (a message for people), and closes. */
  fun passkeyFailed(message: String?) = passkeyEnd(message)

  /** Ends a passkey request with an error Android passes on: canceled, or failed with `message`. */
  private fun passkeyEnd(message: String?) {
    val mode = request?.mode
    if (mode == MODE_EXPORT) {
      val result = Intent()
      IntentHandler.setImportCredentialsException(result, if (message == null) ImportCredentialsCancellationException() else ImportCredentialsUnknownErrorException(message))
      return finishWith(Activity.RESULT_OK, result)
    }
    if (Build.VERSION.SDK_INT < 34 || (mode != MODE_PASSKEY_CREATE && mode != MODE_PASSKEY_GET)) return finishWith(Activity.RESULT_CANCELED, null)
    val result = Intent()
    if (mode == MODE_PASSKEY_CREATE) {
      PendingIntentHandler.setCreateCredentialException(result, if (message == null) CreateCredentialCancellationException() else CreateCredentialUnknownException(message))
    } else {
      PendingIntentHandler.setGetCredentialException(result, if (message == null) GetCredentialCancellationException() else GetCredentialUnknownException(message))
    }
    finishWith(Activity.RESULT_OK, result)
  }

  private fun labelOf(pkg: String): String = try {
    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
  } catch (_: Exception) {
    pkg
  }

  /** Hands Android the login for the form, and closes. */
  fun fill(title: String, username: String?, password: String?) {
    if (answered) return
    val r = request ?: return cancel()
    val builder = Dataset.Builder(KeyloAutofillService.presentation(this, title))
    var any = false
    if (r.usernameId != null && !username.isNullOrEmpty()) {
      builder.setValue(r.usernameId, AutofillValue.forText(username))
      any = true
    }
    if (r.passwordId != null && !password.isNullOrEmpty()) {
      builder.setValue(r.passwordId, AutofillValue.forText(password))
      any = true
    }
    if (!any) return cancel()
    finishWith(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build()))
  }

  fun done() = finishWith(Activity.RESULT_OK, null)

  fun cancel() = passkeyEnd(null)

  /** The first answer wins: the JS side closes after filling too, which must not replace the login. */
  private var answered = false

  private fun finishWith(code: Int, data: Intent?) {
    if (answered) return
    answered = true
    request = null
    setResult(code, data)
    finish()
  }

  companion object {
    const val MODE_FILL = "fill"
    const val MODE_SAVE = "save"
    const val MODE_CARD = "card"
    const val MODE_PASSKEY_CREATE = "passkey-create"
    const val MODE_PASSKEY_GET = "passkey-get"
    const val MODE_EXPORT = "export"
    /** Android's credential transfer: another app importing from Keylo (activity-alias in the manifest). */
    const val ACTION_IMPORT_CREDENTIALS = "androidx.identitycredentials.action.IMPORT_CREDENTIALS"
    private const val EXTRA_MODE = "dev.keylo.autofill.MODE"
    private const val EXTRA_PACKAGE = "dev.keylo.autofill.PACKAGE"
    private const val EXTRA_DOMAIN = "dev.keylo.autofill.DOMAIN"
    private const val EXTRA_USERNAME_ID = "dev.keylo.autofill.USERNAME_ID"
    private const val EXTRA_PASSWORD_ID = "dev.keylo.autofill.PASSWORD_ID"
    private const val EXTRA_USERNAME = "dev.keylo.autofill.USERNAME"
    private const val EXTRA_PASSWORD = "dev.keylo.autofill.PASSWORD"
    private const val EXTRA_NAME = "dev.keylo.autofill.NAME"
    private const val EXTRA_CARD = "dev.keylo.autofill.CARD"

    fun fillIntent(context: Context, form: SignInForm, name: String?): Intent = Intent(context, AutofillActivity::class.java).apply {
      putExtra(EXTRA_MODE, MODE_FILL)
      putExtra(EXTRA_NAME, name)
      putExtra(EXTRA_PACKAGE, form.packageName)
      putExtra(EXTRA_DOMAIN, form.webDomain)
      putExtra(EXTRA_USERNAME_ID, form.username)
      putExtra(EXTRA_PASSWORD_ID, form.password)
    }

    fun cardIntent(context: Context, form: SignInForm): Intent = Intent(context, AutofillActivity::class.java).apply {
      putExtra(EXTRA_MODE, MODE_CARD)
      putExtra(EXTRA_PACKAGE, form.packageName)
      putExtra(EXTRA_DOMAIN, form.webDomain)
      putParcelableArrayListExtra(EXTRA_CARD, ArrayList(form.card.map { f ->
        Bundle().apply {
          putParcelable("id", f.id)
          putString("kind", f.kind.name)
          putInt("max", f.maxLength)
          f.options?.let { putStringArrayList("options", ArrayList(it)) }
        }
      }))
    }

    /** For KeyloPasskeyService: Android adds the request itself when the person picks the entry. */
    fun passkeyIntent(context: Context, mode: String, packageName: String?, name: String?): Intent = Intent(context, AutofillActivity::class.java).apply {
      putExtra(EXTRA_MODE, mode)
      putExtra(EXTRA_PACKAGE, packageName)
      putExtra(EXTRA_NAME, name)
    }

    fun saveIntent(context: Context, form: SignInForm): Intent = Intent(context, AutofillActivity::class.java).apply {
      putExtra(EXTRA_MODE, MODE_SAVE)
      putExtra(EXTRA_PACKAGE, form.packageName)
      putExtra(EXTRA_DOMAIN, form.webDomain)
      putExtra(EXTRA_USERNAME, form.usernameValue)
      putExtra(EXTRA_PASSWORD, form.passwordValue)
    }

    private fun parcel(intent: Intent, key: String): AutofillId? =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) intent.getParcelableExtra(key, AutofillId::class.java)
      else @Suppress("DEPRECATION") intent.getParcelableExtra(key)
  }
}
