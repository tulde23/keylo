package dev.keylo.autofill

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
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
  /** An app (not a verified browser): the SHA-256 of its signing certificate, base64url. */
  val appCert: String? = null,
  /** "profile": the contact or address form's fields. */
  val profile: List<ProfileField> = emptyList(),
  /** "code": the one-time code field. */
  val otpId: AutofillId? = null,
  /** The page's scheme ("http", "https") from a verified browser; null when unknown. */
  val webScheme: String? = null,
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
    secure(this)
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

  /** Opened through the exported credential-transfer alias (TransferActivity in the manifest). */
  private fun viaTransferAlias(intent: Intent): Boolean =
    intent.component?.className == TRANSFER_ALIAS || componentName?.className == TRANSFER_ALIAS

  /**
   * What the screen was opened for, or null to refuse it. Other apps can reach this screen only
   * through the transfer alias, and only to ask for a credential transfer, which Android checks:
   * nothing else they put in the intent is read. Everything else must carry Keylo's own token
   * ([RequestTokens]), made when Keylo's services built the intent.
   */
  private fun read(intent: Intent): AutofillRequest? {
    if (viaTransferAlias(intent)) return if (intent.action == ACTION_IMPORT_CREDENTIALS) readTransfer(intent) else null
    if (intent.action == ACTION_IMPORT_CREDENTIALS) return null
    val mode = intent.getStringExtra(EXTRA_MODE) ?: return null
    val pkg = intent.getStringExtra(EXTRA_PACKAGE)
    val domain = intent.getStringExtra(EXTRA_DOMAIN)
    val name = intent.getStringExtra(EXTRA_NAME)
    if (!RequestTokens.verify(this, intent.getStringExtra(EXTRA_TOKEN), mode, pkg, domain, name, intent.getLongExtra(EXTRA_ISSUED, 0))) return null
    if (mode == MODE_PASSKEY_CREATE || mode == MODE_PASSKEY_GET) return readPasskey(intent, mode)
    if (pkg == null) return null
    return AutofillRequest(
      mode = mode,
      packageName = pkg,
      webDomain = domain,
      appLabel = labelOf(pkg),
      usernameId = parcel(intent, EXTRA_USERNAME_ID),
      passwordId = parcel(intent, EXTRA_PASSWORD_ID),
      username = intent.getStringExtra(EXTRA_USERNAME),
      password = intent.getStringExtra(EXTRA_PASSWORD),
      name = name,
      card = readCard(intent),
      appCert = intent.getStringExtra(EXTRA_APP_CERT),
      profile = readProfile(intent),
      otpId = parcel(intent, EXTRA_OTP_ID),
      // Only with a site (from a verified browser), and only http or https.
      webScheme = intent.getStringExtra(EXTRA_SCHEME)?.lowercase()?.takeIf { domain != null && (it == "http" || it == "https") },
    )
  }

  private fun readProfile(intent: Intent): List<ProfileField> {
    val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) intent.getParcelableArrayListExtra(EXTRA_PROFILE, Bundle::class.java)
      else @Suppress("DEPRECATION") intent.getParcelableArrayListExtra(EXTRA_PROFILE)
    return list.orEmpty().mapNotNull { b ->
      val id = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) b.getParcelable("id", AutofillId::class.java) else @Suppress("DEPRECATION") b.getParcelable("id")
      val kind = runCatching { ProfileKind.valueOf(b.getString("kind") ?: "") }.getOrNull()
      if (id == null || kind == null) null else ProfileField(id, kind, b.getString("key").orEmpty())
    }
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

  /**
   * Another password manager asking for Keylo's logins. Refused unless it was started for a reply
   * (Android's transfer always is), and unless the file to write is someone else's: never one of
   * Keylo's own (a forged request could otherwise have Keylo overwrite its own files). The name
   * shown is the app that actually opened this screen, unless that's part of the phone itself
   * (Google Play services, which runs the transfer and names the app asking): an app could put any
   * name in the request.
   */
  private fun readTransfer(intent: Intent): AutofillRequest? {
    val opener = callingPackage ?: return null
    if (opener == packageName) return null
    val r = runCatching { IntentHandler.retrieveProviderImportCredentialsRequest(intent) }.getOrNull() ?: return null
    if (r.uri.scheme != ContentResolver.SCHEME_CONTENT) return null
    val owner = r.uri.authority?.let { runCatching { packageManager.resolveContentProvider(it, 0)?.packageName }.getOrNull() }
    if (owner == packageName) return null
    transfer = r
    val pkg = if (isSystemApp(opener)) r.callingAppInfo.packageName else opener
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
    val builder = Datasets.builder(KeyloAutofillService.presentation(this, title))
    var any = false
    for (f in r.card) {
      val value = CardFill.value(f, number, name, month, year, code) ?: continue
      Datasets.set(builder, f.id, value)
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

  private fun isSystemApp(pkg: String): Boolean = try {
    packageManager.getApplicationInfo(pkg, 0).flags and ApplicationInfo.FLAG_SYSTEM != 0
  } catch (_: Exception) {
    false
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
    val builder = Datasets.builder(KeyloAutofillService.presentation(this, title))
    var any = false
    if (r.usernameId != null && !username.isNullOrEmpty()) {
      Datasets.set(builder, r.usernameId, AutofillValue.forText(username))
      any = true
    }
    if (r.passwordId != null && !password.isNullOrEmpty()) {
      Datasets.set(builder, r.passwordId, AutofillValue.forText(password))
      any = true
    }
    if (!any) return cancel()
    finishWith(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build()))
  }

  /** Hands Android the one-time code for the code field, and closes. */
  fun fillCode(title: String, code: String) {
    if (answered) return
    val r = request ?: return cancel()
    val id = r.otpId ?: return cancel()
    if (code.isEmpty()) return cancel()
    val builder = Datasets.builder(KeyloAutofillService.presentation(this, title))
    Datasets.set(builder, id, AutofillValue.forText(code))
    finishWith(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build()))
  }

  /** Fills the contact or address form with the Web profile `name` (from the autofill index), and closes. */
  fun fillProfile(name: String) {
    if (answered) return
    val r = request ?: return cancel()
    val p = AutofillIndex.profiles(this).firstOrNull { it.name.equals(name, ignoreCase = true) } ?: return cancel()
    val title = listOfNotNull(p.title, p.values["full_name"]).distinct().joinToString(" · ")
    val builder = Datasets.builder(KeyloAutofillService.presentation(this, title))
    var any = false
    for (f in r.profile) {
      val value = KeyloAutofillService.valueOf(p, f.kind) ?: continue
      Datasets.set(builder, f.id, AutofillValue.forText(value))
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
    // Straight back to the app being filled, without a closing animation (the theme has no opening one).
    if (android.os.Build.VERSION.SDK_INT >= 34) overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0)
    else @Suppress("DEPRECATION") overridePendingTransition(0, 0)
  }

  companion object {
    const val MODE_FILL = "fill"
    const val MODE_SAVE = "save"
    const val MODE_CARD = "card"
    const val MODE_PASSKEY_CREATE = "passkey-create"
    const val MODE_PASSKEY_GET = "passkey-get"
    const val MODE_EXPORT = "export"
    const val MODE_PROFILE = "profile"
    const val MODE_CODE = "code"
    /** Android's credential transfer: another app importing from Keylo (activity-alias in the manifest). */
    const val ACTION_IMPORT_CREDENTIALS = "androidx.identitycredentials.action.IMPORT_CREDENTIALS"
    /** The exported alias for credential transfer: the only way in for other apps. */
    private const val TRANSFER_ALIAS = "dev.keylo.autofill.TransferActivity"
    private const val EXTRA_MODE = "dev.keylo.autofill.MODE"
    private const val EXTRA_PACKAGE = "dev.keylo.autofill.PACKAGE"
    private const val EXTRA_DOMAIN = "dev.keylo.autofill.DOMAIN"
    private const val EXTRA_USERNAME_ID = "dev.keylo.autofill.USERNAME_ID"
    private const val EXTRA_PASSWORD_ID = "dev.keylo.autofill.PASSWORD_ID"
    private const val EXTRA_USERNAME = "dev.keylo.autofill.USERNAME"
    private const val EXTRA_PASSWORD = "dev.keylo.autofill.PASSWORD"
    private const val EXTRA_NAME = "dev.keylo.autofill.NAME"
    private const val EXTRA_CARD = "dev.keylo.autofill.CARD"
    private const val EXTRA_PROFILE = "dev.keylo.autofill.PROFILE"
    private const val EXTRA_APP_CERT = "dev.keylo.autofill.APP_CERT"
    private const val EXTRA_OTP_ID = "dev.keylo.autofill.OTP_ID"
    private const val EXTRA_SCHEME = "dev.keylo.autofill.SCHEME"
    private const val EXTRA_TOKEN = "dev.keylo.autofill.TOKEN"
    private const val EXTRA_ISSUED = "dev.keylo.autofill.ISSUED"

    /** Keeps Keylo's screens out of screenshots, screen recordings and the recent-apps preview (not in a debug build). */
    fun secure(activity: Activity) {
      if (activity.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) return
      activity.window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    }

    /** An intent to the fill screen, with Keylo's token over what it asks. */
    private fun intent(context: Context, mode: String, pkg: String?, domain: String?, name: String?): Intent {
      val issued = System.currentTimeMillis()
      return Intent(context, AutofillActivity::class.java).apply {
        putExtra(EXTRA_MODE, mode)
        putExtra(EXTRA_PACKAGE, pkg)
        putExtra(EXTRA_DOMAIN, domain)
        putExtra(EXTRA_NAME, name)
        putExtra(EXTRA_ISSUED, issued)
        putExtra(EXTRA_TOKEN, RequestTokens.sign(context, mode, pkg, domain, name, issued))
      }
    }

    /** `form.webDomain` must already be one Keylo trusts (from a verified browser), or null. */
    fun codeIntent(context: Context, form: SignInForm, name: String?, appCert: String?): Intent = intent(context, MODE_CODE, form.packageName, form.webDomain, name).apply {
      putExtra(EXTRA_APP_CERT, appCert)
      putExtra(EXTRA_OTP_ID, form.otp)
    }

    /** `form.webDomain` must already be one Keylo trusts (from a verified browser), or null. */
    fun fillIntent(context: Context, form: SignInForm, name: String?, appCert: String?): Intent = intent(context, MODE_FILL, form.packageName, form.webDomain, name).apply {
      putExtra(EXTRA_APP_CERT, appCert)
      putExtra(EXTRA_USERNAME_ID, form.username)
      putExtra(EXTRA_PASSWORD_ID, form.password)
    }

    /** A contact or address form in an app Keylo can't vouch for: the profiles open only after unlocking. */
    fun profileIntent(context: Context, form: SignInForm): Intent = intent(context, MODE_PROFILE, form.packageName, form.webDomain, null).apply {
      putParcelableArrayListExtra(EXTRA_PROFILE, ArrayList(form.profile.map { f ->
        Bundle().apply {
          putParcelable("id", f.id)
          putString("kind", f.kind.name)
          putString("key", f.key)
        }
      }))
    }

    fun cardIntent(context: Context, form: SignInForm): Intent = intent(context, MODE_CARD, form.packageName, form.webDomain, null).apply {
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
    fun passkeyIntent(context: Context, mode: String, packageName: String?, name: String?): Intent = intent(context, mode, packageName, null, name)

    fun saveIntent(context: Context, form: SignInForm, appCert: String?): Intent = intent(context, MODE_SAVE, form.packageName, form.webDomain, null).apply {
      putExtra(EXTRA_APP_CERT, appCert)
      if (form.webDomain != null) putExtra(EXTRA_SCHEME, form.webScheme)
      putExtra(EXTRA_USERNAME, form.usernameValue)
      putExtra(EXTRA_PASSWORD, form.passwordValue)
    }

    private fun parcel(intent: Intent, key: String): AutofillId? =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) intent.getParcelableExtra(key, AutofillId::class.java)
      else @Suppress("DEPRECATION") intent.getParcelableExtra(key)
  }
}
