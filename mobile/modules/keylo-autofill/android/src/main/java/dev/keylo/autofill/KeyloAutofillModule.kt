package dev.keylo.autofill

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.credentials.providerevents.ProviderEventsManager
import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.transfer.CredentialTypes
import androidx.credentials.providerevents.transfer.ExportEntry
import androidx.credentials.providerevents.transfer.ImportCredentialsRequest
import androidx.credentials.providerevents.transfer.RegisterExportRequest
import com.google.android.play.core.appupdate.AppUpdateManagerFactory
import com.google.android.play.core.appupdate.AppUpdateOptions
import com.google.android.play.core.install.model.AppUpdateType
import com.google.android.play.core.install.model.UpdateAvailability
import com.google.android.play.core.ktx.requestAppUpdateInfo
import expo.modules.kotlin.functions.Coroutine
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

/**
 * The JS side of autofill: whether Keylo is the phone's autofill service (and the system screen to
 * choose it), and, in the fill screen, the request and the calls that finish it.
 */
class KeyloAutofillModule : Module() {
  private val manager: AutofillManager?
    get() = appContext.reactContext?.getSystemService(AutofillManager::class.java)

  private var pickerOpenedAt = 0L

  /** The app that installed Keylo (Google Play is "com.android.vending"), or null when unknown. */
  private fun installer(context: Context): String? =
    try {
      if (android.os.Build.VERSION.SDK_INT >= 30) {
        context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
      } else {
        @Suppress("DEPRECATION")
        context.packageManager.getInstallerPackageName(context.packageName)
      }
    } catch (_: Exception) {
      null
    }

  /** Android's Settings app, where Autofill lives (under Passwords or System, by maker). */
  private fun openSettingsApp(activity: android.app.Activity): Boolean =
    try {
      activity.startActivity(Intent(Settings.ACTION_SETTINGS))
      true
    } catch (_: Exception) {
      false
    }

  /**
   * Chrome's own setting (Chrome 135+): true when "Autofill using another service" is chosen, so
   * Chrome hands forms to Android's autofill service (Keylo); false when it keeps them for its own
   * password manager, whatever service Android has chosen. Null when that Chrome isn't installed or
   * is too old to say.
   */
  private fun chromeUsesAutofillService(context: Context, pkg: String): Boolean? =
    try {
      val uri = Uri.Builder().scheme(ContentResolver.SCHEME_CONTENT)
        .authority("$pkg.AutofillThirdPartyModeContentProvider").path("autofill_third_party_mode").build()
      context.contentResolver.query(uri, arrayOf(CHROME_MODE_COLUMN), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getInt(c.getColumnIndexOrThrow(CHROME_MODE_COLUMN)) == 1 else null
      }
    } catch (_: Exception) {
      null
    }

  /** The installed Chromes that can say, with their setting: stable first. */
  private fun chromes(context: Context): List<Pair<String, Boolean>> =
    CHROME_PACKAGES.mapNotNull { pkg -> chromeUsesAutofillService(context, pkg)?.let { pkg to it } }

  private val screen: AutofillActivity?
    get() = appContext.currentActivity as? AutofillActivity

  override fun definition() = ModuleDefinition {
    Name("KeyloAutofill")

    /** Whether this phone has autofill at all (some makers turn it off). */
    Function("isSupported") { manager?.isAutofillSupported == true }

    /** Whether Keylo is the chosen autofill service. */
    Function("isEnabled") { manager?.hasEnabledAutofillServices() == true }

    /**
     * Ends the autofill session on Keylo's own screen without saving, so Android's autofill service
     * (Google's, say) never offers to save a password typed into Keylo's editor. True when it ran.
     */
    Function("cancelSession") {
      val m = appContext.currentActivity?.getSystemService(AutofillManager::class.java) ?: return@Function false
      m.cancel()
      true
    }

    /**
     * Opens Android's screen to choose Keylo as the autofill service. False if the phone has none.
     *
     * The picker must be started for a result: it checks the calling package against the one in
     * its data, and a plain startActivity has no calling package, so it closed at once and nothing
     * was chosen. If it still closes right away (some makers' Settings), the Settings app opens so
     * the person can find Autofill there.
     */
    Function("openSettings") {
      val activity = appContext.currentActivity ?: return@Function false
      val picker = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:${activity.packageName}"))
      try {
        activity.startActivityForResult(picker, PICKER_REQUEST)
        pickerOpenedAt = System.currentTimeMillis()
        return@Function true
      } catch (_: Exception) {
        // No picker on this phone.
      }
      openSettingsApp(activity)
    }

    /**
     * Chrome's autofill setting: "on" when every installed Chrome lets Keylo fill, "off" when one
     * keeps its own password manager instead, null when there's no Chrome that can say.
     */
    Function("chromeAutofill") {
      val found = appContext.reactContext?.let(::chromes).orEmpty()
      when {
        found.isEmpty() -> null
        found.any { !it.second } -> "off"
        else -> "on"
      }
    }

    /** Opens Chrome's autofill settings (the first Chrome that has it off). False if it can't. */
    Function("openChromeAutofill") {
      val activity = appContext.currentActivity ?: return@Function false
      val pkg = chromes(activity).firstOrNull { !it.second }?.first ?: CHROME_PACKAGES.first()
      val intent = Intent(Intent.ACTION_APPLICATION_PREFERENCES)
        .addCategory(Intent.CATEGORY_DEFAULT)
        .addCategory(Intent.CATEGORY_APP_BROWSER)
        .addCategory(Intent.CATEGORY_PREFERENCE)
        .setPackage(pkg)
      try {
        activity.startActivity(intent)
        true
      } catch (_: Exception) {
        false
      }
    }

    OnActivityResult { activity, payload ->
      if (payload.requestCode != PICKER_REQUEST) return@OnActivityResult
      val quick = System.currentTimeMillis() - pickerOpenedAt < QUICK_CLOSE_MS
      pickerOpenedAt = 0
      // Closed by itself before anyone could choose: open Settings instead.
      if (payload.resultCode != android.app.Activity.RESULT_OK && quick && manager?.hasEnabledAutofillServices() != true) {
        openSettingsApp(activity)
      }
    }

    /**
     * The index of logins the service offers by name while Keylo is locked (keylo-ffi's
     * Vault.autofillIndex as JSON; no passwords). Ignored when "Show matching logins" is off.
     */
    Function("setIndex") { json: String ->
      val ctx = appContext.reactContext ?: return@Function false
      AutofillIndex.write(ctx, json)
      true
    }

    Function("clearIndex") {
      val ctx = appContext.reactContext ?: return@Function false
      AutofillIndex.clear(ctx)
      true
    }

    /**
     * The passkeys Android's passkey screen offers while Keylo is locked (keylo-ffi's
     * Vault.passkeyEntries as JSON: names and sites, never keys). Kept whatever "Show matching
     * logins" says.
     */
    Function("setPasskeys") { json: String ->
      val ctx = appContext.reactContext ?: return@Function false
      PasskeyIndex.write(ctx, json)
      true
    }

    Function("clearPasskeys") {
      val ctx = appContext.reactContext ?: return@Function false
      PasskeyIndex.clear(ctx)
      true
    }

    /** Whether the suggestions under a form name the matching logins. */
    Function("showsMatches") { appContext.reactContext?.let(AutofillIndex::showsMatches) ?: false }

    Function("setShowsMatches") { show: Boolean ->
      val ctx = appContext.reactContext ?: return@Function false
      AutofillIndex.setShowsMatches(ctx, show)
      true
    }

    /** The fill screen's request: what's asking and what for; null outside the fill screen. */
    Function("request") {
      val r = screen?.request ?: return@Function null
      mapOf(
        "mode" to r.mode,
        "packageName" to r.packageName,
        "webDomain" to r.webDomain,
        "appLabel" to r.appLabel,
        "hasUsername" to (r.usernameId != null),
        "hasPassword" to (r.passwordId != null),
        "username" to r.username,
        "password" to r.password,
        "name" to r.name,
        "passkeyRequest" to r.passkeyRequest,
        "origin" to r.origin,
        "clientDataHash" to r.clientDataHash,
        "appCert" to r.appCert,
        "webScheme" to r.webScheme,
        // The address to save a login under: "http://host" for an http page, else the host.
        "pageAddress" to FieldRules.pageAddress(r.webScheme, r.webDomain),
      )
    }

    /** "profile": the Web profiles to choose from (names only; the values stay native). */
    Function("profiles") {
      val ctx = appContext.reactContext ?: return@Function emptyList<Map<String, String?>>()
      AutofillIndex.profiles(ctx).map { p ->
        mapOf("name" to p.name, "title" to p.title, "detail" to listOfNotNull(p.values["full_name"], p.values["email"], p.values["city"]).joinToString(" · "))
      }
    }

    /** Fills the contact or address form with a Web profile and closes the fill screen. */
    Function("fillProfile") { name: String ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.fillProfile(name) }
      true
    }

    /** Fills the form with a login and closes the fill screen. */
    Function("fill") { title: String, username: String?, password: String? ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.fill(title, username, password) }
      true
    }

    /** Fills the one-time code field and closes the fill screen. */
    Function("fillCode") { title: String, code: String ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.fillCode(title, code) }
      true
    }

    /** Fills the payment form with a card and closes the fill screen. */
    Function("fillCard") { title: String, number: String, name: String?, month: String?, year: String?, code: String? ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.fillCard(title, number, name, month, year, code) }
      true
    }

    /** Passkeys: hands Android the reply to a sign-up (registration JSON) and closes. */
    Function("passkeyCreated") { responseJson: String ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.passkeyCreated(responseJson) }
      true
    }

    /** Passkeys: hands Android the reply to a sign-in (assertion JSON) and closes. */
    Function("passkeySigned") { responseJson: String ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.passkeySigned(responseJson) }
      true
    }

    /** Passkeys: tells the app or website it failed, and why, and closes. */
    Function("passkeyFailed") { message: String ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.passkeyFailed(message) }
      true
    }

    /** Moving to another password manager: hands it Keylo's logins (CXF JSON) and closes. */
    Function("exportSend") { json: String ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.exportSend(json) }
      true
    }

    /**
     * Lists Keylo among the apps another password manager can bring logins in from (Android's
     * credential transfer). False where the phone can't (no Google Play services, or too old).
     */
    AsyncFunction("registerExport") Coroutine { ->
      val ctx = appContext.reactContext ?: return@Coroutine false
      try {
        val drawable = ctx.packageManager.getApplicationIcon(ctx.packageName)
        val icon = Bitmap.createBitmap(96, 96, Bitmap.Config.ARGB_8888)
        drawable.setBounds(0, 0, 96, 96)
        drawable.draw(Canvas(icon))
        val entry = ExportEntry(EXPORT_ID, null, "Keylo", icon, EXPORT_TYPES)
        ProviderEventsManager.create(ctx).registerExport(RegisterExportRequest.create(ctx, listOf(entry)))
        true
      } catch (_: Exception) {
        false
      }
    }

    /**
     * Brings in logins from another password manager: Android asks which, that app confirms, and
     * this returns its CXF JSON. Null when the person cancels; an error says why it failed.
     */
    AsyncFunction("importFromApp") Coroutine { ->
      val activity = appContext.currentActivity ?: throw IllegalStateException("Open Keylo first.")
      try {
        ProviderEventsManager.create(activity)
          .importCredentials(activity, ImportCredentialsRequest(EXPORT_TYPES, emptySet()))
          .response.responseJson
      } catch (_: ImportCredentialsCancellationException) {
        null
      }
    }

    /**
     * Whether Google Play has a newer Keylo, asked through the Play Store app on the phone. Null when
     * Play can't say: Keylo wasn't installed from Play, or there's no Play Store.
     */
    AsyncFunction("updateInfo") Coroutine { ->
      val ctx = appContext.reactContext ?: return@Coroutine null
      // Play answers only for a copy it installed: for one from adb or another store it may say
      // "no update" when it simply doesn't know.
      if (installer(ctx) != PLAY_STORE) return@Coroutine null
      try {
        val info = AppUpdateManagerFactory.create(ctx).requestAppUpdateInfo()
        val availability = info.updateAvailability()
        mapOf(
          "available" to (availability == UpdateAvailability.UPDATE_AVAILABLE ||
            availability == UpdateAvailability.DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS),
          "versionCode" to info.availableVersionCode(),
        )
      } catch (_: Exception) {
        null
      }
    }

    /** Opens Google Play's update screen for Keylo, which installs it and restarts. False when it can't. */
    AsyncFunction("startUpdate") Coroutine { ->
      val activity = appContext.currentActivity ?: return@Coroutine false
      try {
        val manager = AppUpdateManagerFactory.create(activity)
        val info = manager.requestAppUpdateInfo()
        if (!info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE)) return@Coroutine false
        manager.startUpdateFlow(info, activity, AppUpdateOptions.newBuilder(AppUpdateType.IMMEDIATE).build())
        true
      } catch (_: Exception) {
        false
      }
    }

    /** Closes the fill screen after saving. */
    Function("done") {
      val s = screen ?: return@Function false
      s.runOnUiThread { s.done() }
      true
    }

    /** Closes the fill screen without filling. */
    Function("cancel") {
      val s = screen ?: return@Function false
      s.runOnUiThread { s.cancel() }
      true
    }
  }

  companion object {
    private const val PICKER_REQUEST = 0x4b41
    /** A picker that closes sooner than this closed by itself: nobody chose in that time. */
    private const val QUICK_CLOSE_MS = 700L

    /** Chrome stable, then beta: the channels that report their autofill setting (Chrome 135+). */
    private val CHROME_PACKAGES = listOf("com.android.chrome", "com.chrome.beta")
    private const val CHROME_MODE_COLUMN = "autofill_third_party_state"
    private const val EXPORT_ID = "keylo"
    private const val PLAY_STORE = "com.android.vending"
    /** What Keylo sends and takes: logins, passkeys, one-time codes, notes. */
    private val EXPORT_TYPES = setOf(
      CredentialTypes.CREDENTIAL_TYPE_BASIC_AUTH,
      CredentialTypes.CREDENTIAL_TYPE_PUBLIC_KEY,
      CredentialTypes.CREDENTIAL_TYPE_TOTP,
      CredentialTypes.CREDENTIAL_TYPE_NOTE,
    )
  }
}
