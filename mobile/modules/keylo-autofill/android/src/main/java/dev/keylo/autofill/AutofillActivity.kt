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
  /** "fill": the login the person tapped in the suggestions, to fill without a list. */
  val name: String?,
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
    request = read(intent)
    answered = false
  }

  private fun read(intent: Intent): AutofillRequest? {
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
    )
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

  fun cancel() = finishWith(Activity.RESULT_CANCELED, null)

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
    private const val EXTRA_MODE = "dev.keylo.autofill.MODE"
    private const val EXTRA_PACKAGE = "dev.keylo.autofill.PACKAGE"
    private const val EXTRA_DOMAIN = "dev.keylo.autofill.DOMAIN"
    private const val EXTRA_USERNAME_ID = "dev.keylo.autofill.USERNAME_ID"
    private const val EXTRA_PASSWORD_ID = "dev.keylo.autofill.PASSWORD_ID"
    private const val EXTRA_USERNAME = "dev.keylo.autofill.USERNAME"
    private const val EXTRA_PASSWORD = "dev.keylo.autofill.PASSWORD"
    private const val EXTRA_NAME = "dev.keylo.autofill.NAME"

    fun fillIntent(context: Context, form: SignInForm, name: String?): Intent = Intent(context, AutofillActivity::class.java).apply {
      putExtra(EXTRA_MODE, MODE_FILL)
      putExtra(EXTRA_NAME, name)
      putExtra(EXTRA_PACKAGE, form.packageName)
      putExtra(EXTRA_DOMAIN, form.webDomain)
      putExtra(EXTRA_USERNAME_ID, form.username)
      putExtra(EXTRA_PASSWORD_ID, form.password)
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
