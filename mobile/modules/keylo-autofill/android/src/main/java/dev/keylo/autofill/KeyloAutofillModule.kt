package dev.keylo.autofill

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

/**
 * The JS side of autofill: whether Keylo is the phone's autofill service (and the system screen to
 * choose it), and, in the fill screen, the request and the calls that finish it.
 */
class KeyloAutofillModule : Module() {
  private val manager: AutofillManager?
    get() = appContext.reactContext?.getSystemService(AutofillManager::class.java)

  private val screen: AutofillActivity?
    get() = appContext.currentActivity as? AutofillActivity

  override fun definition() = ModuleDefinition {
    Name("KeyloAutofill")

    /** Whether this phone has autofill at all (some makers turn it off). */
    Function("isSupported") { manager?.isAutofillSupported == true }

    /** Whether Keylo is the chosen autofill service. */
    Function("isEnabled") { manager?.hasEnabledAutofillServices() == true }

    /** Opens Android's screen to choose Keylo as the autofill service. False if the phone has none. */
    Function("openSettings") {
      val activity = appContext.currentActivity ?: return@Function false
      val pkg = activity.packageName
      for (intent in listOf(
        Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:$pkg")),
        Intent(Settings.ACTION_SETTINGS),
      )) {
        try {
          activity.startActivity(intent)
          return@Function true
        } catch (_: Exception) {
          // Not on this phone: try the next.
        }
      }
      false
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
      )
    }

    /** Fills the form with a login and closes the fill screen. */
    Function("fill") { title: String, username: String?, password: String? ->
      val s = screen ?: return@Function false
      s.runOnUiThread { s.fill(title, username, password) }
      true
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
}
