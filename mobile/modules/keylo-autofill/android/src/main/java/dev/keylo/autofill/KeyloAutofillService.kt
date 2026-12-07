package dev.keylo.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import java.util.concurrent.atomic.AtomicInteger

/**
 * Keylo as the phone's autofill service. When a sign-in form is on screen, Android shows "Fill with
 * Keylo" under the field; tapping it opens Keylo's fill screen (AutofillActivity), which asks the
 * person to confirm it's them and pick a login. Nothing is read from the vault here: the vault is
 * locked until then. After a sign-in, Android may offer to save the login to Keylo.
 */
class KeyloAutofillService : AutofillService() {
  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onSuccess(null)
      return
    }
    val form = AutofillParser.parse(structure)
    // Not Keylo itself, and only a form with something to fill.
    if (form.isEmpty || form.packageName == packageName) {
      callback.onSuccess(null)
      return
    }
    val response = FillResponse.Builder()
    // The logins that fit, by name (from the index the app keeps; no passwords in it), then "Fill
    // with Keylo" to search or choose another. Every one is locked: tapping it opens the fill screen,
    // which asks it's the person, and answers with the login as a Dataset that Android fills at once.
    // (Locking the whole response instead would need a new FillResponse back, and another tap.)
    val matches = AutofillIndex.matches(this, form.webDomain, form.packageName)
    for (login in matches) {
      val label = listOfNotNull(login.title, login.username).joinToString(" · ")
      response.addDataset(locked(form, presentation(this, label), AutofillActivity.fillIntent(this, form, login.name)))
    }
    val other = if (matches.isEmpty()) "Fill with Keylo" else "Another login from Keylo"
    response.addDataset(locked(form, presentation(this, other), AutofillActivity.fillIntent(this, form, null)))
    if (form.password != null) {
      val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (form.username != null) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
      response.setSaveInfo(SaveInfo.Builder(type, form.ids).build())
    }
    callback.onSuccess(response.build())
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure
    val form = structure?.let(AutofillParser::parse)
    if (form?.passwordValue == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
      // Android 8 can't open a screen from here, and saving needs Keylo unlocked.
      callback.onSuccess()
      return
    }
    val intent = AutofillActivity.saveIntent(this, form)
    val sender = PendingIntent.getActivity(this, codes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE).intentSender
    callback.onSuccess(sender)
  }

  /** A suggestion covering the form's fields whose values come from the fill screen. */
  private fun locked(form: SignInForm, presentation: RemoteViews, intent: Intent): Dataset {
    val sender = PendingIntent.getActivity(this, codes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender
    val dataset = Dataset.Builder(presentation)
    for (id in form.ids) dataset.setValue(id, null)
    dataset.setAuthentication(sender)
    return dataset.build()
  }

  companion object {
    private val codes = AtomicInteger(0x4b00)

    /** A row in Android's suggestion list. */
    fun presentation(service: android.content.Context, text: String): RemoteViews =
      RemoteViews(service.packageName, R.layout.keylo_autofill_item).apply {
        setTextViewText(R.id.keylo_autofill_text, text)
        setImageViewResource(R.id.keylo_autofill_icon, service.applicationInfo.icon)
      }
  }
}
