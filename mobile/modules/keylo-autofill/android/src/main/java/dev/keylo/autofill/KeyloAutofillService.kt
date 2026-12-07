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
    val intent = AutofillActivity.fillIntent(this, form)
    val sender = PendingIntent.getActivity(this, codes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender
    // One locked suggestion, "Fill with Keylo", covering the form's fields: the fill screen answers it
    // with the chosen login as a Dataset, which Android fills at once. (Locking the whole response
    // instead would need a new FillResponse back, and another tap.)
    val locked = Dataset.Builder(presentation(this, "Fill with Keylo"))
    for (id in form.ids) locked.setValue(id, null)
    locked.setAuthentication(sender)
    val response = FillResponse.Builder().addDataset(locked.build())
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
