package dev.keylo.autofill

import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews

/**
 * Builds autofill datasets with the API each Android version expects: from Android 13 (API 33) a
 * dataset's look is a [Presentations] and each field a [Field]; before that, the RemoteViews
 * constructor and setValue, which Android 13 deprecated. Everything that builds a dataset goes
 * through here, so the old calls (and their warnings) live in one place.
 */
internal object Datasets {
  /** A dataset shown in the suggestion list as `presentation`. */
  fun builder(presentation: RemoteViews): Dataset.Builder =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      Dataset.Builder(Presentations.Builder().setMenuPresentation(presentation).build())
    } else {
      @Suppress("DEPRECATION")
      Dataset.Builder(presentation)
    }

  /** Fills `id` with `value`; a null value marks a field whose value comes after authentication. */
  fun set(builder: Dataset.Builder, id: AutofillId, value: AutofillValue?): Dataset.Builder =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      builder.setField(id, Field.Builder().apply { if (value != null) setValue(value) }.build())
    } else {
      @Suppress("DEPRECATION")
      builder.setValue(id, value)
    }
}
