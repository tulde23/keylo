package dev.keylo.autofill

import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.InlinePresentation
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
  /** A dataset shown in the suggestion list as `presentation`, and above the keyboard as `inline` (Android 11+). */
  fun builder(presentation: RemoteViews, inline: InlinePresentation? = null): Dataset.Builder =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      Dataset.Builder(Presentations.Builder().setMenuPresentation(presentation).apply { if (inline != null) setInlinePresentation(inline) }.build())
    } else {
      @Suppress("DEPRECATION")
      Dataset.Builder(presentation).apply { if (inline != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) setInlinePresentation(inline) }
    }

  /**
   * Fills `id` with `value`; a null value marks a field whose value comes after authentication.
   *
   * Every Keylo suggestion matches any filter text ([FieldRules.SHOW_ALWAYS]). Without a filter
   * Android matches the typed text against the value, and a locked suggestion has no value, so it
   * was hidden as soon as there was any text. Some browsers report another view's text (Chrome's
   * address bar) as the filter, which hid Keylo's suggestions right after they showed. A null filter
   * is worse: it means "hide once anything is typed".
   */
  fun set(builder: Dataset.Builder, id: AutofillId, value: AutofillValue?): Dataset.Builder =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      builder.setField(id, Field.Builder().apply { if (value != null) setValue(value) }.setFilter(FieldRules.SHOW_ALWAYS).build())
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      @Suppress("DEPRECATION")
      builder.setValue(id, value, FieldRules.SHOW_ALWAYS)
    } else {
      @Suppress("DEPRECATION")
      builder.setValue(id, value)
    }
}
