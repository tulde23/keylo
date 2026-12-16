package dev.keylo.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BlendMode
import android.graphics.Canvas
import android.graphics.drawable.Icon
import android.service.autofill.InlinePresentation
import android.view.inputmethod.InlineSuggestionsRequest
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi

/**
 * Keylo's suggestions as chips above the keyboard (Android 11+), when the keyboard asks for them,
 * as Chrome's and Google's own do: a title (the username, or what the suggestion does), a smaller
 * second line, and Keylo's icon. One per suggestion, in order, up to the keyboard's limit; the
 * keyboard draws them in its own style. A suggestion past the limit stays in the dropdown list only.
 */
@RequiresApi(30)
internal class InlineLook(private val context: Context, request: InlineSuggestionsRequest) {
  private val specs = request.inlinePresentationSpecs
  private val max = request.maxSuggestionCount
  private var used = 0

  /** What a long press on a chip opens: Keylo itself. */
  private val attribution: PendingIntent = PendingIntent.getActivity(
    context,
    0x4c00,
    context.packageManager.getLaunchIntentForPackage(context.packageName) ?: Intent(),
    PendingIntent.FLAG_IMMUTABLE,
  )

  /**
   * Keylo's own icon in its colors. The launcher icon is adaptive, which a keyboard may not draw,
   * and keyboards tint start icons to their text color by default: a bitmap with the tint turned
   * off shows the real logo.
   */
  private val icon: Icon by lazy {
    val size = (32 * context.resources.displayMetrics.density).toInt().coerceAtLeast(48)
    val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
    context.packageManager.getApplicationIcon(context.applicationInfo).apply {
      setBounds(0, 0, size, size)
      draw(Canvas(bitmap))
    }
    Icon.createWithBitmap(bitmap).setTintBlendMode(BlendMode.DST)
  }

  fun next(title: String, subtitle: String?): InlinePresentation? {
    if (specs.isEmpty() || used >= max) return null
    val spec = specs[minOf(used, specs.size - 1)]
    if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
    used++
    val content = InlineSuggestionUi.newContentBuilder(attribution)
      .setTitle(title)
      .apply { if (!subtitle.isNullOrBlank()) setSubtitle(subtitle) }
      .setStartIcon(icon)
      .setContentDescription(listOfNotNull(title, subtitle).joinToString(", "))
      .build()
    return InlinePresentation(content.slice, spec, false)
  }
}
