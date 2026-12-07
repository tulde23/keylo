package dev.keylo.autofill

import android.view.autofill.AutofillValue

/**
 * Each card value in the shape its field takes. The expiry comes as "MM" and "YYYY" (keylo-ffi's
 * autofill_card) and is written to suit the field: "MM/YY", "MMYY" or "MM/YYYY" by how long it may
 * be, a two- or four-digit year, or the matching option of a drop-down ("04", "April", "2029", "29").
 */
object CardFill {
  private val monthNames = listOf("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")

  fun value(f: CardField, number: String, name: String?, month: String?, year: String?, code: String?): AutofillValue? {
    val text: String? = when (f.kind) {
      CardKind.Number -> number
      CardKind.Name -> name
      CardKind.Code -> code
      CardKind.Expiry -> if (month == null || year == null) null else when (f.maxLength) {
        4 -> month + year.takeLast(2)
        6 -> month + year
        7 -> "$month/$year"
        else -> "$month/${year.takeLast(2)}"
      }
      CardKind.ExpMonth -> month?.let { m -> f.options?.let { return option(it) { o -> monthMatches(o, m.toInt()) } } ?: m }
      CardKind.ExpYear -> year?.let { y -> f.options?.let { return option(it) { o -> yearMatches(o, y) } } ?: if (f.maxLength in 1..2) y.takeLast(2) else y }
    }
    return text?.takeIf { it.isNotEmpty() }?.let { AutofillValue.forText(it) }
  }

  /** A drop-down's matching option, by position; null when none matches. */
  private fun option(options: List<String>, matches: (String) -> Boolean): AutofillValue? =
    options.indexOfFirst(matches).takeIf { it >= 0 }?.let { AutofillValue.forList(it) }

  fun monthMatches(option: String, month: Int): Boolean {
    val o = option.trim().lowercase()
    val digits = o.takeWhile { it.isDigit() }
    if (digits.isNotEmpty()) return digits.toIntOrNull() == month
    return monthNames.getOrNull(month - 1)?.let { o.startsWith(it) } == true
  }

  fun yearMatches(option: String, year: String): Boolean {
    val digits = option.trim().filter { it.isDigit() }
    return digits.isNotEmpty() && (digits == year || digits == year.takeLast(2))
  }
}
