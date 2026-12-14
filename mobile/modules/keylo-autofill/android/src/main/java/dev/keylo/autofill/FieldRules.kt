package dev.keylo.autofill

/**
 * Rules for reading a form that need nothing from Android, so they're unit tested on their own
 * (src/test): which field takes a one-time code, and the address a login saved from a page gets.
 */
object FieldRules {
  /**
   * The filter every Keylo suggestion carries: it matches any text, so typing (or a browser
   * reporting another view's text, such as its address bar) never hides Keylo's suggestions.
   */
  val SHOW_ALWAYS: java.util.regex.Pattern = java.util.regex.Pattern.compile("(?s).*")

  /** Autofill hints that mean a one-time code (Android's and androidx's HintConstants, lowercase). */
  private val otpHints = setOf("smsotpcode", "otp", "2faappotpcode", "emailotpcode", "onetimecode", "one-time-code")

  /**
   * Whether a text field takes a one-time code: an autofill hint for one (androidx's "smsOTPCode",
   * its per-digit "smsOTPCode1"…, "2faAppOTPCode"), a web page's autocomplete="one-time-code", or,
   * by its name, id, placeholder or label ("otp", "totp", "one-time", "mfa code", "verification
   * code"…), only when it takes 6 to 8 characters: a code, not a word.
   *
   * `hints`: the field's autofill hints. `html`: a web page input's attributes, names lowercase.
   * `words`: its resource id and hint text. `maxLength`: the most characters it takes (0: no limit).
   */
  fun isOneTimeCode(hints: List<String>, html: Map<String, String>?, words: List<String>, maxLength: Int): Boolean {
    for (h in hints.map { it.trim().lowercase() }) {
      if (h in otpHints || h.startsWith("smsotpcode")) return true
    }
    if (html != null) {
      val type = html["type"].orEmpty().lowercase()
      if (type in setOf("hidden", "submit", "button", "checkbox", "radio", "search", "email", "password")) return false
      val auto = html["autocomplete"].orEmpty().trim().lowercase().split(' ').lastOrNull().orEmpty()
      if (auto == "one-time-code") return true
      // The page said what it is, and it isn't a code.
      if (auto.isNotEmpty() && auto != "on" && auto != "off") return false
    }
    val htmlMax = html?.get("maxlength")?.trim()?.toIntOrNull() ?: 0
    val max = if (htmlMax > 0) htmlMax else maxLength
    if (max !in 6..8) return false
    val text = (listOfNotNull(html?.get("name"), html?.get("id"), html?.get("placeholder"), html?.get("label"), html?.get("aria-label")) + words)
      .joinToString(" ")
      // camelCase apart: "otpCode" reads as "otp code".
      .replace(Regex("([a-z0-9])([A-Z])"), "$1 $2")
      .lowercase()
    if (text.isBlank()) return false
    val tokens = text.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
    val compact = tokens.joinToString("")
    // Never a card's security code, a postal code or a coupon.
    if (listOf("cvv", "cvc", "csc", "card", "zip", "postal", "coupon", "promo", "captcha").any { compact.contains(it) }) return false
    if (tokens.any { it == "otp" || it == "totp" || it == "hotp" || it == "2fa" || it == "mfa" || it == "tfa" }) return true
    return listOf("onetime", "verificationcode", "verifycode", "authcode", "authenticationcode", "twofactor", "securitycode", "smscode", "logincode")
      .any { compact.contains(it) }
  }

  /**
   * What the page's address is saved as: "http://" and the host for a page Android says is http
   * (a router, a device on your own network, a site under development); just the host otherwise,
   * which Keylo saves as https. Android's autofill gives a page's scheme and host, never its port.
   */
  fun pageAddress(scheme: String?, domain: String?): String? {
    val d = domain?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    return if (scheme.equals("http", ignoreCase = true)) "http://$d" else d
  }
}
