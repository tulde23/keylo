package dev.keylo.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/** The sign-in fields on a screen, and who's asking: the app's package and, in a browser, the site. */
data class SignInForm(
  val packageName: String,
  val webDomain: String?,
  val username: AutofillId?,
  val password: AutofillId?,
  /** What the person typed, when Android asks to save. */
  val usernameValue: String? = null,
  val passwordValue: String? = null,
  /** Contact and address fields a Web profile can fill (none on a plain sign-in form). */
  val profile: List<ProfileField> = emptyList(),
  /** The form's shape: each text field's attributes, in order (hashed before it's ever stored). */
  val shape: List<String> = emptyList(),
  /** A payment form's card fields (none unless there's a card number field). */
  val card: List<CardField> = emptyList(),
  /** A field for a one-time code (a sign-in's second step). */
  val otp: AutofillId? = null,
  /** The page's scheme ("http", "https"), as the browser reported it (Android 9+); null when unknown. */
  val webScheme: String? = null,
) {
  val ids: Array<AutofillId> get() = listOfNotNull(username, password).toTypedArray()
  val isEmpty: Boolean get() = password == null && username == null && profile.isEmpty() && card.isEmpty() && otp == null
  val hasLogin: Boolean get() = password != null || username != null
  val hasCard: Boolean get() = card.isNotEmpty()
  val hasOtp: Boolean get() = otp != null
}

/** What a payment form field holds. */
enum class CardKind { Number, Name, Expiry, ExpMonth, ExpYear, Code }

/**
 * A card field: its kind, the most characters it takes (0: no limit), and for a drop-down (a web
 * page's select), its options, so the expiry month or year can be picked by position.
 */
data class CardField(val id: AutofillId, val kind: CardKind, val maxLength: Int, val options: List<String>?)

/** What a contact or address field holds. */
enum class ProfileKind { Name, Given, Family, Email, Phone, Company, Street, Line1, Line2, City, Region, Postal, Country }

/** A field a Web profile can fill: its kind, and `key`, its attributes (to remember how a form maps). */
data class ProfileField(val id: AutofillId, val kind: ProfileKind, val key: String)

/**
 * Finds a username and a password field in a screen's view tree: by the autofill hints the app gave,
 * then the input type, then a web page's HTML attributes, then the field's id and hint text. A
 * username with nothing to go on is the text field just before the password.
 */
object AutofillParser {
  private val userWords = listOf("user", "email", "e-mail", "login", "account", "phone", "identifier")
  private val passWords = listOf("password", "passwd", "passcode", "pwd")

  fun parse(structure: AssistStructure): SignInForm {
    var username: AssistStructure.ViewNode? = null
    var password: AssistStructure.ViewNode? = null
    var lastText: AssistStructure.ViewNode? = null
    var beforePassword: AssistStructure.ViewNode? = null
    var webDomain: String? = null
    var webScheme: String? = null
    var otp: AssistStructure.ViewNode? = null
    val candidates = mutableListOf<Pair<AssistStructure.ViewNode, Pair<ProfileKind, Boolean>>>()
    val shape = mutableListOf<String>()
    val card = mutableListOf<CardField>()

    fun visit(node: AssistStructure.ViewNode) {
      if (webDomain == null && !node.webDomain.isNullOrBlank()) {
        webDomain = node.webDomain
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) webScheme = node.webScheme
      }
      // A card field first: a security code is often a password-style field, but it's not a login.
      val cardKind = if (isTextField(node) || isListField(node)) cardKind(node) else null
      if (cardKind != null) {
        if (card.none { it.kind == cardKind }) {
          val options = if (isListField(node)) node.autofillOptions?.map { it.toString() } else null
          card += CardField(node.autofillId!!, cardKind, node.maxTextLength.coerceAtLeast(0), options)
        }
      } else if (isTextField(node) && isOneTimeCode(node)) {
        // A code field is never the username or a profile's field.
        if (otp == null) otp = node
      } else if (isTextField(node)) {
        shape += describe(node)
        if (kind(node) != Kind.Password) profileKind(node)?.let { candidates += node to it }
        when (kind(node)) {
          Kind.Password -> if (password == null) {
            password = node
            beforePassword = lastText
          }
          Kind.Username -> if (username == null) username = node
          Kind.Other -> {}
        }
        if (kind(node) != Kind.Password) lastText = node
      }
      for (i in 0 until node.childCount) visit(node.getChildAt(i))
    }
    for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode)

    // A contact or address form: two or more such fields, or one the page names outright (by an
    // autofill hint or an HTML autocomplete value). Its email field is then the profile's, not a login.
    var user = username ?: if (password != null) beforePassword else null
    var profiled = candidates.filter { it.first !== user }
    val isProfileForm = password == null && candidates.size >= 2
    if (isProfileForm) {
      profiled = candidates
      user = null
    }
    val profile = if (profiled.size >= 2 || profiled.any { it.second.second }) {
      profiled.map { (node, k) -> ProfileField(node.autofillId!!, k.first, describe(node)) }
    } else emptyList()
    return SignInForm(
      packageName = structure.activityComponent.packageName,
      webDomain = webDomain,
      username = user?.autofillId,
      password = password?.autofillId,
      usernameValue = user?.let(::text),
      passwordValue = password?.let(::text),
      profile = profile,
      shape = shape,
      // Only a form with a card number is a payment form.
      card = if (card.any { it.kind == CardKind.Number }) card else emptyList(),
      otp = otp?.autofillId,
      webScheme = webScheme,
    )
  }

  /** Whether a field takes a one-time code ([FieldRules.isOneTimeCode]). */
  private fun isOneTimeCode(node: AssistStructure.ViewNode): Boolean {
    val html = node.htmlInfo?.takeIf { it.tag.equals("input", ignoreCase = true) }
      ?.attributes?.associate { (it.first ?: "").lowercase() to (it.second ?: "") }
    return FieldRules.isOneTimeCode(node.autofillHints?.toList().orEmpty(), html, listOfNotNull(node.idEntry, node.hint?.toString()), node.maxTextLength)
  }

  /** The card field a node holds, by hint, then autocomplete, then its name, id and label. */
  private fun cardKind(node: AssistStructure.ViewNode): CardKind? {
    node.autofillHints?.map { it.lowercase() }?.forEach { hint ->
      when (hint) {
        "creditcardnumber" -> return CardKind.Number
        "creditcardsecuritycode" -> return CardKind.Code
        "creditcardexpirationdate" -> return CardKind.Expiry
        "creditcardexpirationmonth" -> return CardKind.ExpMonth
        "creditcardexpirationyear" -> return CardKind.ExpYear
      }
    }
    val html = node.htmlInfo?.attributes?.associate { (it.first ?: "").lowercase() to (it.second ?: "").lowercase() }
    if (html != null) {
      if (html["type"] in setOf("hidden", "submit", "button", "checkbox", "radio", "search")) return null
      when (html["autocomplete"].orEmpty().trim().split(' ').lastOrNull()) {
        "cc-number" -> return CardKind.Number
        "cc-name" -> return CardKind.Name
        "cc-exp" -> return CardKind.Expiry
        "cc-exp-month" -> return CardKind.ExpMonth
        "cc-exp-year" -> return CardKind.ExpYear
        "cc-csc" -> return CardKind.Code
      }
    }
    val words = listOfNotNull(html?.get("name"), html?.get("id"), html?.get("placeholder"), html?.get("label"), html?.get("aria-label"), node.idEntry, node.hint?.toString())
      .joinToString(" ").lowercase()
    if (words.isBlank()) return null
    val compact = words.replace(Regex("[^a-z0-9/]+"), "")
    val tokens = words.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }.toSet()
    fun has(vararg w: String) = w.any { compact.contains(it) }
    val expiry = has("expir", "expdate", "validthru", "validuntil") || "exp" in tokens || tokens.any { it.startsWith("exp") && it.length <= 6 }
    return when {
      has("cvv", "cvc", "csc", "cvn", "securitycode", "cardverification", "cardcode") -> CardKind.Code
      has("cardnumber", "ccnumber", "cardnum", "creditcard", "debitcard") && !has("holder", "name") -> CardKind.Number
      has("cardholder", "nameoncard", "ccname", "cardname") -> CardKind.Name
      expiry && (has("month") || "mm" in tokens) && !has("yy") -> CardKind.ExpMonth
      expiry && (has("year") || "yy" in tokens || "yyyy" in tokens) && !has("mm") -> CardKind.ExpYear
      expiry || has("mm/yy", "mmyy") -> CardKind.Expiry
      else -> null
    }
  }

  private fun isListField(node: AssistStructure.ViewNode): Boolean =
    node.autofillId != null && node.autofillType == View.AUTOFILL_TYPE_LIST && node.visibility == View.VISIBLE

  /** A field's attributes as one line: what makes a form recognizable the next time. */
  private fun describe(node: AssistStructure.ViewNode): String {
    val html = node.htmlInfo?.attributes?.associate { (it.first ?: "").lowercase() to (it.second ?: "") }.orEmpty()
    return listOf(
      node.idEntry.orEmpty(), node.autofillHints?.joinToString(",").orEmpty(), node.inputType.toString(),
      html["name"].orEmpty(), html["id"].orEmpty(), html["type"].orEmpty(), html["autocomplete"].orEmpty(),
    ).joinToString("|")
  }

  /** The profile field a node holds, and whether the app or page said so outright. */
  private fun profileKind(node: AssistStructure.ViewNode): Pair<ProfileKind, Boolean>? {
    // 1. Hints the app set (Android's, and androidx's HintConstants).
    node.autofillHints?.map { it.lowercase() }?.forEach { hint ->
      hintKinds[hint]?.let { return it to true }
    }
    val html = node.htmlInfo?.takeIf { it.tag.equals("input", ignoreCase = true) || it.tag.equals("textarea", ignoreCase = true) }
      ?.attributes?.associate { (it.first ?: "").lowercase() to (it.second ?: "").lowercase() }
    if (html != null) {
      if (html["type"] in setOf("hidden", "submit", "button", "checkbox", "radio", "search", "password")) return null
      // 2. The page's autocomplete value: its last word ("shipping address-line1" is a line 1).
      val auto = html["autocomplete"].orEmpty().trim().split(' ').lastOrNull().orEmpty()
      autocompleteKinds[auto]?.let { return it to true }
      if (auto.contains("password") || auto == "username" || auto.startsWith("cc-") || auto == "one-time-code") return null
      when (html["type"]) {
        "email" -> return ProfileKind.Email to false
        "tel" -> return ProfileKind.Phone to false
      }
    }
    // 3. The input type.
    val type = node.inputType
    if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_PHONE) return ProfileKind.Phone to false
    if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
      when (type and InputType.TYPE_MASK_VARIATION) {
        InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return ProfileKind.Email to false
        InputType.TYPE_TEXT_VARIATION_PERSON_NAME -> return ProfileKind.Name to false
        InputType.TYPE_TEXT_VARIATION_POSTAL_ADDRESS -> return ProfileKind.Street to false
      }
    }
    // 4. Its name, id, placeholder and label.
    val words = listOfNotNull(html?.get("name"), html?.get("id"), html?.get("placeholder"), html?.get("label"), html?.get("aria-label"), node.idEntry, node.hint)
      .joinToString(" ").lowercase()
    return wordKind(words)?.let { it to false }
  }

  private fun wordKind(words: String): ProfileKind? {
    if (words.isBlank() || words.contains("user") || words.contains("search") || words.contains("coupon") || words.contains("card")) return null
    val tokens = words.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }.toSet()
    fun has(vararg w: String) = w.any { words.contains(it) }
    fun token(vararg w: String) = w.any { it in tokens }
    return when {
      has("company", "organization", "organisation", "business") -> ProfileKind.Company
      has("email", "e-mail") -> ProfileKind.Email
      has("phone", "mobile") || token("tel", "telephone", "cell") -> ProfileKind.Phone
      has("address2", "address_2", "address-2", "addressline2", "address_line2", "line2", "line_2", "suite") || token("apt", "apartment", "unit") -> ProfileKind.Line2
      has("address", "street", "addr") -> ProfileKind.Line1
      has("city", "town", "locality", "suburb") -> ProfileKind.City
      has("state", "province", "region", "county") -> ProfileKind.Region
      has("zip", "postal", "postcode") -> ProfileKind.Postal
      has("country") -> ProfileKind.Country
      has("firstname", "first_name", "first-name", "fname", "given") || token("first") -> ProfileKind.Given
      has("lastname", "last_name", "last-name", "lname", "surname", "family") || token("last") -> ProfileKind.Family
      has("fullname", "full_name", "full-name") || token("name") -> ProfileKind.Name
      else -> null
    }
  }

  private val hintKinds = mapOf(
    "name" to ProfileKind.Name, "personname" to ProfileKind.Name,
    "persongivenname" to ProfileKind.Given, "personfamilyname" to ProfileKind.Family,
    "emailaddress" to ProfileKind.Email,
    "phone" to ProfileKind.Phone, "phonenumber" to ProfileKind.Phone, "phonenational" to ProfileKind.Phone,
    "postaladdress" to ProfileKind.Street, "postaladdressstreetaddress" to ProfileKind.Street,
    "postaladdressextendedaddress" to ProfileKind.Line2, "postaladdressaptnumber" to ProfileKind.Line2,
    "postaladdresslocality" to ProfileKind.City, "postaladdressregion" to ProfileKind.Region,
    "postalcode" to ProfileKind.Postal, "postaladdresscountry" to ProfileKind.Country,
  )

  private val autocompleteKinds = mapOf(
    "name" to ProfileKind.Name, "given-name" to ProfileKind.Given, "family-name" to ProfileKind.Family,
    "email" to ProfileKind.Email, "tel" to ProfileKind.Phone, "tel-national" to ProfileKind.Phone,
    "organization" to ProfileKind.Company,
    "street-address" to ProfileKind.Street, "address-line1" to ProfileKind.Line1, "address-line2" to ProfileKind.Line2,
    "address-level2" to ProfileKind.City, "address-level1" to ProfileKind.Region,
    "postal-code" to ProfileKind.Postal, "country" to ProfileKind.Country, "country-name" to ProfileKind.Country,
  )

  private enum class Kind { Username, Password, Other }

  private fun isTextField(node: AssistStructure.ViewNode): Boolean =
    node.autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE &&
      node.importantForAutofill != View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS

  private fun text(node: AssistStructure.ViewNode): String? =
    node.autofillValue?.takeIf { it.isText }?.textValue?.toString()?.takeIf { it.isNotEmpty() }

  private fun kind(node: AssistStructure.ViewNode): Kind {
    // 1. Hints the app set.
    node.autofillHints?.map { it.lowercase() }?.let { hints ->
      if (hints.any { it.contains("password") }) return Kind.Password
      if (hints.any { it == View.AUTOFILL_HINT_USERNAME.lowercase() || it == View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase() || it.contains("username") || it.contains("email") }) return Kind.Username
    }
    // 2. The input type.
    val type = node.inputType
    if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
      val variation = type and InputType.TYPE_MASK_VARIATION
      if (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) return Kind.Password
      if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return Kind.Username
    }
    if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_NUMBER && type and InputType.TYPE_MASK_VARIATION == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Kind.Password
    // 3. A web page's input element.
    node.htmlInfo?.takeIf { it.tag.equals("input", ignoreCase = true) }?.attributes?.let { attrs ->
      val map = attrs.associate { (it.first ?: "").lowercase() to (it.second ?: "").lowercase() }
      when (map["type"]) {
        "password" -> return Kind.Password
        "email" -> return Kind.Username
        "hidden", "submit", "button", "checkbox", "radio", "search" -> return Kind.Other
      }
      val auto = map["autocomplete"].orEmpty()
      if (auto.contains("password")) return Kind.Password
      if (auto.contains("username") || auto.contains("email")) return Kind.Username
      val words = listOfNotNull(map["name"], map["id"]).joinToString(" ")
      if (passWords.any { words.contains(it) }) return Kind.Password
      if (userWords.any { words.contains(it) }) return Kind.Username
    }
    // 4. The field's resource id and hint.
    val words = listOfNotNull(node.idEntry, node.hint).joinToString(" ").lowercase()
    if (words.isNotEmpty()) {
      if (passWords.any { words.contains(it) }) return Kind.Password
      if (userWords.any { words.contains(it) }) return Kind.Username
    }
    return Kind.Other
  }
}
