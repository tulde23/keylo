package dev.keylo.autofill

import android.app.assist.AssistStructure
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
) {
  val ids: Array<AutofillId> get() = listOfNotNull(username, password).toTypedArray()
  val isEmpty: Boolean get() = password == null && username == null
}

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

    fun visit(node: AssistStructure.ViewNode) {
      if (webDomain == null && !node.webDomain.isNullOrBlank()) webDomain = node.webDomain
      if (isTextField(node)) {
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

    val user = username ?: if (password != null) beforePassword else null
    return SignInForm(
      packageName = structure.activityComponent.packageName,
      webDomain = webDomain,
      username = user?.autofillId,
      password = password?.autofillId,
      usernameValue = user?.let(::text),
      passwordValue = password?.let(::text),
    )
  }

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
