package dev.keylo.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillEventHistory
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/**
 * Keylo as the phone's autofill service. When a sign-in form is on screen, Android shows "Fill with
 * Keylo" under the field; tapping it opens Keylo's fill screen (AutofillActivity), which asks the
 * person to confirm it's them and pick a login. A payment form gets "Fill a card from Keylo" the same way. Nothing is read from the vault here: the vault is
 * locked until then. After a sign-in, Android may offer to save the login to Keylo.
 *
 * Who's asking: a web address counts only from a browser Keylo verified ([AppIdentity]); any other
 * app is matched by its package and signing certificate, whatever address it puts on screen.
 */
class KeyloAutofillService : AutofillService() {
  /** This request's chips above the keyboard, when the keyboard asks for them (Android 11+). */
  private var look: InlineLook? = null

  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    look = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) request.inlineSuggestionsRequest?.let { InlineLook(this, it) } else null
    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onSuccess(null)
      return
    }
    // Before Android 16 the last session's history is read here; from 16 it arrives in onSessionDestroyed.
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.BAKLAVA) {
      @Suppress("DEPRECATION")
      learnFrom(runCatching { fillEventHistory }.getOrNull())
    }
    val parsed = AutofillParser.parse(structure)
    // Not Keylo itself, and only a form with something to fill.
    if (parsed.isEmpty || parsed.packageName == packageName) {
      callback.onSuccess(null)
      return
    }
    val browser = AppIdentity.isTrustedBrowser(this, parsed.packageName)
    // An app's screen can claim any website: only a verified browser's counts.
    val form = if (browser) parsed else parsed.copy(webDomain = null)
    val cert = if (browser) null else AppIdentity.certOf(this, form.packageName)
    val response = FillResponse.Builder()
    // A payment form: one locked suggestion that opens Keylo's card list. Cards are app-only, so
    // their names never go in the index the suggestions are drawn from.
    if (form.hasCard) {
      val ids = form.card.map { it.id }
      response.addDataset(locked(ids, "Fill a card from Keylo", null, AutofillActivity.cardIntent(this, form)))
    }
    val profiles = addProfiles(form, response, browser || AutofillIndex.isConfirmedApp(this, form.packageName, cert))
    if (form.hasOtp) addCodes(form, response, cert)
    if (!form.hasLogin) {
      if (profiles == 0 && !form.hasCard && !form.hasOtp) callback.onSuccess(null) else callback.onSuccess(response.build())
      return
    }
    // The logins that fit, by name (from the index the app keeps; no passwords in it), then "Fill
    // with Keylo" to search or choose another. Every one is locked: tapping it opens the fill screen,
    // which asks it's the person, and answers with the login as a Dataset that Android fills at once.
    // (Locking the whole response instead would need a new FillResponse back, and another tap.)
    val matches = AutofillIndex.matches(this, form.webDomain, form.packageName, cert)
    // Titles that two logins share ("github" in two folders): those say which folder each is in.
    val shared = matches.groupingBy { it.login.title.lowercase() }.eachCount().filterValues { it > 1 }.keys
    for (m in matches) {
      // The login's name first, so two logins for one account can be told apart; the username under it.
      val user = m.login.username?.takeIf { it.isNotBlank() }
      val folder = m.login.name.substringBeforeLast('/', "").takeIf { it.isNotBlank() && m.login.title.lowercase() in shared }
      val title = if (folder != null) "${m.login.title} ($folder)" else m.login.title
      // A guess from the package name: any app can take one, so it says so.
      val sub = if (m.possible) listOfNotNull("Possible match", user).joinToString(" · ") else user
      response.addDataset(locked(form.ids.toList(), title, sub, AutofillActivity.fillIntent(this, form, m.login.name, cert)))
    }
    val other = if (matches.isEmpty()) "Fill with Keylo" else "Another login from Keylo"
    response.addDataset(locked(form.ids.toList(), other, "Search your logins", AutofillActivity.fillIntent(this, form, null, cert)))
    if (form.password != null) {
      val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (form.username != null) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
      response.setSaveInfo(SaveInfo.Builder(type, form.ids).build())
    }
    callback.onSuccess(response.build())
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure
    val parsed = structure?.let(AutofillParser::parse)
    if (parsed?.passwordValue == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
      // Android 8 can't open a screen from here, and saving needs Keylo unlocked.
      callback.onSuccess()
      return
    }
    val browser = AppIdentity.isTrustedBrowser(this, parsed.packageName)
    val form = if (browser) parsed else parsed.copy(webDomain = null)
    val intent = AutofillActivity.saveIntent(this, form, if (browser) null else AppIdentity.certOf(this, form.packageName))
    val sender = PendingIntent.getActivity(this, codes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE).intentSender
    callback.onSuccess(sender)
  }

  /**
   * The Web profiles, for a contact or address form. Their fields are plain text, so in a verified
   * browser, or an app the person filled from Keylo before (`trusted`), they fill at once, with no
   * unlock. A form filled with a profile before offers just that one, mapped the same way
   * (FormMemory). Any other app gets one locked "Fill a profile from Keylo": a stranger app can't
   * read your name, email and address out of the suggestions. Returns how many were added.
   */
  private fun addProfiles(form: SignInForm, response: FillResponse.Builder, trusted: Boolean): Int {
    if (form.profile.isEmpty()) return 0
    val all = AutofillIndex.profiles(this)
    if (all.isEmpty()) return 0
    if (!trusted) {
      response.addDataset(locked(form.profile.map { it.id }, "Fill a profile from Keylo", null, AutofillActivity.profileIntent(this, form)))
      return 1
    }
    val formKey = FormMemory.formKey(form)
    val remembered = FormMemory.recall(this, formKey)
    val chosen = all.filter { it.name.equals(remembered?.profile, ignoreCase = true) }.ifEmpty { all.take(5) }
    // Which profile field each form field gets: as remembered, or as the parser read it.
    val kinds = form.profile.associate { f ->
      val key = FormMemory.fieldKey(f)
      key to (remembered?.fields?.get(key)?.let { runCatching { ProfileKind.valueOf(it) }.getOrNull() } ?: f.kind)
    }
    var added = 0
    for (p in chosen) {
      val name = p.values["full_name"]?.takeIf { it.isNotBlank() && it != p.title }
      val dataset = Datasets.builder(presentation(this, p.title, name), look?.next(p.title, name)).setId("profile:${p.name}")
      var any = false
      for (f in form.profile) {
        val value = valueOf(p, kinds.getValue(FormMemory.fieldKey(f))) ?: continue
        Datasets.set(dataset, f.id, AutofillValue.forText(value))
        any = true
      }
      if (any) {
        response.addDataset(dataset.build())
        added++
      }
    }
    if (added > 0) {
      response.setClientState(Bundle().apply {
        putString(STATE_FORM, formKey)
        putString(STATE_FIELDS, JSONObject(kinds.mapValues { it.value.name }).toString())
      })
    }
    return added
  }

  /**
   * A one-time code field: the site's logins that have a code, by name, then "One-time code from
   * Keylo" to choose another. Each is locked: the code is made only after the person picks one and
   * confirms it's them in the fill screen, never put in a suggestion.
   */
  private fun addCodes(form: SignInForm, response: FillResponse.Builder, cert: String?) {
    val otp = form.otp ?: return
    val withCodes = AutofillIndex.matches(this, form.webDomain, form.packageName, cert, limit = 6).filter { it.login.hasCode && !it.possible }.take(3)
    for (m in withCodes) {
      response.addDataset(locked(listOf(otp), "Code for ${m.login.title}", null, AutofillActivity.codeIntent(this, form, m.login.name, cert)))
    }
    response.addDataset(locked(listOf(otp), if (withCodes.isEmpty()) "One-time code from Keylo" else "Another code from Keylo", null, AutofillActivity.codeIntent(this, form, null, cert)))
  }

  /** Android 16+: the finished session's history, in place of the deprecated fillEventHistory. */
  override fun onSessionDestroyed(history: FillEventHistory?) {
    learnFrom(history)
  }

  /** Remembers the profile the person picked on the last form we answered (Android's fill history). */
  private fun learnFrom(history: FillEventHistory?) {
    if (history == null) return
    for (event in history.events.orEmpty()) {
      if (event.type != FillEventHistory.Event.TYPE_DATASET_SELECTED) continue
      val id = event.datasetId ?: continue
      if (!id.startsWith("profile:")) continue
      @Suppress("DEPRECATION")
      val state = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) event.clientState else history.clientState) ?: continue
      val formKey = state.getString(STATE_FORM) ?: continue
      val fields = runCatching { JSONObject(state.getString(STATE_FIELDS) ?: "{}") }.getOrNull() ?: continue
      FormMemory.remember(this, formKey, RememberedForm(id.removePrefix("profile:"), fields.keys().asSequence().associateWith { fields.optString(it) }))
    }
  }

  /** A suggestion covering these fields, whose values come from the fill screen. */
  private fun locked(ids: List<android.view.autofill.AutofillId>, title: String, sub: String?, intent: Intent): Dataset {
    val sender = PendingIntent.getActivity(this, codes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender
    val dataset = Datasets.builder(presentation(this, title, sub), look?.next(title, sub))
    for (id in ids) Datasets.set(dataset, id, null)
    dataset.setAuthentication(sender)
    return dataset.build()
  }

  companion object {
    private val codes = AtomicInteger(0x4b00)
    private const val STATE_FORM = "dev.keylo.autofill.form"
    private const val STATE_FIELDS = "dev.keylo.autofill.fields"

    /** What a profile puts in a field of this kind; null when it has nothing for it. */
    fun valueOf(p: IndexedProfile, kind: ProfileKind): String? {
      val v = p.values
      val words = v["full_name"]?.trim()?.split(Regex("\\s+")).orEmpty()
      return when (kind) {
        ProfileKind.Name -> v["full_name"]
        ProfileKind.Given -> words.firstOrNull()
        ProfileKind.Family -> words.takeIf { it.size > 1 }?.last()
        ProfileKind.Email -> v["email"]
        ProfileKind.Phone -> v["phone"]
        ProfileKind.Company -> v["company"]
        ProfileKind.Street -> listOfNotNull(v["address_line1"], v["address_line2"]).joinToString(", ").ifEmpty { null }
        ProfileKind.Line1 -> v["address_line1"]
        ProfileKind.Line2 -> v["address_line2"]
        ProfileKind.City -> v["city"]
        ProfileKind.Region -> v["region"]
        ProfileKind.Postal -> v["postal_code"]
        ProfileKind.Country -> v["country"]
      }?.takeIf { it.isNotBlank() }
    }

    /** A row in Android's suggestion list: a title, and a smaller second line when there's one. */
    fun presentation(service: android.content.Context, text: String, sub: String? = null): RemoteViews =
      RemoteViews(service.packageName, R.layout.keylo_autofill_item).apply {
        setTextViewText(R.id.keylo_autofill_text, text)
        if (!sub.isNullOrBlank()) {
          setTextViewText(R.id.keylo_autofill_sub, sub)
          setViewVisibility(R.id.keylo_autofill_sub, android.view.View.VISIBLE)
        }
        setImageViewResource(R.id.keylo_autofill_icon, service.applicationInfo.icon)
      }
  }
}
