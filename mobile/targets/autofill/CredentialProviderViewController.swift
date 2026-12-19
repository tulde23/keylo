import AuthenticationServices
import LocalAuthentication
import UIKit

/// The hardware key as keylo-ffi's PlatformKeys (the generated Swift bindings in generated/).
final class ExtensionKeys: PlatformKeys, @unchecked Sendable {
  let key: KeyloHardwareKey
  init(_ key: KeyloHardwareKey) { self.key = key }

  func kind() -> String { key.kind }

  func wrap(plain: Data) throws -> Data {
    do { return try key.wrap(plain) } catch let e as KeyloKeyError { throw ExtensionKeys.ffi(e) }
  }

  func unwrap(wrapped: Data) throws -> Data {
    do { return try key.unwrap(wrapped) } catch let e as KeyloKeyError { throw ExtensionKeys.ffi(e) }
  }

  static func ffi(_ e: KeyloKeyError) -> KeyError {
    switch e {
    case .canceled: return .Canceled
    case .unavailable(let message): return .Unavailable(message: message)
    case .failed(let message): return .Failed(message: message)
    }
  }
}

/// A passkey sign-up iOS asked for (iOS 17 and later): the request's parts, kept until Face ID.
struct PasskeyMake {
  let rp: String
  let user: String
  let handle: Data
  let hash: Data
  let exclude: [Data]
}

/// A passkey sign-in: the passkey (by name, or by its id when iOS didn't keep the name) and the
/// request. From iOS's list of passkeys, or from Keylo's own list for the site.
struct PasskeyAsk {
  var name: String?
  let rp: String
  let hash: Data
  let allow: [Data]
}

/// Keylo in iOS's password AutoFill: when you tap a sign-in field and choose Keylo, iOS opens this.
/// It asks for Face ID (or the passcode) every time, unlocks its own copy of the vault (this is a
/// separate process from the app, reading the same vault in the App Group container), lists the logins
/// for the site first, and hands the one you pick back to iOS. The vault is locked again when it closes.
///
/// With "Suggest before unlocking" on, the app registers each login's websites and username with iOS
/// (never a password), so they show above the keyboard. Tapping one comes here with its record id (the
/// login's name): `provideCredentialWithoutUserInteraction` asks for the UI, as the vault is locked,
/// and after Face ID that login is filled at once, with no list.
final class CredentialProviderViewController: ASCredentialProviderViewController,
  UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate
{
  private let hardwareKey = KeyloHardwareKey()
  private var vault: Vault?
  private var domain: String?
  /// The login iOS suggested and the person tapped: filled straight after unlocking.
  private var direct: String?
  /// The fill under way is that suggestion (already registered), not a pick from the list.
  private var filledDirectly = false
  private var matches: [AutofillMatch] = []
  /// A passkey to make, or to sign in with, after Face ID.
  private var make: PasskeyMake?
  private var ask: PasskeyAsk?
  /// A site asked for a passkey and the person chose Keylo: its passkeys head the list.
  private var passkeySite: PasskeyAsk?
  private var passkeys: [PasskeyEntry] = []
  private var results: [SecretSummary] = []
  /// Nothing saved for this site: the logins closest to it by name, offered instead of an empty list.
  private var closest: [SecretSummary] = []
  private var query = ""
  private var started = false
  /// Whether the vault has any logins at all: an empty one says so, instead of offering a search.
  private var hasLogins = true
  private var finished = false

  /// Keylo's dark background in dark mode; the system's grouped background in light mode.
  private let background = UIColor { traits in
    traits.userInterfaceStyle == .dark
      ? UIColor(red: 0x14 / 255, green: 0x12 / 255, blue: 0x1B / 255, alpha: 1)
      : .systemGroupedBackground
  }
  /// Turns while Keylo unlocks.
  private let spinner = UIActivityIndicatorView(style: .medium)
  private let table = UITableView(frame: .zero, style: .insetGrouped)
  private let search = UISearchBar()
  private let message = UILabel()
  private let retry = UIButton(type: .system)

  // MARK: - iOS asks

  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
    domain = serviceIdentifiers.lazy.compactMap(CredentialProviderViewController.host).first
  }

  override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
  }

  override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
    domain = CredentialProviderViewController.host(credentialIdentity.serviceIdentifier)
    direct = credentialIdentity.recordIdentifier
  }

  // MARK: - Passkeys (iOS 17 and later)

  @available(iOS 17.0, *)
  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
    domain = serviceIdentifiers.lazy.compactMap(CredentialProviderViewController.host).first ?? requestParameters.relyingPartyIdentifier
    passkeySite = PasskeyAsk(name: nil, rp: requestParameters.relyingPartyIdentifier, hash: requestParameters.clientDataHash, allow: requestParameters.allowedCredentials)
  }

  @available(iOS 17.0, *)
  override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
    // Keylo always asks for Face ID first.
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
  }

  @available(iOS 17.0, *)
  override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
    if let request = credentialRequest as? ASPasskeyCredentialRequest, let id = request.credentialIdentity as? ASPasskeyCredentialIdentity {
      domain = id.relyingPartyIdentifier
      ask = PasskeyAsk(name: id.recordIdentifier, rp: id.relyingPartyIdentifier, hash: request.clientDataHash, allow: [id.credentialID])
    } else if let password = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity {
      prepareInterfaceToProvideCredential(for: password)
    }
  }

  @available(iOS 17.0, *)
  override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
    guard let request = registrationRequest as? ASPasskeyCredentialRequest,
      let id = request.credentialIdentity as? ASPasskeyCredentialIdentity
    else { return }
    domain = id.relyingPartyIdentifier
    // Keylo's passkeys are ES256, the one every site accepts; a site that wants another gets none.
    guard request.supportedAlgorithms.contains(ASCOSEAlgorithmIdentifier.ES256) else {
      refusal = "\(id.relyingPartyIdentifier) needs a kind of passkey Keylo doesn't make."
      return
    }
    var exclude: [Data] = []
    if #available(iOS 18.0, *) { exclude = request.excludedCredentials?.map(\.credentialID) ?? [] }
    make = PasskeyMake(rp: id.relyingPartyIdentifier, user: id.userName, handle: id.userHandle, hash: request.clientDataHash, exclude: exclude)
  }

  /// Why a passkey request can't go ahead, said once the screen is up.
  private var refusal: String?

  private func makePasskey(_ m: PasskeyMake, in vault: Vault) {
    guard #available(iOS 17.0, *) else { return }
    do {
      let made = try vault.passkeyRegister(rpId: m.rp, userName: m.user, userHandle: m.handle, clientDataHash: m.hash, exclude: m.exclude, folder: "Passkeys")
      CredentialProviderViewController.listPasskey(name: made.summary.name, rp: m.rp, user: m.user, id: made.credentialId, handle: m.handle)
      finished = true
      close()
      extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(
        relyingParty: m.rp, clientDataHash: m.hash, credentialID: made.credentialId, attestationObject: made.attestationObject))
    } catch {
      show(CredentialProviderViewController.words(error), canRetry: false)
    }
  }

  private func signIn(_ a: PasskeyAsk, in vault: Vault) {
    guard #available(iOS 17.0, *) else { return }
    do {
      var name = a.name ?? ""
      if name.isEmpty {
        // iOS knows the passkey only by its id: find it.
        guard let found = try vault.passkeysForSite(rpId: a.rp, allow: a.allow.map(CredentialProviderViewController.base64url)).first else {
          show("Keylo doesn't have that passkey for \(a.rp) any more.", canRetry: false)
          return
        }
        name = found.name
      }
      let signed = try vault.passkeyAssert(name: name, rpId: a.rp, clientDataHash: a.hash, allow: a.allow)
      finished = true
      close()
      extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
        userHandle: signed.userHandle, relyingParty: a.rp, signature: signed.signature, clientDataHash: a.hash,
        authenticatorData: signed.authenticatorData, credentialID: signed.credentialId))
    } catch {
      show(CredentialProviderViewController.words(error), canRetry: false)
    }
  }

  /// Adds a passkey Keylo just made to iOS's list, so the site offers it next time without waiting
  /// for the app to refresh the list.
  static func listPasskey(name: String, rp: String, user: String, id: Data, handle: Data) {
    guard #available(iOS 17.0, *) else { return }
    let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: rp, userName: user, credentialID: id, userHandle: handle, recordIdentifier: name)
    ASCredentialIdentityStore.shared.getState { state in
      guard state.isEnabled, state.supportsIncrementalUpdates else { return }
      ASCredentialIdentityStore.shared.saveCredentialIdentities([identity]) { _, error in
        if let error { NSLog("Keylo: couldn't list the new passkey: \(error)") }
      }
    }
  }

  static func base64url(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
  }

  /// Tells iOS at once that this login goes with `domain`, so it shows above the keyboard there next
  /// time. The app re-registers every login on its next refresh, picks included; this is so the next
  /// visit doesn't wait for that. Only while "Suggest before unlocking" is on.
  static func suggest(name: String, user: String, on domain: String?) {
    guard let domain, !domain.isEmpty else { return }
    let shared = UserDefaults(suiteName: "group.dev.keylo.app")
    guard shared?.object(forKey: "keylo.autofill.showMatches") as? Bool ?? true else { return }
    let identity = ASPasswordCredentialIdentity(
      serviceIdentifier: ASCredentialServiceIdentifier(identifier: domain, type: .domain), user: user, recordIdentifier: name)
    identity.rank = 100
    ASCredentialIdentityStore.shared.getState { state in
      guard state.isEnabled, state.supportsIncrementalUpdates else { return }
      ASCredentialIdentityStore.shared.saveCredentialIdentities([identity]) { _, error in
        if let error { NSLog("Keylo: couldn't add an AutoFill suggestion: \(error)") }
      }
    }
  }

  /// Replaces iOS's suggestions with the vault's logins and passkeys, as the app does
  /// (KeyloAutofillModule.register and setPasskeys): each login on its websites, its sites, and the
  /// sites that share its login (ranked lower); the picks first on their site; every passkey. Never a
  /// password. Only while "Suggest before unlocking" is on (passkeys always: iOS offers a provider's
  /// passkeys only from this list). Runs after the extension unlocks.
  static func refreshSuggestions(from vault: Vault) {
    let shared = UserDefaults(suiteName: "group.dev.keylo.app")
    let showMatches = shared?.object(forKey: "keylo.autofill.showMatches") as? Bool ?? true
    var passwords: [ASPasswordCredentialIdentity] = []
    if showMatches, let index = try? vault.autofillIndex() {
      var seen = Set<String>()
      let add = { (name: String, user: String, domain: String, rank: Int) in
        guard !domain.isEmpty, seen.insert("\(name)\u{0}\(domain)").inserted else { return }
        let identity = ASPasswordCredentialIdentity(
          serviceIdentifier: ASCredentialServiceIdentifier(identifier: domain, type: .domain), user: user, recordIdentifier: name)
        identity.rank = rank
        passwords.append(identity)
      }
      for login in index.logins {
        for domain in login.hosts + login.sites { add(login.name, login.username ?? "", domain, 0) }
        for domain in login.related { add(login.name, login.username ?? "", domain, -1) }
      }
      for pick in index.picks where pick.key.hasPrefix("web:") {
        let site = String(pick.key.dropFirst(4))
        for (i, name) in pick.names.enumerated() {
          guard let login = index.logins.first(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) else { continue }
          passwords.removeAll { $0.recordIdentifier == login.name && $0.serviceIdentifier.identifier == site }
          seen.remove("\(login.name)\u{0}\(site)")
          add(login.name, login.username ?? "", site, 100 - i)
        }
      }
    }
    let entries = (try? vault.passkeyEntries()) ?? []
    let found = passwords
    ASCredentialIdentityStore.shared.getState { state in
      guard state.isEnabled else { return }
      let done: (Bool, Error?) -> Void = { _, error in
        if let error { NSLog("Keylo: couldn't update AutoFill suggestions: \(error)") }
      }
      if #available(iOS 17.0, *) {
        var all: [any ASCredentialIdentity] = found.map { $0 as any ASCredentialIdentity }
        for e in entries {
          guard let id = CredentialProviderViewController.data(base64url: e.credentialId),
            let handle = CredentialProviderViewController.data(base64url: e.userHandle)
          else { continue }
          all.append(ASPasskeyCredentialIdentity(relyingPartyIdentifier: e.rpId, userName: e.userName, credentialID: id, userHandle: handle, recordIdentifier: e.name))
        }
        ASCredentialIdentityStore.shared.replaceCredentialIdentities(all, completion: done)
      } else {
        ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: found, completion: done)
      }
    }
  }

  static func data(base64url text: String) -> Data? {
    var t = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    guard !t.isEmpty else { return nil }
    while t.count % 4 != 0 { t += "=" }
    return Data(base64Encoded: t)
  }

  /// "https://accounts.example.com/login" or "example.com" → "accounts.example.com".
  static func host(_ id: ASCredentialServiceIdentifier) -> String? {
    switch id.type {
    case .URL:
      return URLComponents(string: id.identifier)?.host?.lowercased()
        ?? URLComponents(string: "https://\(id.identifier)")?.host?.lowercased()
    default:
      let d = id.identifier.trimmingCharacters(in: .whitespaces).lowercased()
      return d.isEmpty ? nil : d
    }
  }

  // MARK: - View

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = background

    let title = UILabel()
    title.text = "Keylo"
    title.font = .preferredFont(forTextStyle: .headline)
    title.adjustsFontForContentSizeCategory = true
    title.textColor = .label
    title.accessibilityTraits = .header
    let cancel = UIButton(type: .system)
    cancel.setTitle("Cancel", for: .normal)
    cancel.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)

    search.placeholder = "Search all secrets"
    search.searchBarStyle = .minimal
    search.autocapitalizationType = .none
    search.autocorrectionType = .no
    search.delegate = self
    search.isHidden = true

    table.dataSource = self
    table.delegate = self
    table.backgroundColor = background
    table.keyboardDismissMode = .onDrag
    table.isHidden = true

    message.numberOfLines = 0
    message.textAlignment = .center
    message.textColor = .secondaryLabel
    message.font = .preferredFont(forTextStyle: .body)
    message.text = "Unlocking…"
    message.adjustsFontForContentSizeCategory = true
    spinner.hidesWhenStopped = true
    retry.setTitle("Try again", for: .normal)
    retry.addTarget(self, action: #selector(retryTapped), for: .touchUpInside)
    retry.isHidden = true

    for v in [title, cancel, search, table, message, retry, spinner] as [UIView] {
      v.translatesAutoresizingMaskIntoConstraints = false
      view.addSubview(v)
    }
    let g = view.safeAreaLayoutGuide
    NSLayoutConstraint.activate([
      title.topAnchor.constraint(equalTo: g.topAnchor, constant: 14),
      title.centerXAnchor.constraint(equalTo: g.centerXAnchor),
      cancel.centerYAnchor.constraint(equalTo: title.centerYAnchor),
      cancel.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 16),
      search.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 10),
      search.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 8),
      search.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -8),
      table.topAnchor.constraint(equalTo: search.bottomAnchor),
      table.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      table.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      // Above the keyboard while searching, so the results aren't under it.
      table.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),
      message.centerYAnchor.constraint(equalTo: g.centerYAnchor, constant: -30),
      message.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 32),
      message.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -32),
      retry.topAnchor.constraint(equalTo: message.bottomAnchor, constant: 16),
      retry.centerXAnchor.constraint(equalTo: g.centerXAnchor),
      spinner.bottomAnchor.constraint(equalTo: message.topAnchor, constant: -16),
      spinner.centerXAnchor.constraint(equalTo: g.centerXAnchor),
    ])
  }

  override func viewDidAppear(_ animated: Bool) {
    super.viewDidAppear(animated)
    if !started {
      started = true
      unlock()
    }
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    if isBeingDismissed || finished { close() }
  }

  // MARK: - Unlock

  private func show(_ text: String, canRetry: Bool, busy: Bool = false) {
    if busy { spinner.startAnimating() } else { spinner.stopAnimating() }
    message.text = text
    message.isHidden = false
    retry.isHidden = !canRetry
    table.isHidden = true
    search.isHidden = true
  }

  @objc private func retryTapped() { unlock() }

  private func unlock() {
    show("Unlocking…", canRetry: false, busy: true)
    guard KeyloHardwareKey.isDeviceSecure else {
      show(CredentialProviderViewController.passcodeHelp(), canRetry: false)
      return
    }
    guard let dir = hardwareKey.extensionDir() else {
      show("Open the Keylo app once, then try again.", canRetry: false)
      return
    }
    if let refusal {
      show(refusal, canRetry: false)
      return
    }
    let reason = make != nil ? "Save a passkey in Keylo" : ask != nil ? "Sign in with a passkey from Keylo" : "Fill a password from Keylo"
    hardwareKey.authenticate(reason: reason) { result in
      DispatchQueue.main.async {
        switch result {
        case .failure(.canceled):
          self.cancel()
        case .failure(.unavailable(let m)), .failure(.failed(let m)):
          self.show(m, canRetry: true)
        case .success:
          self.open(dir)
        }
      }
    }
  }

  private func open(_ dir: URL) {
    do {
      let v = try vault ?? Vault(dataDir: dir.path, keys: ExtensionKeys(hardwareKey))
      vault = v
      guard v.status().exists else {
        show("Open the Keylo app once, then try again.", canRetry: false)
        return
      }
      try v.unlock()
      if let m = make {
        makePasskey(m, in: v)
        return
      }
      if let a = ask {
        signIn(a, in: v)
        return
      }
      if let site = passkeySite {
        passkeys = try v.passkeysForSite(rpId: site.rp, allow: site.allow.map(CredentialProviderViewController.base64url))
      }
      if let name = direct {
        direct = nil
        filledDirectly = true
        fill(name: name, title: name)
        filledDirectly = false
        if finished { return }
      }
      matches = try v.autofillMatches(domain: domain, appId: nil, appCert: nil)
      closest = matches.isEmpty ? ((try? v.autofillClosest(domain: domain, appId: nil, appLabel: nil)) ?? []) : []
      // While unlocked: bring iOS's suggestions up to date, so logins added or fixed on another
      // device are suggested without opening the app.
      CredentialProviderViewController.refreshSuggestions(from: v)
      spinner.stopAnimating()
      message.isHidden = true
      retry.isHidden = true
      hasLogins = !matches.isEmpty || !closest.isEmpty || !((try? v.list())?.isEmpty ?? true)
      search.isHidden = !hasLogins
      if !hasLogins {
        show("No logins in Keylo yet. Add one in the Keylo app.", canRetry: false)
        return
      }
      search.isHidden = false
      table.isHidden = false
      table.reloadData()
    } catch {
      show(CredentialProviderViewController.words(error), canRetry: true)
    }
  }

  /// Keylo's own errors are written to be read; anything else (a Swift or internal error) never
  /// reaches the screen as it is.
  static func words(_ error: Error) -> String {
    if let e = error as? KeyloError, let d = e.errorDescription, !d.isEmpty { return d }
    if let k = error as? KeyloKeyError {
      switch k {
      case .unavailable(let m) where !m.isEmpty, .failed(let m) where !m.isEmpty: return m
      default: break
      }
    }
    return "Something went wrong. Try again, or open the Keylo app."
  }

  /// Where to set a passcode, in this device's words: iPhone or iPad, Face ID or Touch ID.
  static func passcodeHelp() -> String {
    let device = UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
    let context = LAContext()
    _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    let screen: String
    switch context.biometryType {
    case .faceID: screen = "Face ID & Passcode"
    case .touchID: screen = "Touch ID & Passcode"
    default: screen = "Passcode"
    }
    return "Keylo keeps its key behind your \(device)'s passcode. Set one in the Settings app → \(screen), then try again."
  }

  // MARK: - Finish

  private func close() {
    vault?.lock()
    hardwareKey.endSession()
  }

  @objc private func cancelTapped() { cancel() }

  private func cancel() {
    guard !finished else { return }
    finished = true
    close()
    extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
  }

  private func fill(_ summary: SecretSummary) { fill(name: summary.name, title: summary.title) }

  /// A login picked from the closest matches or a search, for a site it isn't saved for: offer to
  /// save the site to it, so it's offered there next time, then fill.
  private func choose(_ summary: SecretSummary) {
    guard let domain, !domain.isEmpty, !matches.contains(where: { $0.summary.name == summary.name }) else {
      fill(summary)
      return
    }
    let alert = UIAlertController(
      title: "Save \(domain) to \(summary.title)?",
      message: "Then Keylo suggests \(summary.title) on \(domain) next time.", preferredStyle: .alert)
    alert.addAction(UIAlertAction(title: "Save and Fill", style: .default) { _ in
      _ = try? self.vault?.autofillAddSite(name: summary.name, domain: domain, appId: nil)
      self.fill(summary)
    })
    alert.addAction(UIAlertAction(title: "Just Fill", style: .default) { _ in self.fill(summary) })
    alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
    present(alert, animated: true)
  }

  private func fill(name: String, title: String) {
    guard let vault, !finished else { return }
    do {
      let values = try vault.autofillValues(name: name)
      guard let password = values.password, !password.isEmpty else {
        let alert = UIAlertController(title: "No password", message: "\(title) has no password to fill.", preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default))
        present(alert, animated: true)
        return
      }
      // Next time this site offers it first. Not worth failing the fill over.
      try? vault.autofillRemember(name: name, domain: domain, appId: nil, appCert: nil)
      // Picked from the list (not a suggestion iOS already had): suggest it above the keyboard here
      // from now on.
      if !filledDirectly { CredentialProviderViewController.suggest(name: name, user: values.username ?? "", on: domain) }
      finished = true
      close()
      extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: values.username ?? "", password: password))
    } catch {
      show(CredentialProviderViewController.words(error), canRetry: true)
    }
  }

  // MARK: - Search

  func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
    query = searchText.trimmingCharacters(in: .whitespaces)
    results = query.isEmpty ? [] : (try? vault?.autofillSearch(query: query)) ?? []
    table.reloadData()
  }

  func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
    searchBar.resignFirstResponder()
  }

  // MARK: - Table

  private var rows: [(SecretSummary, String?)] {
    if !query.isEmpty { return results.map { ($0, nil) } }
    if matches.isEmpty { return closest.map { ($0, "Closest match") } }
    return matches.map { ($0.summary, $0.reason) }
  }

  /// A site that asked for a passkey gets a section of its passkeys first.
  private var showsPasskeys: Bool { passkeySite != nil && query.isEmpty }

  func numberOfSections(in tableView: UITableView) -> Int { showsPasskeys ? 2 : 1 }

  func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
    if showsPasskeys && section == 0 {
      let site = passkeySite?.rp ?? ""
      return passkeys.isEmpty ? "No passkeys for \(site) in Keylo" : "Passkeys for \(site)"
    }
    if !query.isEmpty { return results.isEmpty ? "Nothing matches" : "Results" }
    if matches.isEmpty {
      if !closest.isEmpty { return domain.map { "No logins for \($0). Closest matches:" } ?? "Closest matches" }
      return domain.map { "No logins for \($0) yet. Search above." } ?? "Search above for a login."
    }
    return domain.map { "For \($0)" } ?? "Logins"
  }

  func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
    showsPasskeys && section == 0 ? passkeys.count : rows.count
  }

  func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
    let cell = tableView.dequeueReusableCell(withIdentifier: "login") ?? UITableViewCell(style: .subtitle, reuseIdentifier: "login")
    var content = cell.defaultContentConfiguration()
    if showsPasskeys && indexPath.section == 0 {
      let p = passkeys[indexPath.row]
      content.text = p.userName.isEmpty ? p.name : p.userName
      content.secondaryText = "Passkey · \(p.name)"
      content.secondaryTextProperties.color = .secondaryLabel
      content.image = UIImage(systemName: "person.badge.key.fill")
      content.imageProperties.tintColor = .systemPurple
      cell.contentConfiguration = content
      return cell
    }
    let (s, reason) = rows[indexPath.row]
    content.text = s.title
    content.secondaryText = [s.username, s.subtitle ?? s.folder, reason].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
    content.secondaryTextProperties.color = .secondaryLabel
    content.image = UIImage(systemName: "key.fill")
    content.imageProperties.tintColor = .systemPurple
    cell.contentConfiguration = content
    cell.accessoryType = .none
    return cell
  }

  func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
    tableView.deselectRow(at: indexPath, animated: true)
    if showsPasskeys && indexPath.section == 0, let site = passkeySite, let vault {
      var a = site
      a.name = passkeys[indexPath.row].name
      signIn(a, in: vault)
      return
    }
    choose(rows[indexPath.row].0)
  }
}
