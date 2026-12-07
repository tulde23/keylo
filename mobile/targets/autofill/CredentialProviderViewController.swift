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
  private var results: [SecretSummary] = []
  private var query = ""
  private var started = false
  private var finished = false

  private let background = UIColor(red: 0x14 / 255, green: 0x12 / 255, blue: 0x1B / 255, alpha: 1)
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
    overrideUserInterfaceStyle = .dark

    let title = UILabel()
    title.text = "Keylo"
    title.font = .preferredFont(forTextStyle: .headline)
    title.textColor = .white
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
    retry.setTitle("Try again", for: .normal)
    retry.addTarget(self, action: #selector(retryTapped), for: .touchUpInside)
    retry.isHidden = true

    for v in [title, cancel, search, table, message, retry] as [UIView] {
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
      table.bottomAnchor.constraint(equalTo: view.bottomAnchor),
      message.centerYAnchor.constraint(equalTo: g.centerYAnchor, constant: -30),
      message.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 32),
      message.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -32),
      retry.topAnchor.constraint(equalTo: message.bottomAnchor, constant: 16),
      retry.centerXAnchor.constraint(equalTo: g.centerXAnchor),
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

  private func show(_ text: String, canRetry: Bool) {
    message.text = text
    message.isHidden = false
    retry.isHidden = !canRetry
    table.isHidden = true
    search.isHidden = true
  }

  @objc private func retryTapped() { unlock() }

  private func unlock() {
    show("Unlocking…", canRetry: false)
    guard KeyloHardwareKey.isDeviceSecure else {
      show("Keylo keeps its key behind your iPhone's passcode. Set one in the Settings app → Face ID & Passcode.", canRetry: false)
      return
    }
    guard let dir = hardwareKey.extensionDir() else {
      show("Open the Keylo app once, then try again.", canRetry: false)
      return
    }
    hardwareKey.authenticate(reason: "Fill a password from Keylo") { result in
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
      if let name = direct {
        direct = nil
        filledDirectly = true
        fill(name: name, title: name)
        filledDirectly = false
        if finished { return }
      }
      matches = try v.autofillMatches(domain: domain, appId: nil)
      message.isHidden = true
      retry.isHidden = true
      search.isHidden = false
      table.isHidden = false
      table.reloadData()
    } catch {
      show(CredentialProviderViewController.words(error), canRetry: true)
    }
  }

  static func words(_ error: Error) -> String {
    if let e = error as? LocalizedError, let d = e.errorDescription, !d.isEmpty { return d }
    return "\(error)"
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
      try? vault.autofillRemember(name: name, domain: domain, appId: nil)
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
    query.isEmpty ? matches.map { ($0.summary, $0.reason) } : results.map { ($0, nil) }
  }

  func numberOfSections(in tableView: UITableView) -> Int { 1 }

  func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
    if !query.isEmpty { return results.isEmpty ? "Nothing matches" : "Results" }
    if matches.isEmpty { return domain.map { "No logins for \($0) yet. Search above." } ?? "Search above." }
    return domain.map { "For \($0)" } ?? "Logins"
  }

  func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { rows.count }

  func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
    let cell = tableView.dequeueReusableCell(withIdentifier: "login") ?? UITableViewCell(style: .subtitle, reuseIdentifier: "login")
    let (s, reason) = rows[indexPath.row]
    var content = cell.defaultContentConfiguration()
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
    fill(rows[indexPath.row].0)
  }
}
