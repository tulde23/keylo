import AuthenticationServices
import ExpoModulesCore
import Foundation

/// The JS side of AutoFill on iOS: whether Keylo is turned on as a password provider, and the system
/// screen to turn it on. The filling itself is the KeyloAutofill extension (mobile/targets/autofill),
/// not this module; the Android fill-screen calls answer "nothing to do" here.
public class KeyloAutofillModule: Module {
  public func definition() -> ModuleDefinition {
    Name("KeyloAutofill")

    /// Every iPhone Keylo runs on has password AutoFill.
    Function("isSupported") { true }

    /// Whether Keylo is turned on in AutoFill & Passwords. iOS answers asynchronously; this waits up
    /// to a second for it (it answers in milliseconds).
    Function("isEnabled") { () -> Bool in
      let done = DispatchSemaphore(value: 0)
      var enabled = false
      ASCredentialIdentityStore.shared.getState { state in
        enabled = state.isEnabled
        done.signal()
      }
      _ = done.wait(timeout: .now() + 1)
      return enabled
    }

    /// Opens AutoFill & Passwords (iOS 17 and later). False on iOS 16: there's no link to it, so the
    /// app says where it is.
    Function("openSettings") { () -> Bool in
      if #available(iOS 17.0, *) {
        ASSettingsHelper.openCredentialProviderAppSettings { error in
          if let error { NSLog("Keylo: couldn't open AutoFill settings: \(error)") }
        }
        return true
      }
      return false
    }

    Function("request") { () -> [String: Any]? in nil }

    // Suggestions above the keyboard ("alex · Keylo"): each login's websites and username go to iOS's
    // credential identity store, never a password and never an app-only secret (the index leaves
    // them out). Turning "Suggest before unlocking" off empties the store.
    Function("setIndex") { (json: String) -> Bool in
      guard KeyloAutofillModule.showsMatches else { return false }
      KeyloAutofillModule.register(json)
      return true
    }
    Function("clearIndex") { () -> Bool in
      KeyloAutofillModule.passwords = []
      KeyloAutofillModule.push()
      return true
    }
    // Passkeys (iOS 17 and later): each one's site, username and id go to the identity store, so iOS
    // offers it when a site asks for a passkey. Never the key. Kept whatever "Suggest before
    // unlocking" says: iOS offers a provider's passkeys only from this list.
    Function("setPasskeys") { (json: String) -> Bool in
      KeyloAutofillModule.setPasskeys(json)
      return true
    }
    Function("clearPasskeys") { () -> Bool in
      KeyloAutofillModule.passkeys = []
      KeyloAutofillModule.push()
      return true
    }
    Function("showsMatches") { KeyloAutofillModule.showsMatches }
    Function("setShowsMatches") { (show: Bool) -> Bool in
      KeyloAutofillModule.shared?.set(show, forKey: KeyloAutofillModule.showKey)
      UserDefaults.standard.set(show, forKey: KeyloAutofillModule.showKey)
      if !show {
        KeyloAutofillModule.passwords = []
        KeyloAutofillModule.push()
      }
      return true
    }
    Function("fill") { (_: String, _: String?, _: String?) -> Bool in false }
    Function("done") { false }
    // Android only: iOS offers to save passwords only for fields marked as such, and Keylo's aren't.
    Function("cancelSession") { false }
    Function("cancel") { false }

    // Moving between password managers (iOS 26, FIDO Credential Exchange).
    Events("onImportRequest")

    OnStartObserving {
      self.observer = NotificationCenter.default.addObserver(forName: KeyloExchangeSubscriber.arrived, object: nil, queue: .main) { [weak self] _ in
        self?.sendEvent("onImportRequest", [:])
      }
    }

    OnStopObserving {
      if let observer = self.observer { NotificationCenter.default.removeObserver(observer) }
      self.observer = nil
    }

    /// Whether another app handed Keylo logins to bring in (the person picked Keylo in its export sheet).
    Function("hasPendingImport") { () -> Bool in
      let waiting = KeyloExchangeSubscriber.pendingToken != nil
      if waiting { KeyloExchangeSubscriber.log.notice("credential exchange: Import asked, a token is waiting") }
      return waiting
    }

    /// The logins another app handed Keylo, as CXF JSON (once: the token is used up). Null with none.
    AsyncFunction("importFromApp") { () async throws -> String? in
      let log = KeyloExchangeSubscriber.log
      guard #available(iOS 26.0, *), let token = KeyloExchangeSubscriber.pendingToken else {
        log.notice("credential exchange: Import found no token")
        return nil
      }
      KeyloExchangeSubscriber.pendingToken = nil
      do {
        let data = try await ASCredentialImportManager().importCredentials(token: token)
        let accounts = data.accounts.count
        let items = data.accounts.reduce(0) { $0 + $1.items.count }
        log.notice("credential exchange: received \(accounts, privacy: .public) accounts, \(items, privacy: .public) items")
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        return String(data: try encoder.encode(data), encoding: .utf8)
      } catch {
        let e = error as NSError
        log.error("credential exchange: import failed: \(e.domain, privacy: .public) \(e.code, privacy: .public)")
        if KeyloAutofillModule.canceled(error) { return nil }
        throw error
      }
    }

    /// Sends Keylo's logins (keylo-ffi's exchangeExport, CXF JSON) to a password manager the person
    /// picks in iOS's sheet. False when they cancel, or before iOS 26.
    AsyncFunction("exportToApp") { (json: String) async throws -> Bool in
      guard #available(iOS 26.0, *) else { return false }
      let decoder = JSONDecoder()
      decoder.dateDecodingStrategy = .secondsSince1970
      let data = try decoder.decode(ASExportedCredentialData.self, from: Data(json.utf8))
      let window = await MainActor.run { () -> UIWindow? in
        self.appContext?.utilities?.currentViewController()?.view.window
          ?? UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.keyWindow }.first
      }
      guard let window else { throw Exception(name: "NoWindow", description: "Open Keylo first.") }
      let manager = ASCredentialExportManager(presentationAnchor: window)
      do {
        _ = try await manager.requestExport()
        try await manager.exportCredentials(data)
        return true
      } catch {
        if KeyloAutofillModule.canceled(error) { return false }
        throw error
      }
    }
  }

  private var observer: NSObjectProtocol?

  /// The person closed iOS's sheet: not an error to show.
  static func canceled(_ error: Error) -> Bool {
    if error is CancellationError { return true }
    let e = error as NSError
    return e.domain == ASAuthorizationError.errorDomain && e.code == ASAuthorizationError.canceled.rawValue
  }

  static let showKey = "keylo.autofill.showMatches"
  /// Settings the AutoFill extension reads too (it can't see the app's own defaults).
  static let shared = UserDefaults(suiteName: "group.dev.keylo.app")

  static var showsMatches: Bool {
    if let show = shared?.object(forKey: showKey) as? Bool { return show }
    // Set before it moved to the shared settings: move it there.
    let show = UserDefaults.standard.object(forKey: showKey) as? Bool ?? true
    shared?.set(show, forKey: showKey)
    return show
  }

  /// Replaces iOS's suggestions with the logins in `json` (keylo-ffi's AutofillIndex): one identity
  /// per login and website, and one for each of its sites ("gist.github.com" → "github.com", by the
  /// Public Suffix List in the Rust core, so "you.github.io" stays its own site) so the site's other
  /// addresses suggest it too, and for each site that shares its login ("related": live.com for a
  /// microsoft.com login), ranked below the login's own sites. Its record id is the login's name, so
  /// the extension fills that one directly.
  static func register(_ json: String) {
    guard let data = json.data(using: .utf8),
      let index = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { return }
    let logins = index["logins"] as? [[String: Any]] ?? []
    var identities: [ASPasswordCredentialIdentity] = []
    var seen = Set<String>()
    for login in logins {
      guard let name = login["name"] as? String else { continue }
      let user = login["username"] as? String ?? ""
      // An index from before the core wrote sites: just the hosts.
      let sites = login["sites"] as? [String] ?? []
      for domain in (login["hosts"] as? [String] ?? []) + sites where !domain.isEmpty {
        guard seen.insert("\(name)\u{0}\(domain)").inserted else { continue }
        let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
        identities.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: name))
      }
      for domain in login["related"] as? [String] ?? [] where !domain.isEmpty {
        guard seen.insert("\(name)\u{0}\(domain)").inserted else { continue }
        let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
        let identity = ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: name)
        identity.rank = -1
        identities.append(identity)
      }
    }
    // The logins picked for a site come first there.
    for pick in index["picks"] as? [[String: Any]] ?? [] {
      guard let key = pick["key"] as? String, key.hasPrefix("web:") else { continue }
      let site = String(key.dropFirst(4))
      for (i, name) in (pick["names"] as? [String] ?? []).enumerated() {
        guard let login = logins.first(where: { ($0["name"] as? String)?.caseInsensitiveCompare(name) == .orderedSame }) else { continue }
        let service = ASCredentialServiceIdentifier(identifier: site, type: .domain)
        let identity = ASPasswordCredentialIdentity(serviceIdentifier: service, user: login["username"] as? String ?? "", recordIdentifier: name)
        identity.rank = 100 - i
        identities.removeAll { $0.recordIdentifier == name && $0.serviceIdentifier.identifier == site }
        identities.append(identity)
      }
    }
    passwords = identities
    push()
  }

  /// What iOS has now: the logins' suggestions and the passkeys, replaced together (iOS keeps one list).
  static var passwords: [ASPasswordCredentialIdentity] = []
  /// ASPasskeyCredentialIdentity on iOS 17 and later.
  static var passkeys: [Any] = []

  /// Replaces iOS's list with `json` (keylo-ffi's PasskeyEntry list).
  static func setPasskeys(_ json: String) {
    guard #available(iOS 17.0, *) else { return }
    guard let data = json.data(using: .utf8), let entries = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return }
    passkeys = entries.compactMap { e -> ASPasskeyCredentialIdentity? in
      guard let name = e["name"] as? String, let rp = e["rp_id"] as? String ?? e["rpId"] as? String,
        let id = base64url(e["credential_id"] as? String ?? e["credentialId"] as? String),
        let handle = base64url(e["user_handle"] as? String ?? e["userHandle"] as? String)
      else { return nil }
      let user = e["user_name"] as? String ?? e["userName"] as? String ?? ""
      return ASPasskeyCredentialIdentity(relyingPartyIdentifier: rp, userName: user, credentialID: id, userHandle: handle, recordIdentifier: name)
    }
    push()
  }

  static func base64url(_ text: String?) -> Data? {
    guard var t = text?.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/"), !t.isEmpty else { return nil }
    while t.count % 4 != 0 { t += "=" }
    return Data(base64Encoded: t)
  }

  static func push() {
    ASCredentialIdentityStore.shared.getState { state in
      guard state.isEnabled else { return }
      let done: (Bool, Error?) -> Void = { _, error in
        if let error { NSLog("Keylo: couldn't update AutoFill suggestions: \(error)") }
      }
      if #available(iOS 17.0, *) {
        var all: [any ASCredentialIdentity] = passwords.map { $0 as any ASCredentialIdentity }
        all += passkeys.compactMap { $0 as? ASPasskeyCredentialIdentity }
        ASCredentialIdentityStore.shared.replaceCredentialIdentities(all, completion: done)
      } else {
        ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: passwords, completion: done)
      }
    }
  }
}
