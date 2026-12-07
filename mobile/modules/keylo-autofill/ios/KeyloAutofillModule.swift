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
      ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, error in
        if let error { NSLog("Keylo: couldn't clear AutoFill suggestions: \(error)") }
      }
      return true
    }
    Function("showsMatches") { KeyloAutofillModule.showsMatches }
    Function("setShowsMatches") { (show: Bool) -> Bool in
      UserDefaults.standard.set(show, forKey: KeyloAutofillModule.showKey)
      if !show {
        ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in }
      }
      return true
    }
    Function("fill") { (_: String, _: String?, _: String?) -> Bool in false }
    Function("done") { false }
    Function("cancel") { false }
  }

  static let showKey = "keylo.autofill.showMatches"

  static var showsMatches: Bool {
    UserDefaults.standard.object(forKey: showKey) as? Bool ?? true
  }

  /// Replaces iOS's suggestions with the logins in `json` (keylo-ffi's AutofillIndex): one identity
  /// per login and website, its record id the login's name, so the extension fills that one directly.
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
      for host in login["hosts"] as? [String] ?? [] where !host.isEmpty {
        guard seen.insert("\(name)\u{0}\(host)").inserted else { continue }
        let service = ASCredentialServiceIdentifier(identifier: host, type: .domain)
        identities.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: name))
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
    ASCredentialIdentityStore.shared.getState { state in
      guard state.isEnabled else { return }
      ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: identities) { _, error in
        if let error { NSLog("Keylo: couldn't update AutoFill suggestions: \(error)") }
      }
    }
  }
}
