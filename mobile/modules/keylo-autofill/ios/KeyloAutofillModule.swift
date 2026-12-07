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
    // Android's named suggestions: not on iOS (Keylo registers nothing with iOS's suggestion store).
    Function("setIndex") { (_: String) -> Bool in false }
    Function("clearIndex") { false }
    Function("showsMatches") { false }
    Function("setShowsMatches") { (_: Bool) -> Bool in false }
    Function("fill") { (_: String, _: String?, _: String?) -> Bool in false }
    Function("done") { false }
    Function("cancel") { false }
  }
}
