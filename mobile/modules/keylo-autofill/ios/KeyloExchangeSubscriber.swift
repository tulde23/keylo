import AuthenticationServices
import ExpoModulesCore
import Foundation

/// Moving from another password manager on iOS 26: the person picks Keylo in that app's export
/// sheet, and iOS opens Keylo with a credential-exchange activity carrying a one-time token. This
/// keeps the token for the JS side (KeyloAutofill.importFromApp) and tells it one arrived.
public class KeyloExchangeSubscriber: ExpoAppDelegateSubscriber {
  public func application(
    _ application: UIApplication,
    continue userActivity: NSUserActivity,
    restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void
  ) -> Bool {
    // Expo waits for every subscriber's answer before it answers iOS.
    defer { restorationHandler(nil) }
    guard #available(iOS 26.0, *), userActivity.activityType == ASCredentialExchangeActivity else { return false }
    guard let token = KeyloExchangeSubscriber.token(in: userActivity.userInfo) else { return false }
    KeyloExchangeSubscriber.pendingToken = token
    NotificationCenter.default.post(name: KeyloExchangeSubscriber.arrived, object: nil)
    return true
  }

  /// The token iOS handed Keylo, until the JS side uses it.
  static var pendingToken: UUID?
  static let arrived = Notification.Name("dev.keylo.exchange.arrived")

  @available(iOS 26.0, *)
  static func token(in info: [AnyHashable: Any]?) -> UUID? {
    let value = info?[ASCredentialImportToken]
    if let uuid = value as? UUID { return uuid }
    if let text = value as? String { return UUID(uuidString: text) }
    return nil
  }
}
