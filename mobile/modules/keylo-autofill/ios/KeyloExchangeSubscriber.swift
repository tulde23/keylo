import AuthenticationServices
import ExpoModulesCore
import Foundation
import os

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
    let log = KeyloExchangeSubscriber.log
    log.notice("activity: \(userActivity.activityType, privacy: .public)")
    guard #available(iOS 26.0, *), userActivity.activityType == ASCredentialExchangeActivity else { return false }
    // Key names and value types only: the token itself stays out of the log.
    let keys = (userActivity.userInfo ?? [:]).map { "\($0.key): \(type(of: $0.value))" }.sorted().joined(separator: ", ")
    log.notice("credential exchange: userInfo [\(keys, privacy: .public)]")
    guard let token = KeyloExchangeSubscriber.token(in: userActivity.userInfo) else {
      log.error("credential exchange: no import token in userInfo")
      return false
    }
    KeyloExchangeSubscriber.pendingToken = token
    NotificationCenter.default.post(name: KeyloExchangeSubscriber.arrived, object: nil)
    log.notice("credential exchange: token kept, Import told")
    return true
  }

  /// Moving logins between apps, in the device's log (Console, or `idevicesyslog`): what iOS
  /// handed over and how far it got. Never a token or a credential.
  static let log = Logger(subsystem: "dev.keylo.app", category: "exchange")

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
