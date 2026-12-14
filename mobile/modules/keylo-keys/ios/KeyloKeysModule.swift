import ExpoModulesCore
import Foundation
import LocalAuthentication
import UIKit
import UniformTypeIdentifiers

/// The key is refused right now: not authenticated, canceled, no passcode.
final class KeyUnavailableException: GenericException<String> {
  override var code: String { "E_KEY_UNAVAILABLE" }
  override var reason: String { param }
}

final class KeyCanceledException: Exception {
  override var code: String { "E_KEY_CANCELED" }
  override var reason: String { "Canceled." }
}

final class KeyFailedException: GenericException<String> {
  override var code: String { "E_KEY_FAILED" }
  override var reason: String { param }
}

/// Keylo's hardware key on iOS, as the app's native module: the key itself is KeyloHardwareKey
/// (shared with the AutoFill extension).
///
/// `authenticate` asks the person once and keeps the evaluated LAContext, so the unwrap that follows
/// (and the files key's) doesn't ask again; `endSession` drops it.
///
/// Also the clipboard: copies are local-only (no Universal Clipboard) and expire.
///
/// And the screen: a cover hides Keylo in the app switcher and its snapshot ([KeyloPrivacyCover]),
/// and `scheduleLock` tells the app to lock once it has been away for the lock time, or just before
/// iOS suspends it, whichever comes first: a suspended app can't lock, so the key mustn't stay.
public class KeyloKeysModule: Module {
  private let key = KeyloHardwareKey()
  private var copiedChangeCount: Int = -1
  private var lockTask: UIBackgroundTaskIdentifier = .invalid
  private var lockTimer: DispatchWorkItem?

  public func definition() -> ModuleDefinition {
    Name("KeyloKeys")

    /// The app's lock time ran out while it was away (or iOS is about to suspend it): the JS side locks.
    Events("onLockDue")

    OnCreate {
      DispatchQueue.main.async { KeyloPrivacyCover.shared.start() }
    }

    /// Keylo went to the background: lock after `seconds`, or when iOS is about to suspend it.
    Function("scheduleLock") { (seconds: Int) -> Bool in
      DispatchQueue.main.async { self.scheduleLock(after: seconds) }
      return true
    }

    /// Back in front before the lock time: nothing to do.
    Function("cancelLock") { () -> Bool in
      DispatchQueue.main.async { self.endLockTask() }
      return true
    }

    Function("kind") { () -> String in
      self.key.kind
    }

    /// Keylo's folder: Application Support/Keylo in the App Group container shared with the AutoFill
    /// extension (moved there from the app's own container once), left out of backups.
    Function("dataDir") { () throws -> String in
      try self.key.appDataDir().path
    }

    Function("isDeviceSecure") { () -> Bool in
      KeyloHardwareKey.isDeviceSecure
    }

    /// `biometricsOnly`: Face ID or Touch ID only, no passcode (nil: as the key is guarded).
    AsyncFunction("authenticate") { (reason: String, biometricsOnly: Bool?, promise: Promise) in
      self.key.authenticate(reason: reason, biometricsOnly: biometricsOnly) { result in
        switch result {
        case .success: promise.resolve(true)
        case .failure(let e): promise.reject(KeyloKeysModule.exception(e))
        }
      }
    }

    Function("endSession") {
      self.key.endSession()
    }

    /// Whether the key opens only with Face ID or Touch ID (Settings → Require biometrics).
    Function("biometricsOnly") { () -> Bool in
      self.key.biometricsOnly
    }

    /// Changing that: a new key guarded the new way, which `wrap` uses until committed or aborted.
    Function("prepareKey") { (biometricsOnly: Bool) throws -> Bool in
      do { try self.key.prepareKey(biometricsOnly: biometricsOnly) } catch let e as KeyloKeyError { throw KeyloKeysModule.exception(e) }
      return true
    }

    /// The vault's keys are wrapped under the new key: keep it, delete the old one.
    Function("commitKey") { () -> Bool in
      self.key.commitKey()
      return true
    }

    /// The change failed: delete the new key.
    Function("abortKey") { () -> Bool in
      self.key.abortKey()
      return true
    }

    /// A new vault replaces one whose key is gone: delete the key so the next wrap makes a fresh one.
    Function("resetKey") { () -> Bool in
      self.key.resetKey()
      return true
    }

    Function("wrap") { (plain: String) throws -> String in
      guard let data = Data(base64Encoded: plain) else { throw KeyFailedException("Bad input.") }
      do { return try self.key.wrap(data).base64EncodedString() } catch let e as KeyloKeyError { throw KeyloKeysModule.exception(e) }
    }

    Function("unwrap") { (wrapped: String) throws -> String in
      guard let data = Data(base64Encoded: wrapped) else { throw KeyFailedException("Bad input.") }
      do { return try self.key.unwrap(data).base64EncodedString() } catch let e as KeyloKeyError { throw KeyloKeysModule.exception(e) }
    }

    Function("copySecret") { (text: String, seconds: Int) -> Bool in
      let options: [UIPasteboard.OptionsKey: Any] = seconds > 0
        ? [.localOnly: true, .expirationDate: Date().addingTimeInterval(TimeInterval(seconds))]
        : [.localOnly: true]
      UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: options)
      self.copiedChangeCount = UIPasteboard.general.changeCount
      return true
    }

    Function("clearClipboardIfOurs") { () -> Bool in
      if self.copiedChangeCount >= 0 && UIPasteboard.general.changeCount == self.copiedChangeCount {
        UIPasteboard.general.setItems([], options: [:])
      }
      self.copiedChangeCount = -1
      return true
    }
  }

  private func scheduleLock(after seconds: Int) {
    endLockTask()
    // Background time to run the timer. If iOS would suspend the app first, lock a few seconds
    // before that; the expiration handler is the last resort.
    lockTask = UIApplication.shared.beginBackgroundTask(withName: "Keylo lock") { [weak self] in
      self?.sendEvent("onLockDue", [:])
      self?.endLockTask()
    }
    let remaining = UIApplication.shared.backgroundTimeRemaining
    let wait = remaining.isFinite ? min(Double(max(seconds, 0)), max(remaining - 5, 0)) : Double(max(seconds, 0))
    let work = DispatchWorkItem { [weak self] in self?.lockNow() }
    lockTimer = work
    DispatchQueue.main.asyncAfter(deadline: .now() + wait, execute: work)
  }

  private func lockNow() {
    sendEvent("onLockDue", [:])
    // Give the JS side a moment to drop the key before iOS suspends the app.
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in self?.endLockTask() }
  }

  private func endLockTask() {
    lockTimer?.cancel()
    lockTimer = nil
    if lockTask != .invalid {
      UIApplication.shared.endBackgroundTask(lockTask)
      lockTask = .invalid
    }
  }

  private static func exception(_ e: KeyloKeyError) -> Exception {
    switch e {
    case .canceled: return KeyCanceledException()
    case .unavailable(let message): return KeyUnavailableException(message)
    case .failed(let message): return KeyFailedException(message)
    }
  }
}
