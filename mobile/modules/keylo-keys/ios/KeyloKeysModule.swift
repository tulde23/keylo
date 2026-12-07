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
public class KeyloKeysModule: Module {
  private let key = KeyloHardwareKey()
  private var copiedChangeCount: Int = -1

  public func definition() -> ModuleDefinition {
    Name("KeyloKeys")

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

    AsyncFunction("authenticate") { (reason: String, promise: Promise) in
      self.key.authenticate(reason: reason) { result in
        switch result {
        case .success: promise.resolve(true)
        case .failure(let e): promise.reject(KeyloKeysModule.exception(e))
        }
      }
    }

    Function("endSession") {
      self.key.endSession()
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

  private static func exception(_ e: KeyloKeyError) -> Exception {
    switch e {
    case .canceled: return KeyCanceledException()
    case .unavailable(let message): return KeyUnavailableException(message)
    case .failed(let message): return KeyFailedException(message)
    }
  }
}
