import CryptoKit
import ExpoModulesCore
import Foundation
import LocalAuthentication
import Security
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

/// Keylo's hardware key on iOS. Where the phone has a Secure Enclave, a P-256 key made inside it
/// (never exportable) whose use needs Face ID, Touch ID or the passcode; Keylo's vault key is
/// wrapped to it with ECIES (encrypting needs only the public key). Where there's none (the
/// Simulator), a random AES-256 key in the Keychain behind the same check. Both this-device-only.
///
/// `authenticate` asks the person once and keeps the evaluated LAContext, so the unwrap that follows
/// (and the files key's) doesn't ask again; `endSession` drops it.
///
/// Also the clipboard: copies are local-only (no Universal Clipboard) and expire.
public class KeyloKeysModule: Module {
  private let tag = "dev.keylo.app.vault-wrap".data(using: .utf8)!
  private let service = "dev.keylo.app.vault-wrap"
  private let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
  private var context: LAContext?
  private var copiedChangeCount: Int = -1

  public func definition() -> ModuleDefinition {
    Name("KeyloKeys")

    Function("kind") { () -> String in
      self.useSecureEnclave() ? "ios-secure-enclave" : "ios-keychain"
    }

    /// Keylo's folder: Application Support/Keylo, left out of backups (the key that opens it never
    /// leaves this phone).
    Function("dataDir") { () throws -> String in
      let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      var dir = base.appendingPathComponent("Keylo", isDirectory: true)
      try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try? dir.setResourceValues(values)
      return dir.path
    }

    Function("isDeviceSecure") { () -> Bool in
      LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    AsyncFunction("authenticate") { (reason: String, promise: Promise) in
      let ctx = LAContext()
      ctx.localizedFallbackTitle = "Use Passcode"
      ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
        if ok {
          self.context?.invalidate()
          self.context = ctx
          promise.resolve(true)
        } else if let e = error as? LAError, [.userCancel, .systemCancel, .appCancel].contains(e.code) {
          promise.reject(KeyCanceledException())
        } else {
          promise.reject(KeyUnavailableException(error?.localizedDescription ?? "Couldn't confirm it's you."))
        }
      }
    }

    Function("endSession") {
      self.context?.invalidate()
      self.context = nil
    }

    Function("wrap") { (plain: String) throws -> String in
      guard let data = Data(base64Encoded: plain) else { throw KeyFailedException("Bad input.") }
      return try self.wrap(data).base64EncodedString()
    }

    Function("unwrap") { (wrapped: String) throws -> String in
      guard let data = Data(base64Encoded: wrapped) else { throw KeyFailedException("Bad input.") }
      return try self.unwrap(data).base64EncodedString()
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

  // MARK: - Which key

  /// The Secure Enclave, unless a Keychain fallback key already exists (made where there was none).
  /// Never on the Simulator: CryptoKit reports an enclave there, but keys behind an access control
  /// can't be made ("not supported on iOS Simulator").
  private func useSecureEnclave() -> Bool {
    #if targetEnvironment(simulator)
      return false
    #else
      if keychainKeyExists() { return false }
      return SecureEnclave.isAvailable
    #endif
  }

  private func authenticatedContext() throws -> LAContext {
    guard let ctx = context else {
      throw KeyUnavailableException("Unlock with Face ID, Touch ID or your passcode first.")
    }
    return ctx
  }

  private func wrap(_ plain: Data) throws -> Data {
    if useSecureEnclave() {
      let priv = try enclaveKey(create: true)
      guard let pub = SecKeyCopyPublicKey(priv) else { throw KeyFailedException("No public key.") }
      var err: Unmanaged<CFError>?
      guard let out = SecKeyCreateEncryptedData(pub, algorithm, plain as CFData, &err) else {
        throw KeyFailedException("Couldn't wrap: \(err!.takeRetainedValue())")
      }
      return out as Data
    }
    let key = try keychainKey(create: true)
    return try AES.GCM.seal(plain, using: key).combined!
  }

  private func unwrap(_ wrapped: Data) throws -> Data {
    if useSecureEnclave() {
      let priv = try enclaveKey(create: false)
      var err: Unmanaged<CFError>?
      guard let out = SecKeyCreateDecryptedData(priv, algorithm, wrapped as CFData, &err) else {
        let e = err!.takeRetainedValue()
        throw KeyUnavailableException("The Secure Enclave refused: \(CFErrorGetCode(e)) \(e)")
      }
      return out as Data
    }
    let key = try keychainKey(create: false)
    do {
      return try AES.GCM.open(AES.GCM.SealedBox(combined: wrapped), using: key)
    } catch {
      throw KeyFailedException("Keylo's vault key didn't unwrap.")
    }
  }

  // MARK: - Secure Enclave

  private func enclaveKey(create: Bool) throws -> SecKey {
    let ctx = try authenticatedContext()
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
      kSecUseAuthenticationContext as String: ctx,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, let item { return (item as! SecKey) }
    if !create {
      throw KeyUnavailableException("This phone's key for Keylo is missing; the vault can't be opened here (\(status)).")
    }
    var acErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], &acErr)
    else { throw KeyFailedException("Couldn't describe the key's protection.") }
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecUseAuthenticationContext as String: ctx,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag,
        kSecAttrAccessControl as String: access,
      ],
    ]
    var err: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &err) else {
      throw KeyFailedException("The Secure Enclave couldn't make Keylo's key: \(err!.takeRetainedValue())")
    }
    return key
  }

  // MARK: - Keychain fallback (no Secure Enclave)

  private func keychainKeyExists() -> Bool {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecUseAuthenticationContext as String: ctx,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    // An item behind user presence answers "interaction not allowed" when it exists.
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private func keychainKey(create: Bool) throws -> SymmetricKey {
    let ctx = try authenticatedContext()
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecReturnData as String: true,
      kSecUseAuthenticationContext as String: ctx,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, let data = item as? Data { return SymmetricKey(data: data) }
    if status != errSecItemNotFound || !create {
      throw KeyUnavailableException("The Keychain refused Keylo's key (\(status)).")
    }
    var acErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.userPresence], &acErr)
    else { throw KeyFailedException("Couldn't describe the key's protection.") }
    let key = SymmetricKey(size: .bits256)
    let raw = key.withUnsafeBytes { Data($0) }
    let add: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: "vault-wrap",
      kSecValueData as String: raw,
      kSecAttrAccessControl as String: access,
      kSecUseAuthenticationContext as String: ctx,
    ]
    let added = SecItemAdd(add as CFDictionary, nil)
    guard added == errSecSuccess else { throw KeyFailedException("The Keychain couldn't keep Keylo's key (\(added)).") }
    return key
  }
}
