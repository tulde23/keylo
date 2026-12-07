import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Why the hardware key refused, in words the app or the AutoFill extension shows.
enum KeyloKeyError: Error {
  /// The person canceled the Face ID / passcode prompt.
  case canceled
  /// Not authenticated, no passcode, or the key is missing.
  case unavailable(String)
  /// Anything else.
  case failed(String)
}

/// Keylo's hardware key and data folder on iOS, shared by the app (KeyloKeysModule) and the AutoFill
/// extension (mobile/targets/autofill, which gets a copy of this file at prebuild). Plain Swift: no
/// Expo or React Native here.
///
/// Where the phone has a Secure Enclave, a P-256 key made inside it (never exportable) whose use needs
/// Face ID, Touch ID or the passcode; Keylo's vault key is wrapped to it with ECIES (encrypting needs
/// only the public key). Where there's none (the Simulator), a random AES-256 key in the Keychain
/// behind the same check. Both this-device-only.
///
/// Sharing with the extension: both targets list `$(AppIdentifierPrefix)dev.keylo.app` first in
/// keychain-access-groups. That is the app's own default group (its application identifier), so keys
/// made before the extension existed are already in it. The vault lives in the App Group container;
/// the app moves it there from Application Support on its first run after the update.
final class KeyloHardwareKey {
  private let tag = "dev.keylo.app.vault-wrap".data(using: .utf8)!
  private let service = "dev.keylo.app.vault-wrap"
  private let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
  /// The Keychain group shared with the extension (Info.plist `KeyloKeychainGroup`), if set.
  private let accessGroup: String?
  /// The App Group shared with the extension (Info.plist `KeyloAppGroup`), if set.
  private let appGroup: String?
  private var context: LAContext?

  init(bundle: Bundle = .main) {
    accessGroup = KeyloHardwareKey.setting(bundle, "KeyloKeychainGroup")
    appGroup = KeyloHardwareKey.setting(bundle, "KeyloAppGroup")
  }

  /// An Info.plist value, ignoring one Xcode left unexpanded.
  private static func setting(_ bundle: Bundle, _ key: String) -> String? {
    guard let v = bundle.object(forInfoDictionaryKey: key) as? String, !v.isEmpty, !v.contains("$(") else { return nil }
    return v
  }

  var kind: String { useSecureEnclave() ? "ios-secure-enclave" : "ios-keychain" }

  static var isDeviceSecure: Bool { LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) }

  // MARK: - Folder

  /// Application Support/Keylo in the app's own container: where the vault lived before the extension.
  private static func legacyDir() throws -> URL {
    let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
    return base.appendingPathComponent("Keylo", isDirectory: true)
  }

  /// Keylo's folder in the App Group container, or nil without the App Group (an older build's
  /// entitlements, or a build without the extension).
  func sharedDir() -> URL? {
    guard let appGroup,
          let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
    else { return nil }
    return container
      .appendingPathComponent("Library/Application Support", isDirectory: true)
      .appendingPathComponent("Keylo", isDirectory: true)
  }

  private static func hasFiles(_ dir: URL) -> Bool {
    let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
    return !names.isEmpty
  }

  /// Keylo's folder, left out of backups (the key that opens it never leaves this phone). The app
  /// moves the vault into the shared container once; if that fails it keeps using the old folder, and
  /// tries again on the next launch. The extension never moves anything (it can't see the app's
  /// container): see `extensionDir`.
  func appDataDir() throws -> URL {
    let fm = FileManager.default
    let legacy = try KeyloHardwareKey.legacyDir()
    var dir = legacy
    if let shared = sharedDir() {
      if KeyloHardwareKey.hasFiles(legacy) && !KeyloHardwareKey.hasFiles(shared) {
        do {
          // An empty folder may be there (made by the extension before the app ever ran).
          if fm.fileExists(atPath: shared.path) { try fm.removeItem(at: shared) }
          try fm.createDirectory(at: shared.deletingLastPathComponent(), withIntermediateDirectories: true)
          try fm.moveItem(at: legacy, to: shared)
          dir = shared
        } catch {
          NSLog("Keylo: couldn't move the vault to the shared folder; keeping it in place: \(error)")
        }
      } else if !KeyloHardwareKey.hasFiles(legacy) {
        dir = shared
      } else {
        // Both have files: the shared one is the live vault (the move happened, then something wrote
        // the old folder again, which this build never does). Use the shared one; leave the other.
        dir = shared
      }
    }
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? dir.setResourceValues(values)
    return dir
  }

  /// The extension's view of the folder: the shared one, only if the app has put a vault there.
  func extensionDir() -> URL? {
    guard let shared = sharedDir(), KeyloHardwareKey.hasFiles(shared) else { return nil }
    return shared
  }

  // MARK: - Authentication

  /// Asks once (Face ID, Touch ID or the passcode) and keeps the evaluated context, so the unwrap that
  /// follows doesn't ask again.
  func authenticate(reason: String, completion: @escaping (Result<Void, KeyloKeyError>) -> Void) {
    let ctx = LAContext()
    ctx.localizedFallbackTitle = "Use Passcode"
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
      if ok {
        self.context?.invalidate()
        self.context = ctx
        completion(.success(()))
      } else if let e = error as? LAError, [.userCancel, .systemCancel, .appCancel].contains(e.code) {
        completion(.failure(.canceled))
      } else {
        completion(.failure(.unavailable(error?.localizedDescription ?? "Couldn't confirm it's you.")))
      }
    }
  }

  func endSession() {
    context?.invalidate()
    context = nil
  }

  private func authenticatedContext() throws -> LAContext {
    guard let ctx = context else {
      throw KeyloKeyError.unavailable("Unlock with Face ID, Touch ID or your passcode first.")
    }
    return ctx
  }

  /// The shared Keychain group on a query, where there is one.
  private func scoped(_ query: [String: Any]) -> [String: Any] {
    guard let accessGroup else { return query }
    var q = query
    q[kSecAttrAccessGroup as String] = accessGroup
    return q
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

  func wrap(_ plain: Data) throws -> Data {
    if useSecureEnclave() {
      let priv = try enclaveKey(create: true)
      guard let pub = SecKeyCopyPublicKey(priv) else { throw KeyloKeyError.failed("No public key.") }
      var err: Unmanaged<CFError>?
      guard let out = SecKeyCreateEncryptedData(pub, algorithm, plain as CFData, &err) else {
        throw KeyloKeyError.failed("Couldn't wrap: \(err!.takeRetainedValue())")
      }
      return out as Data
    }
    let key = try keychainKey(create: true)
    return try AES.GCM.seal(plain, using: key).combined!
  }

  func unwrap(_ wrapped: Data) throws -> Data {
    if useSecureEnclave() {
      let priv = try enclaveKey(create: false)
      var err: Unmanaged<CFError>?
      guard let out = SecKeyCreateDecryptedData(priv, algorithm, wrapped as CFData, &err) else {
        let e = err!.takeRetainedValue()
        throw KeyloKeyError.unavailable("The Secure Enclave refused: \(CFErrorGetCode(e)) \(e)")
      }
      return out as Data
    }
    let key = try keychainKey(create: false)
    do {
      return try AES.GCM.open(AES.GCM.SealedBox(combined: wrapped), using: key)
    } catch {
      throw KeyloKeyError.failed("Keylo's vault key didn't unwrap.")
    }
  }

  // MARK: - Secure Enclave

  private func enclaveKey(create: Bool) throws -> SecKey {
    let ctx = try authenticatedContext()
    let query = scoped([
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
      kSecUseAuthenticationContext as String: ctx,
    ])
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, let item { return (item as! SecKey) }
    if !create {
      throw KeyloKeyError.unavailable("This phone's key for Keylo is missing; the vault can't be opened here (\(status)).")
    }
    var acErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], &acErr)
    else { throw KeyloKeyError.failed("Couldn't describe the key's protection.") }
    let attributes = scoped([
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecUseAuthenticationContext as String: ctx,
      kSecPrivateKeyAttrs as String: scoped([
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag,
        kSecAttrAccessControl as String: access,
      ]),
    ])
    var err: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &err) else {
      throw KeyloKeyError.failed("The Secure Enclave couldn't make Keylo's key: \(err!.takeRetainedValue())")
    }
    return key
  }

  // MARK: - Keychain fallback (no Secure Enclave)

  private func keychainKeyExists() -> Bool {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let query = scoped([
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecUseAuthenticationContext as String: ctx,
    ])
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    // An item behind user presence answers "interaction not allowed" when it exists.
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private func keychainKey(create: Bool) throws -> SymmetricKey {
    let ctx = try authenticatedContext()
    let query = scoped([
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecReturnData as String: true,
      kSecUseAuthenticationContext as String: ctx,
    ])
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, let data = item as? Data { return SymmetricKey(data: data) }
    if status != errSecItemNotFound || !create {
      throw KeyloKeyError.unavailable("The Keychain refused Keylo's key (\(status)).")
    }
    var acErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.userPresence], &acErr)
    else { throw KeyloKeyError.failed("Couldn't describe the key's protection.") }
    let key = SymmetricKey(size: .bits256)
    let raw = key.withUnsafeBytes { Data($0) }
    let add = scoped([
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: "vault-wrap",
      kSecValueData as String: raw,
      kSecAttrAccessControl as String: access,
      kSecUseAuthenticationContext as String: ctx,
    ])
    let added = SecItemAdd(add as CFDictionary, nil)
    guard added == errSecSuccess else { throw KeyloKeyError.failed("The Keychain couldn't keep Keylo's key (\(added)).") }
    return key
  }
}
