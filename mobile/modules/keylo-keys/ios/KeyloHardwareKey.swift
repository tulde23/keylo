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
/// Biometrics only (Settings → Require biometrics): the key's access control is `.biometryCurrentSet`
/// instead of `.userPresence`, so the passcode can't open it, and enrolling or removing a face or
/// finger makes it unusable for good. Changing the choice makes a new key (`prepareKey`), the vault's
/// keys are wrapped again under it, then the old key is deleted (`commitKey`). The two keys live in
/// two slots: slot 0 (the original tag, passcode allowed) and slot 1 (biometrics only). Which one is
/// in use is kept in the App Group's defaults, shared with the extension; with nothing kept (a fresh
/// install) it's slot 0. While both exist, unwrapping tries the other when the one in use can't open
/// something, so an interrupted change still opens.
///
/// Sharing with the extension: both targets list `$(AppIdentifierPrefix)dev.keylo.app` first in
/// keychain-access-groups. That is the app's own default group (its application identifier), so keys
/// made before the extension existed are already in it. The vault lives in the App Group container;
/// the app moves it there from Application Support on its first run after the update.
final class KeyloHardwareKey {
  private static let baseName = "dev.keylo.app.vault-wrap"
  private static let biometricsKey = "keylo.biometricsOnly"
  private let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
  /// The Keychain group shared with the extension (Info.plist `KeyloKeychainGroup`), if set.
  private let accessGroup: String?
  /// The App Group shared with the extension (Info.plist `KeyloAppGroup`), if set.
  private let appGroup: String?
  private var context: LAContext?
  /// While the guard is being changed: the slot of the new key, which `wrap` uses.
  private var pendingSlot: Int?

  init(bundle: Bundle = .main) {
    accessGroup = KeyloHardwareKey.setting(bundle, "KeyloKeychainGroup")
    appGroup = KeyloHardwareKey.setting(bundle, "KeyloAppGroup")
  }

  // MARK: - Slots

  /// Shared with the extension through the App Group, where there is one.
  private var defaults: UserDefaults { appGroup.flatMap { UserDefaults(suiteName: $0) } ?? .standard }

  /// Whether the key in use opens only with biometrics (no passcode).
  var biometricsOnly: Bool { defaults.bool(forKey: KeyloHardwareKey.biometricsKey) }

  /// Slot 1 holds the biometrics-only key, slot 0 the one the passcode opens too.
  private var currentSlot: Int { biometricsOnly ? 1 : 0 }

  private func tag(_ slot: Int) -> Data { name(slot).data(using: .utf8)! }
  private func service(_ slot: Int) -> String { name(slot) }
  private func name(_ slot: Int) -> String { slot == 0 ? KeyloHardwareKey.baseName : "\(KeyloHardwareKey.baseName).\(slot)" }

  /// Makes a new key guarded by biometrics only (or not), for `wrap` to use until `commitKey` or
  /// `abortKey`. Call right after `authenticate(…, biometricsOnly: true)`.
  func prepareKey(biometricsOnly: Bool) throws {
    let slot = biometricsOnly ? 1 : 0
    if slot == currentSlot { throw KeyloKeyError.failed("Keylo's key already works that way.") }
    let enclave = useSecureEnclave()
    deleteKey(slot)
    if enclave {
      _ = try enclaveKey(slot: slot, create: true)
    } else {
      _ = try keychainKey(slot: slot, create: true)
    }
    pendingSlot = slot
  }

  /// The vault's keys are wrapped under the new key: use it from now on and delete the old one.
  func commitKey() {
    guard let slot = pendingSlot else { return }
    let old = currentSlot
    defaults.set(slot == 1, forKey: KeyloHardwareKey.biometricsKey)
    pendingSlot = nil
    deleteKey(old)
  }

  /// The change didn't happen: delete the new key, keep the old one.
  func abortKey() {
    guard let slot = pendingSlot else { return }
    pendingSlot = nil
    deleteKey(slot)
  }

  /// Starting a new vault in place of one whose key is gone: deletes the key in use (and any pending
  /// one), so the next wrap makes a fresh key. Only for a vault being replaced.
  func resetKey() {
    if let slot = pendingSlot { deleteKey(slot) }
    pendingSlot = nil
    deleteKey(currentSlot)
  }

  private func deleteKey(_ slot: Int) {
    SecItemDelete(scoped([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag(slot)]) as CFDictionary)
    SecItemDelete(scoped([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service(slot)]) as CFDictionary)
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
  /// follows doesn't ask again. Biometrics only (the key's setting, unless `biometricsOnly` says):
  /// Face ID or Touch ID, with no passcode button.
  func authenticate(reason: String, biometricsOnly: Bool? = nil, completion: @escaping (Result<Void, KeyloKeyError>) -> Void) {
    let ctx = LAContext()
    let strict = biometricsOnly ?? self.biometricsOnly
    ctx.localizedFallbackTitle = strict ? "" : "Use Passcode"
    let policy: LAPolicy = strict ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
    ctx.evaluatePolicy(policy, localizedReason: reason) { ok, error in
      if ok {
        self.context?.invalidate()
        self.context = ctx
        completion(.success(()))
      } else if let e = error as? LAError, [.userCancel, .systemCancel, .appCancel, .userFallback].contains(e.code) {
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
      if keychainKeyExists(currentSlot) || keychainKeyExists(1 - currentSlot) { return false }
      return SecureEnclave.isAvailable
    #endif
  }

  func wrap(_ plain: Data) throws -> Data {
    let slot = pendingSlot ?? currentSlot
    if useSecureEnclave() {
      let priv = try enclaveKey(slot: slot, create: true)
      guard let pub = SecKeyCopyPublicKey(priv) else { throw KeyloKeyError.failed("No public key.") }
      var err: Unmanaged<CFError>?
      guard let out = SecKeyCreateEncryptedData(pub, algorithm, plain as CFData, &err) else {
        throw KeyloKeyError.failed("Couldn't wrap: \(err!.takeRetainedValue())")
      }
      return out as Data
    }
    let key = try keychainKey(slot: slot, create: true)
    return try AES.GCM.seal(plain, using: key).combined!
  }

  /// Opens with the key in use; when that can't, with the other slot's key if there is one (a guard
  /// change in progress, or one interrupted after the vault's keys were wrapped again).
  func unwrap(_ wrapped: Data) throws -> Data {
    do {
      return try unwrap(wrapped, slot: currentSlot)
    } catch KeyloKeyError.canceled {
      throw KeyloKeyError.canceled
    } catch {
      let other = 1 - currentSlot
      guard keyExists(other), let out = try? unwrap(wrapped, slot: other) else { throw error }
      return out
    }
  }

  private func keyExists(_ slot: Int) -> Bool {
    let query = scoped([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag(slot)])
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    return status == errSecSuccess || status == errSecInteractionNotAllowed || keychainKeyExists(slot)
  }

  private func unwrap(_ wrapped: Data, slot: Int) throws -> Data {
    if useSecureEnclave() {
      let priv = try enclaveKey(slot: slot, create: false)
      var err: Unmanaged<CFError>?
      guard let out = SecKeyCreateDecryptedData(priv, algorithm, wrapped as CFData, &err) else {
        let e = err!.takeRetainedValue()
        throw KeyloKeyError.unavailable("The Secure Enclave refused: \(CFErrorGetCode(e)) \(e)")
      }
      return out as Data
    }
    let key = try keychainKey(slot: slot, create: false)
    do {
      return try AES.GCM.open(AES.GCM.SealedBox(combined: wrapped), using: key)
    } catch {
      throw KeyloKeyError.failed("Keylo's vault key didn't unwrap.")
    }
  }

  // MARK: - Secure Enclave

  /// The access control for a slot's key: biometrics only (and invalidated when they change), or
  /// Face ID, Touch ID or the passcode.
  private func presence(_ slot: Int) -> SecAccessControlCreateFlags { slot == 1 ? .biometryCurrentSet : .userPresence }

  private func enclaveKey(slot: Int, create: Bool) throws -> SecKey {
    let ctx = try authenticatedContext()
    let query = scoped([
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag(slot),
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
      nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, presence(slot)], &acErr)
    else { throw KeyloKeyError.failed("Couldn't describe the key's protection.") }
    let attributes = scoped([
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecUseAuthenticationContext as String: ctx,
      kSecPrivateKeyAttrs as String: scoped([
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag(slot),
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

  private func keychainKeyExists(_ slot: Int) -> Bool {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    let query = scoped([
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service(slot),
      kSecUseAuthenticationContext as String: ctx,
    ])
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    // An item behind user presence answers "interaction not allowed" when it exists.
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private func keychainKey(slot: Int, create: Bool) throws -> SymmetricKey {
    let ctx = try authenticatedContext()
    let query = scoped([
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service(slot),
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
      nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [presence(slot)], &acErr)
    else { throw KeyloKeyError.failed("Couldn't describe the key's protection.") }
    let key = SymmetricKey(size: .bits256)
    let raw = key.withUnsafeBytes { Data($0) }
    let add = scoped([
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service(slot),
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
