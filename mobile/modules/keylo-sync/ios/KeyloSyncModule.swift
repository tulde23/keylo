import ExpoModulesCore
import Foundation
import UIKit
import UniformTypeIdentifiers

final class SyncFolderException: GenericException<String> {
  override var code: String { "E_SYNC_FOLDER" }
  override var reason: String { param }
}

final class SyncCanceledException: Exception {
  override var code: String { "E_SYNC_CANCELED" }
  override var reason: String { "Canceled." }
}

/// A file in the sync folder, as the app's snapshot lists it.
struct FolderFile: Record {
  @Field var name: String = ""
  @Field var version: String = ""
  @Field var size: Double = 0
}

struct PickedFolder: Record {
  /// A security-scoped bookmark to the folder, base64: kept by the app to reach it again.
  @Field var bookmark: String = ""
  @Field var name: String = ""
}

/// Keylo's sync folder on iOS: a folder picked in the Files app (iCloud Drive, or Google Drive's or
/// any other File Provider), reached again through a security-scoped bookmark.
///
/// Every call resolves the bookmark and holds the folder's security scope only while it runs.
/// Reads and writes go through NSFileCoordinator, so they never race the file provider's own
/// syncing, and files iCloud has evicted (only a placeholder on this phone) are downloaded first.
///
/// A folder the person picked needs no iCloud entitlement: the picker hands the app a
/// security-scoped URL, and the bookmark keeps that grant. (An iCloud container entitlement is for
/// an app's own ubiquity container, which Keylo doesn't use.)
public class KeyloSyncModule: Module {
  private var picker: FolderPicker?

  public func definition() -> ModuleDefinition {
    Name("KeyloSync")

    /// Shows the Files folder picker. Resolves to the folder's bookmark and name.
    AsyncFunction("pickFolder") { (promise: Promise) in
      guard let presenter = self.appContext?.utilities?.currentViewController() else {
        promise.reject(SyncFolderException("Keylo isn't on screen."))
        return
      }
      let picker = FolderPicker { [weak self] url in
        self?.picker = nil
        guard let url else {
          promise.reject(SyncCanceledException())
          return
        }
        do {
          promise.resolve(try Self.bookmark(for: url))
        } catch {
          promise.reject(SyncFolderException("Keylo can't keep access to that folder: \(error.localizedDescription)"))
        }
      }
      self.picker = picker
      picker.present(from: presenter)
    }.runOnQueue(.main)

    /// Resolves a bookmark: the folder's current name, and a fresh bookmark when the old one is stale
    /// (the app saves it).
    AsyncFunction("resolveFolder") { (bookmark: String) throws -> PickedFolder in
      let (url, stale) = try Self.resolve(bookmark)
      let accessing = url.startAccessingSecurityScopedResource()
      defer { if accessing { url.stopAccessingSecurityScopedResource() } }
      if stale {
        return try Self.bookmark(for: url)
      }
      let out = PickedFolder()
      out.bookmark = bookmark
      out.name = url.lastPathComponent
      return out
    }

    /// The files directly in `dir` ("" for the folder itself), downloading any that iCloud evicted
    /// (waiting up to `waitSeconds` for them). Throws when the folder isn't there.
    AsyncFunction("list") { (bookmark: String, dir: String, waitSeconds: Double) throws -> [FolderFile] in
      try Self.withFolder(bookmark) { root in
        let url = Self.child(root, dir)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue else {
          throw SyncFolderException("The sync folder has no \(dir.isEmpty ? "files" : dir) folder.")
        }
        try Self.downloadEvicted(in: url, wait: waitSeconds)
        var files: [FolderFile] = []
        var coordError: NSError?
        var listError: Error?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [.immediatelyAvailableMetadataOnly], error: &coordError) { dirURL in
          do {
            let keys: [URLResourceKey] = [.isRegularFileKey, .contentModificationDateKey, .fileSizeKey]
            for item in try FileManager.default.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: keys, options: []) {
              let v = try item.resourceValues(forKeys: Set(keys))
              guard v.isRegularFile == true else { continue }
              let name = item.lastPathComponent
              // An evicted file not yet downloaded (older iCloud Drive): ".name.icloud".
              if name.hasPrefix(".") && name.hasSuffix(".icloud") { continue }
              let f = FolderFile()
              f.name = name
              f.size = Double(v.fileSize ?? 0)
              f.version = "\(v.contentModificationDate?.timeIntervalSince1970 ?? 0)-\(v.fileSize ?? 0)"
              files.append(f)
            }
          } catch {
            listError = error
          }
        }
        if let e = coordError ?? listError {
          throw SyncFolderException("Couldn't read the sync folder: \(e.localizedDescription)")
        }
        return files
      }
    }

    /// A file's content, base64; null when there's none.
    AsyncFunction("read") { (bookmark: String, path: String) throws -> String? in
      try Self.withFolder(bookmark) { root in
        let url = Self.child(root, path)
        var coordError: NSError?
        var result: Result<Data?, Error> = .success(nil)
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordError) { readURL in
          if !FileManager.default.fileExists(atPath: readURL.path) {
            result = .success(nil)
            return
          }
          result = Result { try Data(contentsOf: readURL) }
        }
        if let e = coordError {
          // Coordinating a file that isn't there fails on some providers: that's "no file".
          if !FileManager.default.fileExists(atPath: url.path) { return nil }
          throw SyncFolderException("Couldn't read \(path): \(e.localizedDescription)")
        }
        return try result.get()?.base64EncodedString()
      }
    }

    /// Replaces a file whole (atomically), making its folder.
    AsyncFunction("write") { (bookmark: String, path: String, base64: String) throws in
      guard let data = Data(base64Encoded: base64) else { throw SyncFolderException("Bad data for \(path).") }
      try Self.withFolder(bookmark) { root in
        let url = Self.child(root, path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var coordError: NSError?
        var writeError: Error?
        NSFileCoordinator().coordinate(writingItemAt: url, options: [.forReplacing], error: &coordError) { writeURL in
          do { try data.write(to: writeURL, options: [.atomic]) } catch { writeError = error }
        }
        if let e = coordError ?? writeError {
          throw SyncFolderException("Couldn't write \(path): \(e.localizedDescription)")
        }
      }
    }

    /// Removes a file; false when there was none.
    AsyncFunction("remove") { (bookmark: String, path: String) throws -> Bool in
      try Self.withFolder(bookmark) { root in
        let url = Self.child(root, path)
        guard FileManager.default.fileExists(atPath: url.path) else { return false }
        var coordError: NSError?
        var removeError: Error?
        NSFileCoordinator().coordinate(writingItemAt: url, options: [.forDeleting], error: &coordError) { deleteURL in
          do { try FileManager.default.removeItem(at: deleteURL) } catch { removeError = error }
        }
        if let e = coordError ?? removeError {
          throw SyncFolderException("Couldn't remove \(path): \(e.localizedDescription)")
        }
        return true
      }
    }

    AsyncFunction("createDir") { (bookmark: String, dir: String) throws in
      try Self.withFolder(bookmark) { root in
        let url = Self.child(root, dir)
        var coordError: NSError?
        var makeError: Error?
        NSFileCoordinator().coordinate(writingItemAt: url, options: [], error: &coordError) { dirURL in
          do { try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true) } catch { makeError = error }
        }
        if let e = coordError ?? makeError {
          throw SyncFolderException("Couldn't make \(dir): \(e.localizedDescription)")
        }
      }
    }
  }

  // MARK: - Bookmarks and paths

  static func bookmark(for url: URL) throws -> PickedFolder {
    let accessing = url.startAccessingSecurityScopedResource()
    defer { if accessing { url.stopAccessingSecurityScopedResource() } }
    // On iOS a bookmark made while the scope is held is security-scoped (`.withSecurityScope` is a
    // macOS option).
    let data = try url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil)
    let out = PickedFolder()
    out.bookmark = data.base64EncodedString()
    out.name = url.lastPathComponent
    return out
  }

  static func resolve(_ bookmark: String) throws -> (URL, Bool) {
    guard let data = Data(base64Encoded: bookmark) else { throw SyncFolderException("The saved sync folder is damaged. Choose it again.") }
    var stale = false
    do {
      let url = try URL(resolvingBookmarkData: data, options: [], relativeTo: nil, bookmarkDataIsStale: &stale)
      return (url, stale)
    } catch {
      throw SyncFolderException("Keylo can't reach the sync folder any more (\(error.localizedDescription)). Choose it again in Settings → Sync.")
    }
  }

  /// Runs `body` with the folder's security scope held.
  static func withFolder<T>(_ bookmark: String, _ body: (URL) throws -> T) throws -> T {
    let (url, _) = try resolve(bookmark)
    let accessing = url.startAccessingSecurityScopedResource()
    defer { if accessing { url.stopAccessingSecurityScopedResource() } }
    return try body(url)
  }

  static func child(_ root: URL, _ rel: String) -> URL {
    rel.split(separator: "/").reduce(root) { $0.appendingPathComponent(String($1)) }
  }

  /// Starts downloading every evicted iCloud file in `dir` and waits (up to `wait` seconds) until
  /// they're current. Files from other providers download when read (coordinated reads materialize
  /// them).
  static func downloadEvicted(in dir: URL, wait: Double) throws {
    let fm = FileManager.default
    guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isUbiquitousItemKey, .ubiquitousItemDownloadingStatusKey], options: []) else { return }
    var waiting: [URL] = []
    for item in items {
      var target = item
      let name = item.lastPathComponent
      if name.hasPrefix(".") && name.hasSuffix(".icloud") {
        // ".name.icloud" stands for "name".
        target = dir.appendingPathComponent(String(name.dropFirst().dropLast(".icloud".count)))
      }
      guard let v = try? target.resourceValues(forKeys: [.isUbiquitousItemKey, .ubiquitousItemDownloadingStatusKey]),
            v.isUbiquitousItem == true,
            v.ubiquitousItemDownloadingStatus != .current else { continue }
      try? fm.startDownloadingUbiquitousItem(at: target)
      waiting.append(target)
    }
    let deadline = Date().addingTimeInterval(wait)
    while !waiting.isEmpty && Date() < deadline {
      Thread.sleep(forTimeInterval: 0.25)
      waiting.removeAll { url in
        var u = url
        u.removeAllCachedResourceValues()
        return (try? u.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey]))?.ubiquitousItemDownloadingStatus == .current
      }
    }
  }
}

/// UIDocumentPickerViewController in folder mode.
final class FolderPicker: NSObject, UIDocumentPickerDelegate {
  private let done: (URL?) -> Void
  private var finished = false

  init(done: @escaping (URL?) -> Void) {
    self.done = done
  }

  func present(from presenter: UIViewController) {
    let picker = UIDocumentPickerViewController(forOpeningContentTypes: [UTType.folder], asCopy: false)
    picker.allowsMultipleSelection = false
    picker.delegate = self
    presenter.present(picker, animated: true)
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    finish(urls.first)
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    finish(nil)
  }

  private func finish(_ url: URL?) {
    guard !finished else { return }
    finished = true
    done(url)
  }
}
