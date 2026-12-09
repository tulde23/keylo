// KeyloSafari: the app extension inside Keylo.app that Safari hands Keylo's web extension's messages
// to (browser.runtime.sendNativeMessage). Safari has no native messaging hosts, so this does what the
// `keylo` program does for Chrome, Edge and Firefox: it holds nothing and decides nothing, and passes
// each message on to the Keylo app, then the app's answer back.
//
// It runs sandboxed, so it reaches the Keylo app over a Unix socket in Keylo's app group container
// (keylo_platform::desktop_link::safari). Before it sends anything, it checks the process answering
// is the Keylo.app it's inside (its code signature meets that app's designated requirement), so a
// program that took the socket first gets nothing. The app checks the other way: it answers only the
// app extension inside its own bundle.
//
// Answered here: "open" starts Keylo. Every reply has the request's id and "ok"; when Keylo isn't
// running, "notRunning", as from `keylo`.

import AppKit
import Foundation
import SafariServices
import Security

private let appGroup = "8R4JRSZ8KB.io.github.tulde23.keylo"
private let maxReply = 1024 * 1024

@objc(SafariWebExtensionHandler)
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey]
        // A request can wait for you (Keylo's identity check), so never on the caller's thread.
        DispatchQueue.global(qos: .userInitiated).async {
            let response = NSExtensionItem()
            response.userInfo = [SFExtensionMessageKey: Relay.answer(message)]
            context.completeRequest(returningItems: [response], completionHandler: nil)
        }
    }
}

enum Relay {
    /// Keylo.app: this app extension is Keylo.app/Contents/PlugIns/KeyloSafari.appex.
    static var app: URL {
        Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    static func answer(_ message: Any?) -> [String: Any] {
        guard let request = message as? [String: Any], JSONSerialization.isValidJSONObject(request) else {
            return ["ok": false, "error": "Keylo didn't understand that request."]
        }
        let id = request["id"] ?? NSNull()
        var reply: [String: Any]
        if request["type"] as? String == "open" {
            reply = openApp()
        } else if let line = try? JSONSerialization.data(withJSONObject: request), let answer = send(line) {
            reply = (try? JSONSerialization.jsonObject(with: answer)) as? [String: Any] ?? ["ok": false, "error": "Keylo didn't answer."]
        } else {
            reply = ["ok": false, "notRunning": true, "error": "Keylo isn't open. Open Keylo, then try again."]
        }
        if reply["ok"] == nil { reply["ok"] = true }
        reply["id"] = id
        return reply
    }

    static func openApp() -> [String: Any] {
        let done = DispatchSemaphore(value: 0)
        var failure: Error?
        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        NSWorkspace.shared.openApplication(at: app, configuration: config) { _, error in
            failure = error
            done.signal()
        }
        _ = done.wait(timeout: .now() + 20)
        if let failure { return ["ok": false, "error": "Keylo didn't start: \(failure.localizedDescription)"] }
        return ["ok": true]
    }

    /// One request line to the Keylo app, and its answer. nil when it isn't running, or the process
    /// answering isn't the Keylo.app this is inside.
    static func send(_ line: Data) -> Data? {
        guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) else { return nil }
        let path = Array(dir.appendingPathComponent("keylo.sock").path.utf8)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        guard path.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in
            p.copyBytes(from: path)
            p[path.count] = 0
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard connected == 0, answeredByKeylo(fd) else { return nil }

        var out = line
        out.append(0x0A)
        let sent = out.withUnsafeBytes { p -> Bool in
            var at = 0
            while at < p.count {
                let n = write(fd, p.baseAddress! + at, p.count - at)
                if n <= 0 { return false }
                at += n
            }
            return true
        }
        guard sent else { return nil }

        var answer = Data()
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        while answer.count < maxReply {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            answer.append(contentsOf: buf[0..<n])
            if buf[n - 1] == 0x0A { break }
        }
        return answer.isEmpty ? nil : answer
    }

    /// Whether the process on the other end of `fd` is the Keylo.app this app extension is inside:
    /// its code meets that app's designated requirement (the same Developer ID and bundle id, or for
    /// a build signed on this Mac, the very same program).
    static func answeredByKeylo(_ fd: Int32) -> Bool {
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else { return false }
        let tokenData = withUnsafeBytes(of: &token) { Data($0) }

        var peer: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &peer) == errSecSuccess,
              let peer else { return false }
        var bundle: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &bundle) == errSecSuccess, let bundle else { return false }
        var requirement: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(bundle, [], &requirement) == errSecSuccess, let requirement else { return false }
        return SecCodeCheckValidity(peer, [], requirement) == errSecSuccess
    }
}
