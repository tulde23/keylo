// KeyloSafari: the app extension inside Keylo.app that Safari hands Keylo's web extension's messages
// to (browser.runtime.sendNativeMessage). Safari has no native messaging hosts, so this does what the
// `keylo` program does for Chrome, Edge and Firefox: it holds nothing and decides nothing, and passes
// each message on to the Keylo app, then the app's answer back.
//
// It runs sandboxed, so it reaches the Keylo app over a Unix socket in Keylo's app group container
// (keylo_platform::desktop_link::safari). Before it sends anything, it checks the process answering
// is the Keylo.app it's inside (signed by the same team, with Keylo's bundle id, as the kernel
// tells it), so a program that took the socket first gets nothing. The app checks the other way: it answers only the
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

    /// Whether the process on the other end of `fd` is the Keylo.app this app extension is inside.
    /// Signed with a team (every release): the kernel says its signature is valid and not ad hoc,
    /// with this app extension's team and Keylo's bundle id. The kernel checked that signature when
    /// Keylo started, and only Apple's certificate for a team gives a program its team id. Asking it
    /// reads no file: Safari's sandbox can't read Keylo.app when it's in your home folder
    /// (~/Applications). A build signed on this Mac has no team: its code must meet Keylo.app's
    /// designated requirement, the very same program, which needs Keylo.app readable.
    static func answeredByKeylo(_ fd: Int32) -> Bool {
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else { return false }

        if let team = Signing.text(Signing.teamID, of: getpid()) {
            guard let keylo = keyloBundleID else { return false }
            // The process id is the audit token's 6th word; the token itself guards against its reuse.
            let pid = pid_t(bitPattern: token.val.5)
            var status: UInt32 = 0
            guard csops_audittoken(pid, Signing.status, &status, MemoryLayout<UInt32>.size, &token) == 0,
                  status & Signing.valid != 0, status & Signing.adhoc == 0 else { return false }
            return Signing.text(Signing.teamID, of: pid, &token) == team
                && Signing.text(Signing.identity, of: pid, &token) == keylo
        }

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

    /// Keylo.app's bundle id: this app extension's, without ".safari".
    static var keyloBundleID: String? {
        guard let mine = Bundle.main.bundleIdentifier, mine.hasSuffix(".safari") else { return nil }
        return String(mine.dropLast(".safari".count))
    }
}

// The kernel's record of a process's code signature (xnu's csops; <sys/codesign.h> isn't in the SDK).
@_silgen_name("csops")
private func csops(_ pid: pid_t, _ ops: UInt32, _ buf: UnsafeMutableRawPointer?, _ size: Int) -> Int32
@_silgen_name("csops_audittoken")
private func csops_audittoken(_ pid: pid_t, _ ops: UInt32, _ buf: UnsafeMutableRawPointer?, _ size: Int,
                              _ token: UnsafeMutablePointer<audit_token_t>?) -> Int32

enum Signing {
    static let status: UInt32 = 0      // CS_OPS_STATUS
    static let identity: UInt32 = 11   // CS_OPS_IDENTITY
    static let teamID: UInt32 = 14     // CS_OPS_TEAMID
    static let valid: UInt32 = 0x1     // CS_VALID
    static let adhoc: UInt32 = 0x2     // CS_ADHOC

    /// A text the kernel keeps for `pid`'s signature (after an 8-byte header), or nil.
    static func text(_ op: UInt32, of pid: pid_t, _ token: UnsafeMutablePointer<audit_token_t>? = nil) -> String? {
        var buf = [UInt8](repeating: 0, count: 1024)
        let rc = buf.withUnsafeMutableBytes { raw in
            token.map { csops_audittoken(pid, op, raw.baseAddress, raw.count, $0) } ?? csops(pid, op, raw.baseAddress, raw.count)
        }
        guard rc == 0, let end = buf[8...].firstIndex(of: 0), end > 8 else { return nil }
        return String(decoding: buf[8..<end], as: UTF8.self)
    }
}
