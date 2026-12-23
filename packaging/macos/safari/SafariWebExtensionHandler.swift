// KeyloSafari: the app extension inside Keylo.app that Safari hands Keylo's web extension's messages
// to (browser.runtime.sendNativeMessage). Safari has no native messaging hosts, so this does what the
// `keylo` program does for Chrome, Edge and Firefox: it holds nothing and decides nothing, and passes
// each message on to the Keylo app, then the app's answer back.
//
// It runs sandboxed, so it reaches the Keylo app through KeyloLink (../KeyloLink.swift): a socket
// in Keylo's app group container, answered only by the Keylo.app it's inside.
//
// Answered here: "open" starts Keylo. Every reply has the request's id and "ok"; when Keylo isn't
// running, "notRunning", as from `keylo`.

import AppKit
import Foundation
import SafariServices
import Security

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
    static func answer(_ message: Any?) -> [String: Any] {
        guard let request = message as? [String: Any], JSONSerialization.isValidJSONObject(request) else {
            return ["ok": false, "error": "Keylo didn't understand that request."]
        }
        let id = request["id"] ?? NSNull()
        var reply: [String: Any]
        if request["type"] as? String == "open" {
            reply = KeyloLink.openApp()
        } else if let line = try? JSONSerialization.data(withJSONObject: request), let answer = KeyloLink.send(line) {
            reply = (try? JSONSerialization.jsonObject(with: answer)) as? [String: Any] ?? ["ok": false, "error": "Keylo didn't answer."]
        } else {
            reply = ["ok": false, "notRunning": true, "error": "Keylo isn't open. Open Keylo, then try again."]
        }
        if reply["ok"] == nil { reply["ok"] = true }
        reply["id"] = id
        return reply
    }
}
