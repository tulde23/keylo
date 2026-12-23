// KeyloAutoFill: the app extension inside Keylo.app that makes Keylo one of the Mac's password AutoFill
// providers (System Settings → General → AutoFill & Passwords). When you're in a sign-in field in
// Safari or another app and choose Keylo, macOS opens this sheet and tells it which website the
// field is for (a "service identifier"). It holds nothing and decides nothing: it asks the Keylo
// app (through KeyloLink, ../KeyloLink.swift) for the logins saved for that site, and for the one
// you pick, which the app gives only after its identity check (Touch ID). The app answers only the
// AutoFill extension inside its own bundle, and lists only logins saved for the site macOS named.

import AppKit
import AuthenticationServices

@objc(CredentialProviderViewController)
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var services: [[String: String]] = []
    private let heading = NSTextField(labelWithString: "Keylo")
    private let message = NSTextField(wrappingLabelWithString: "")
    private let rows = NSStackView()
    private let scroll = NSScrollView()
    private let action = NSButton(title: "", target: nil, action: nil)
    private let spinner = NSProgressIndicator()
    private var busy = false

    override func loadView() {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 340))
        heading.font = .boldSystemFont(ofSize: 15)
        message.textColor = .secondaryLabelColor
        message.preferredMaxLayoutWidth = 340

        rows.orientation = .vertical
        rows.alignment = .leading
        rows.spacing = 6
        let documentView = FlippedView()
        documentView.translatesAutoresizingMaskIntoConstraints = false
        rows.translatesAutoresizingMaskIntoConstraints = false
        documentView.addSubview(rows)
        scroll.documentView = documentView
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false

        action.bezelStyle = .rounded
        action.keyEquivalent = "\r"
        action.target = self
        action.action = #selector(runAction)
        action.isHidden = true
        let cancel = NSButton(title: "Cancel", target: self, action: #selector(cancelRequest))
        cancel.bezelStyle = .rounded
        cancel.keyEquivalent = "\u{1b}"
        let buttons = NSStackView(views: [spinner, NSView(), cancel, action])
        buttons.orientation = .horizontal

        let column = NSStackView(views: [heading, message, scroll, buttons])
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 10
        column.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        column.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(column)
        NSLayoutConstraint.activate([
            column.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            column.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            column.topAnchor.constraint(equalTo: root.topAnchor),
            column.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            scroll.widthAnchor.constraint(equalTo: column.widthAnchor, constant: -32),
            scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 180),
            buttons.widthAnchor.constraint(equalTo: column.widthAnchor, constant: -32),
            rows.leadingAnchor.constraint(equalTo: documentView.leadingAnchor),
            rows.trailingAnchor.constraint(equalTo: documentView.trailingAnchor),
            rows.topAnchor.constraint(equalTo: documentView.topAnchor),
            rows.bottomAnchor.constraint(equalTo: documentView.bottomAnchor),
            documentView.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
        ])
        view = root
        preferredContentSize = root.frame.size
    }

    // MARK: what macOS asks for

    /// You chose Keylo in a sign-in field: list the logins for its site.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        services = serviceIdentifiers.map { ["kind": $0.type == .URL ? "url" : "domain", "id": $0.identifier] }
        let site = serviceIdentifiers.first.map { host(of: $0.identifier) } ?? ""
        heading.stringValue = site.isEmpty ? "Keylo" : "Keylo: \(site)"
        load()
    }

    /// Keylo doesn't put its logins in the Mac's AutoFill suggestions, so macOS shouldn't ask for one
    /// without showing this sheet; if it does, show the sheet.
    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    @objc private func cancelRequest() {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
    }

    // MARK: talking to Keylo

    private enum Next { case retry, unlock, open }
    private var next: Next = .retry

    private func load() {
        ask(["type": "autofill-logins", "services": services]) { [weak self] reply in
            self?.show(reply)
        }
    }

    private func show(_ reply: [String: Any]) {
        rows.arrangedSubviews.forEach { $0.removeFromSuperview() }
        if reply["notRunning"] as? Bool == true {
            return say("Keylo isn't open.", then: .open, "Open Keylo")
        }
        if reply["locked"] as? Bool == true {
            let verifier = reply["verifier"] as? String ?? "Touch ID"
            return say("Keylo is locked. Unlock it to see your logins for this site.", then: .unlock, "Unlock with \(verifier)")
        }
        if reply["ok"] as? Bool == false {
            return say(reply["error"] as? String ?? "Keylo couldn't answer.", then: .retry, "Try Again")
        }
        if reply["flagged"] as? Bool == true {
            return say("Keylo flagged this site as one that may be imitating another. To fill here anyway, use Keylo's browser extension, which asks you first.", then: nil)
        }
        if reply["noSite"] as? Bool == true {
            return say("This app didn't say which website its sign-in is for, so Keylo can't tell which login fits. Copy it from the Keylo app instead.", then: nil)
        }
        let logins = reply["logins"] as? [[String: Any]] ?? []
        if logins.isEmpty {
            return say("No saved login for this site.", then: nil)
        }
        say(logins.count == 1 ? "Choose your login:" : "Choose one of your \(logins.count) logins:", then: nil)
        for login in logins {
            guard let name = login["name"] as? String else { continue }
            let title = login["title"] as? String ?? name
            let user = login["username"] as? String ?? ""
            let button = NSButton(title: user.isEmpty ? title : "\(title)  —  \(user)", target: self, action: #selector(pick(_:)))
            button.bezelStyle = .rounded
            button.alignment = .left
            button.identifier = NSUserInterfaceItemIdentifier(name)
            button.toolTip = [name, login["related"] as? Bool == true ? "saved for a site that shares this sign-in" : nil].compactMap { $0 }.joined(separator: ", ")
            button.translatesAutoresizingMaskIntoConstraints = false
            rows.addArrangedSubview(button)
            button.widthAnchor.constraint(equalTo: rows.widthAnchor).isActive = true
        }
        if logins.count == 1, let only = rows.arrangedSubviews.first as? NSButton {
            view.window?.makeFirstResponder(only)
        }
    }

    @objc private func pick(_ sender: NSButton) {
        guard !busy, let name = sender.identifier?.rawValue else { return }
        message.stringValue = "Confirm in Keylo…"
        ask(["type": "autofill-fill", "name": name, "services": services]) { [weak self] reply in
            guard let self else { return }
            if reply["ok"] as? Bool == true, let password = reply["password"] as? String {
                let credential = ASPasswordCredential(user: reply["username"] as? String ?? "", password: password)
                self.extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            } else {
                self.show(reply)
            }
        }
    }

    @objc private func runAction() {
        switch next {
        case .retry: load()
        case .unlock:
            message.stringValue = "Confirm in Keylo…"
            ask(["type": "autofill-unlock"]) { [weak self] reply in
                if reply["ok"] as? Bool == true { self?.load() } else { self?.show(reply) }
            }
        case .open:
            message.stringValue = "Opening Keylo…"
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let opened = KeyloLink.openApp()
                // Keylo takes a moment to start answering.
                Thread.sleep(forTimeInterval: opened["ok"] as? Bool == true ? 2 : 0)
                DispatchQueue.main.async { [weak self] in self?.load() }
            }
        }
    }

    private func say(_ text: String, then: Next?, _ label: String = "") {
        message.stringValue = text
        if let then {
            next = then
            action.title = label
            action.isHidden = false
        } else {
            action.isHidden = true
        }
    }

    /// One request to the Keylo app, off the main thread (it can wait for Touch ID); the answer on it.
    private func ask(_ request: [String: Any], _ done: @escaping ([String: Any]) -> Void) {
        busy = true
        spinner.startAnimation(nil)
        action.isEnabled = false
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var reply: [String: Any] = ["ok": false, "notRunning": true]
            if let line = try? JSONSerialization.data(withJSONObject: request), let answer = KeyloLink.send(line) {
                reply = (try? JSONSerialization.jsonObject(with: answer)) as? [String: Any] ?? ["ok": false, "error": "Keylo didn't answer."]
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.busy = false
                self.spinner.stopAnimation(nil)
                self.action.isEnabled = true
                done(reply)
            }
        }
    }

    private func host(of identifier: String) -> String {
        URL(string: identifier)?.host ?? identifier
    }
}

/// Lists start at the top of the scroll view.
private final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}
