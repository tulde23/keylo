import UIKit

/// Hides Keylo's screen whenever it isn't the active app: in the app switcher, in the snapshot iOS
/// takes for it, and behind Control Center or a system prompt. A plain cover with Keylo's icon goes
/// over every window when the app resigns active, and comes off when it's active again.
final class KeyloPrivacyCover {
  static let shared = KeyloPrivacyCover()

  private var started = false
  private var covers: [UIView] = []

  func start() {
    guard !started else { return }
    started = true
    let center = NotificationCenter.default
    center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in self?.show() }
    center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in self?.show() }
    center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in self?.hide() }
  }

  private func show() {
    guard covers.isEmpty else { return }
    let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap { $0.windows }
    for window in windows where !window.isHidden {
      let cover = UIView(frame: window.bounds)
      cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      cover.backgroundColor = .systemBackground
      let mark = UIImageView(image: UIImage(systemName: "lock.fill"))
      mark.tintColor = .secondaryLabel
      mark.contentMode = .scaleAspectFit
      mark.frame = CGRect(x: 0, y: 0, width: 44, height: 44)
      mark.center = CGPoint(x: cover.bounds.midX, y: cover.bounds.midY)
      mark.autoresizingMask = [.flexibleLeftMargin, .flexibleRightMargin, .flexibleTopMargin, .flexibleBottomMargin]
      cover.addSubview(mark)
      window.addSubview(cover)
      covers.append(cover)
    }
  }

  private func hide() {
    covers.forEach { $0.removeFromSuperview() }
    covers.removeAll()
  }
}
