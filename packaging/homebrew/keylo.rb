# Homebrew cask for Keylo: the template for Casks/keylo.rb in the tap tulde23/homebrew-keylo, which
# is what people install from:
#   brew install --cask tulde23/keylo/keylo
# The release workflow (.github/workflows/release.yml, "Update the Homebrew tap") keeps the tap
# current: on every release it sets version and sha256 (the macos-arm64.zip line of
# SHA256SUMS.txt) there. Change anything else here and in the tap together.
cask "keylo" do
  version "2.5.107"
  sha256 "55a6162aa5c3d159b31de67e090a0346edd0da22ccf0410da3cbe020b93f89a8"

  url "https://github.com/tulde23/keylo/releases/download/v#{version}/keylo-#{version}-macos-arm64.zip"
  name "Keylo"
  desc "Secrets manager that lets AI agents use credentials without seeing them"
  homepage "https://keylo.dev"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  depends_on arch: :arm64
  depends_on :macos

  app "Keylo.app"
  binary "#{appdir}/Keylo.app/Contents/MacOS/keylo"

  # Secrets themselves are in the login keychain (service "Keylo") and aren't removed.
  zap trash: [
    "~/Library/Application Support/Keylo",
    "~/Library/Caches/io.github.tulde23.keylo",
    "~/Library/Preferences/io.github.tulde23.keylo.plist",
    "~/Library/Saved Application State/io.github.tulde23.keylo.savedState",
    "~/Library/WebKit/io.github.tulde23.keylo",
  ]
end
