# Homebrew formula for the keylo command alone (no app): the template for Formula/keylo-cli.rb in the
# tap tulde23/homebrew-keylo, for Macs used as servers or CI runners:
#   brew install tulde23/keylo/keylo-cli
# The release workflow (.github/workflows/release.yml, "Update the Homebrew formula") sets version and
# sha256 there on every release, and adds the file from this template if the tap doesn't have it yet.
# The keylo cask already includes the command: install one or the other.
class KeyloCli < Formula
  desc "Keylo's command line: your secrets for scripts, servers and CI"
  homepage "https://keylo.dev"
  url "https://github.com/tulde23/keylo/releases/download/v#{version}/keylo-cli-#{version}-macos-arm64.tar.gz"
  version "0.0.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  livecheck do
    url :stable
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on :macos

  def install
    # keylo finds its helper (Touch ID, the keychain) next to itself.
    bin.install "keylo", "keylo-mac"
  end

  def caveats
    <<~EOS
      The Keylo app (brew install --cask tulde23/keylo/keylo) already includes the keylo command.
      Install one or the other.
    EOS
  end

  test do
    system bin/"keylo", "version"
  end
end
