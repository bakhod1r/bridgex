#!/usr/bin/env bash
# Generate the Homebrew formula from a published release's SHA256SUMS.
# Usage: scripts/gen-formula.sh v0.1.0 > homebrew/Formula/bridgex.rb   (needs `gh` auth)
set -euo pipefail
tag="${1:?usage: gen-formula.sh vX.Y.Z}"
repo="bakhod1r/bridgex"
sums=$(gh release download "$tag" -R "$repo" -p SHA256SUMS -O -)
sha() { awk -v f="bridgex-$1.tar.gz" '$2==f {print $1}' <<<"$sums"; }
cat <<RUBY
class Bridgex < Formula
  desc "Expose local services to the internet through a self-hosted tunnel server"
  homepage "https://github.com/${repo}"
  version "${tag#v}"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/${repo}/releases/download/${tag}/bridgex-aarch64-apple-darwin.tar.gz"
      sha256 "$(sha aarch64-apple-darwin)"
    end
    on_intel do
      url "https://github.com/${repo}/releases/download/${tag}/bridgex-x86_64-apple-darwin.tar.gz"
      sha256 "$(sha x86_64-apple-darwin)"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/${repo}/releases/download/${tag}/bridgex-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$(sha aarch64-unknown-linux-musl)"
    end
    on_intel do
      url "https://github.com/${repo}/releases/download/${tag}/bridgex-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$(sha x86_64-unknown-linux-musl)"
    end
  end

  def install
    bin.install Dir["*/bridgex"], Dir["*/bridgex-debug"]
  end

  test do
    assert_match "bridgex", shell_output("#{bin}/bridgex --help")
  end
end
RUBY
