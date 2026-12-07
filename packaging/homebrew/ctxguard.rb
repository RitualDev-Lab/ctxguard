class Ctxguard < Formula
  desc "Enterprise Context Optimization, Security & Prompt-Cache Gateway for AI coding agents"
  homepage "https://github.com/RitualDev-Lab/ctxguard"
  version "0.1.0"
  license "MIT"

  depends_on "node"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/RitualDev-Lab/ctxguard/releases/download/v0.1.0/ctxguard-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/RitualDev-Lab/ctxguard/releases/download/v0.1.0/ctxguard-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X64_SHA256"
    end
  end

  def install
    bin.install "ctxguard-core" if File.exist?("ctxguard-core")
    bin.install "ctxguard-proxy" if File.exist?("ctxguard-proxy")

    (bin/"ctxguard").write <<~SH
      #!/bin/sh
      exec npx --yes @ritualdev-lab/ctxguard@#{version} "$@"
    SH
    chmod 0755, bin/"ctxguard"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ctxguard --version")
  end
end
