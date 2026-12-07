import fs from "node:fs";
import path from "node:path";

/**
 * Generates a ready-to-publish Homebrew Formula (`Formula/ctxguard.rb`) for
 * `ritualdev-lab/homebrew-tap` from release artifact SHA-256 digests.
 *
 * @param {{ version: string, macosArm64Sha256: string, linuxX64Sha256: string }} opts
 */
export function renderHomebrewFormula(opts) {
  const cleanVer = String(opts.version).replace(/^v/, "");
  return `class Ctxguard < Formula
  desc "Enterprise Context Optimization, Security & Prompt-Cache Gateway for AI coding agents"
  homepage "https://github.com/RitualDev-Lab/ctxguard"
  version "${cleanVer}"
  license "MIT"

  depends_on "node"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/RitualDev-Lab/ctxguard/releases/download/v${cleanVer}/ctxguard-macos-arm64.tar.gz"
      sha256 "${opts.macosArm64Sha256}"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/RitualDev-Lab/ctxguard/releases/download/v${cleanVer}/ctxguard-linux-x86_64.tar.gz"
      sha256 "${opts.linuxX64Sha256}"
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
`;
}

if (process.argv[1]?.endsWith("generate-homebrew-formula.mjs")) {
  const args = process.argv.slice(2);
  const getArg = (flag, fallback) => {
    const idx = args.indexOf(flag);
    return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : fallback;
  };
  const version = getArg("--version", "0.1.0");
  const macosArm64Sha256 = getArg("--macos-sha256", "REPLACE_WITH_MACOS_ARM64_SHA256");
  const linuxX64Sha256 = getArg("--linux-sha256", "REPLACE_WITH_LINUX_X64_SHA256");
  const outPath = path.resolve(process.cwd(), getArg("--out", "packaging/homebrew/ctxguard.rb"));
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(
    outPath,
    renderHomebrewFormula({ version, macosArm64Sha256, linuxX64Sha256 }),
    "utf-8",
  );
  console.log(`Generated Homebrew formula at ${outPath} (v${version.replace(/^v/, "")})`);
}
