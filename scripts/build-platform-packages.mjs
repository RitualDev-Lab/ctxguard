import fs from "node:fs";
import path from "node:path";

/**
 * Stages compiled native binaries into npm platform packages and optionally injects
 * `optionalDependencies` into a release staging copy of `package.json`.
 */
const ROOT = process.cwd();
const SRC_DIR = path.resolve(ROOT, process.argv[2] ?? "target/release");
const PLATFORM_MAP = [
  { pkg: "ctxguard-linux-x64", exe: "" },
  { pkg: "ctxguard-win32-x64", exe: ".exe" },
  { pkg: "ctxguard-darwin-arm64", exe: "" },
];

for (const entry of PLATFORM_MAP) {
  const destBin = path.join(ROOT, "packages", entry.pkg, "bin");
  fs.mkdirSync(destBin, { recursive: true });
  for (const base of ["ctxguard-core", "ctxguard-proxy"]) {
    const file = `${base}${entry.exe}`;
    const candidate = path.join(SRC_DIR, file);
    if (fs.existsSync(candidate)) {
      fs.copyFileSync(candidate, path.join(destBin, file));
      if (!entry.exe) fs.chmodSync(path.join(destBin, file), 0o755);
      console.log(`Staged ${file} -> packages/${entry.pkg}/bin/${file}`);
    }
  }
}
