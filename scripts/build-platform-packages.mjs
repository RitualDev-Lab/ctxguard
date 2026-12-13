import fs from "node:fs";
import path from "node:path";

/**
 * Stages compiled native binaries into npm platform packages and optionally injects
 * `optionalDependencies` into root `package.json` during release publishing.
 */
const ROOT = process.cwd();
const args = process.argv.slice(2);
const srcArg = args.find((a) => !a.startsWith("--")) ?? "target/release";
const SRC_DIR = path.resolve(ROOT, srcArg);
const injectOptionalDeps = args.includes("--inject-optional-deps");

const PLATFORM_MAP = [
  { pkg: "ctxguard-linux-x64", exe: "" },
  { pkg: "ctxguard-linux-arm64", exe: "" },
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

if (injectOptionalDeps) {
  const rootPkgPath = path.join(ROOT, "package.json");
  const rootPkg = JSON.parse(fs.readFileSync(rootPkgPath, "utf-8"));
  const optionalDependencies = { ...(rootPkg.optionalDependencies ?? {}) };
  for (const entry of PLATFORM_MAP) {
    const platPkgPath = path.join(ROOT, "packages", entry.pkg, "package.json");
    if (fs.existsSync(platPkgPath)) {
      const platPkg = JSON.parse(fs.readFileSync(platPkgPath, "utf-8"));
      optionalDependencies[platPkg.name] = platPkg.version;
    }
  }
  rootPkg.optionalDependencies = optionalDependencies;
  fs.writeFileSync(rootPkgPath, `${JSON.stringify(rootPkg, null, 2)}\n`, "utf-8");
  console.log(`Injected optionalDependencies into ${rootPkgPath}`);
}
