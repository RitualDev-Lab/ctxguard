import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Verifies version parity across all release manifests, SDKs, platform packages, and docs.
 */
export function verifyVersionSync(rootDir = process.cwd()) {
  const read = (rel) => fs.readFileSync(path.join(rootDir, rel), "utf-8");
  const readJson = (rel) => JSON.parse(read(rel));

  const pkg = readJson("package.json");
  const version = pkg.version;
  const checked = ["package.json"];

  const mismatches = [];
  const expect = (label, actual, expected = version) => {
    checked.push(label);
    if (actual !== expected) {
      mismatches.push(`${label}: expected ${expected}, found ${actual}`);
    }
  };

  const lock = readJson("package-lock.json");
  expect("package-lock.json#version", lock.version);
  expect('package-lock.json#packages[""].version', lock.packages?.[""]?.version);

  const serverJson = readJson("server.json");
  expect("server.json#version", serverJson.version);
  expect("server.json#packages[0].version", serverJson.packages?.[0]?.version);

  for (const dir of [
    "ctxguard-linux-x64",
    "ctxguard-linux-arm64",
    "ctxguard-win32-x64",
    "ctxguard-darwin-arm64",
  ]) {
    const rel = `packages/${dir}/package.json`;
    expect(rel, readJson(rel).version);
  }

  const cargoMatch = read("Cargo.toml").match(/^version\s*=\s*"([^"]+)"/m);
  expect("Cargo.toml", cargoMatch?.[1] ?? "missing");

  const pyprojectMatch = read("sdks/python/pyproject.toml").match(/^version\s*=\s*"([^"]+)"/m);
  expect("sdks/python/pyproject.toml", pyprojectMatch?.[1] ?? "missing");

  const pyInitMatch = read("sdks/python/ctxguard/__init__.py").match(
    /^__version__\s*=\s*"([^"]+)"/m,
  );
  expect("sdks/python/ctxguard/__init__.py", pyInitMatch?.[1] ?? "missing");

  const readme = read("README.md");
  checked.push("README.md");
  if (!readme.includes(`(\`v${version}\`)`) || !readme.includes(`@v${version}`)) {
    mismatches.push(`README.md: missing expected v${version} header or Marketplace tag`);
  }

  const changelog = read("CHANGELOG.md");
  checked.push("CHANGELOG.md");
  if (!changelog.includes(`## [${version}]`)) {
    mismatches.push(`CHANGELOG.md: missing ## [${version}] section`);
  }

  const llmsTxt = read("llms.txt");
  checked.push("llms.txt");
  if (!llmsTxt.includes(`@v${version}`)) {
    mismatches.push(`llms.txt: missing expected @v${version} Marketplace snippet`);
  }

  const bugTemplate = read(".github/ISSUE_TEMPLATE/bug_report.yml");
  checked.push(".github/ISSUE_TEMPLATE/bug_report.yml");
  if (!bugTemplate.includes(`v${version}`)) {
    mismatches.push(`.github/ISSUE_TEMPLATE/bug_report.yml: missing v${version} placeholder`);
  }

  const securityMd = read("SECURITY.md");
  checked.push("SECURITY.md");
  if (!securityMd.includes(`v${version}+`)) {
    mismatches.push(`SECURITY.md: missing v${version}+ supported version entry`);
  }

  const releaseWorkflow = read(".github/workflows/release-binaries.yml");
  checked.push(".github/workflows/release-binaries.yml");
  if (!releaseWorkflow.includes(`default: "v${version}"`)) {
    mismatches.push(`.github/workflows/release-binaries.yml: missing default: "v${version}"`);
  }

  if (mismatches.length > 0) {
    throw new Error(`Version sync mismatch:\n- ${mismatches.join("\n- ")}`);
  }
  return { version, checked };
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  const res = verifyVersionSync();
  console.log(`Verified ctxguard version ${res.version} across ${res.checked.length} targets.`);
}
