import fs from "node:fs";
import path from "node:path";
import type { GoldenTrajectoryPlaybook } from "../bench/runner.js";
import { stripEdgeDashes } from "../utils/string.js";

const PLAYBOOK_START = "<!-- ctxguard:golden-trajectory:start -->";
const PLAYBOOK_END = "<!-- ctxguard:golden-trajectory:end -->";

export interface DetectedWorkspaceProfile {
  projectName: string;
  ecosystems: string[];
  manifests: string[];
  testCommands: string[];
  hasPolicyToml: boolean;
  hasGitHubWorkflows: boolean;
}

/**
 * Inspects a workspace directory to detect languages, manifests, and test commands.
 */
export function inspectWorkspace(workspaceDir = process.cwd()): DetectedWorkspaceProfile {
  const dirName = path.basename(path.resolve(workspaceDir)) || "project";
  const ecosystems: string[] = [];
  const manifests: string[] = [];
  const testCommands: string[] = [];
  let projectName = dirName;

  const pkgPath = path.join(workspaceDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    manifests.push("package.json");
    ecosystems.push("TypeScript / Node.js");
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8")) as {
        name?: string;
        scripts?: Record<string, string>;
      };
      if (pkg.name) projectName = pkg.name;
      if (pkg.scripts?.test) testCommands.push("npm test");
      if (pkg.scripts?.build) testCommands.push("npm run build");
    } catch {
      // Ignore malformed package.json during skill inspection.
    }
  }

  if (fs.existsSync(path.join(workspaceDir, "Cargo.toml"))) {
    manifests.push("Cargo.toml");
    ecosystems.push("Rust");
    testCommands.push("cargo test");
  }

  if (
    fs.existsSync(path.join(workspaceDir, "go.mod")) ||
    fs.existsSync(path.join(workspaceDir, "go-proxy", "go.mod"))
  ) {
    manifests.push("go.mod");
    ecosystems.push("Go");
    testCommands.push("go test ./...");
  }

  if (
    fs.existsSync(path.join(workspaceDir, "pyproject.toml")) ||
    fs.existsSync(path.join(workspaceDir, "requirements.txt"))
  ) {
    manifests.push(
      fs.existsSync(path.join(workspaceDir, "pyproject.toml"))
        ? "pyproject.toml"
        : "requirements.txt",
    );
    ecosystems.push("Python");
    testCommands.push("pytest");
  }

  if (fs.existsSync(path.join(workspaceDir, "poly.toml"))) {
    manifests.push("poly.toml");
  }

  const hasPolicyToml =
    fs.existsSync(path.join(workspaceDir, "ctxguard.toml")) ||
    fs.existsSync(path.join(workspaceDir, ".ctxguard", "policy.toml"));

  const hasGitHubWorkflows = fs.existsSync(path.join(workspaceDir, ".github", "workflows"));

  return {
    projectName,
    ecosystems: ecosystems.length > 0 ? ecosystems : ["General"],
    manifests,
    testCommands: Array.from(new Set(testCommands)),
    hasPolicyToml,
    hasGitHubWorkflows,
  };
}

/**
 * Generates an agent-ready `SKILL.md` tuned to the workspace stack and ctxguard gateway rules.
 */
export function generateSkillMarkdown(workspaceDir = process.cwd()): string {
  const profile = inspectWorkspace(workspaceDir);
  const safeSkillName = `${stripEdgeDashes(profile.projectName.replace(/[^a-zA-Z0-9_-]/g, "-")) || "workspace"}-ctxguard`;

  const lines: string[] = [
    "---",
    `name: ${safeSkillName}`,
    `description: Token-efficient coding and test execution instructions for ${profile.projectName} via ctxguard MCP & proxy.`,
    "---",
    "",
    `# ${profile.projectName} — ctxguard Context Optimization Skill`,
    "",
    `- **Detected Stack**: ${profile.ecosystems.join(", ")}`,
    profile.manifests.length > 0
      ? `- **Manifests**: ${profile.manifests.map((m) => `\`${m}\``).join(", ")}`
      : "- **Manifests**: none detected",
    `- **Sandbox Policy**: ${profile.hasPolicyToml ? "Active (`ctxguard.toml` / `.ctxguard/policy.toml`)" : "Default enterprise sandbox (`ctxguard init --policy` to customize)"}`,
    "",
    "## Mandatory Context-Saving Rules",
    "",
    "1. **Read AST skeletons first**: Always prefer `ctx_read_file` before dumping raw source files into chat. Request targeted line spans with `ctx_read_span(path, start_line, end_line)` only when editing a specific function.",
    "2. **Compact noisy test & build output**: Always wrap long shell test suites with `ctx_exec` instead of reading raw full logs.",
    "3. **Respect session diff cache**: Do not re-read unchanged files in the same session; `ctxguard` returns compact diffs automatically.",
    "4. **Pre-ingestion secret hygiene**: Never bypass `redact_secrets` or read credentials (`.env`, `.ssh`, private keys). All tool calls are recorded in `.ctxguard/audit.jsonl` with HMAC-SHA256 chaining.",
    "5. **KV prompt-cache prefix stability**: Keep system instructions and tool order unchanged across turns, or route API calls through `ctxguard proxy` (`http://127.0.0.1:4870`).",
    "",
  ];

  if (profile.testCommands.length > 0) {
    lines.push("## Recommended Compacted Verification Commands", "");
    for (const cmd of profile.testCommands) {
      lines.push(`- \`ctxguard wrap -- ${cmd}\``);
    }
    lines.push("");
  }

  lines.push("## Useful Telemetry & Audit Commands", "");
  lines.push("- `ctxguard stats` — view raw vs kept tokens, reduction %, and estimated USD saved");
  lines.push("- `ctxguard proxy` — start HTTP LLM reverse proxy + live `/dashboard` + `/metrics`");
  lines.push("- `ctxguard audit verify` — verify `.ctxguard/audit.jsonl` HMAC-SHA256 integrity");
  lines.push("");

  return lines.join("\n");
}

/**
 * Idempotently injects or updates a distilled Golden Trajectory playbook block inside `SKILL.md`
 * without overwriting custom project rules.
 */
export function distillPlaybookIntoSkillFile(
  workspaceDir: string,
  playbook: GoldenTrajectoryPlaybook,
  outFile = path.join(workspaceDir, "SKILL.md"),
): { path: string; content: string } {
  const base = fs.existsSync(outFile)
    ? fs.readFileSync(outFile, "utf-8")
    : generateSkillMarkdown(workspaceDir);

  const section = `${PLAYBOOK_START}\n${playbook.markdown.trim()}\n${PLAYBOOK_END}\n`;
  const startIdx = base.indexOf(PLAYBOOK_START);
  const endIdx = base.indexOf(PLAYBOOK_END);

  let nextContent: string;
  if (startIdx !== -1 && endIdx > startIdx) {
    nextContent = `${base.slice(0, startIdx)}${section}${base.slice(endIdx + PLAYBOOK_END.length).replace(/^\r?\n/, "")}`;
  } else {
    const sep = base.endsWith("\n") ? "\n" : "\n\n";
    nextContent = `${base}${sep}${section}`;
  }

  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, nextContent, "utf-8");
  return { path: outFile, content: nextContent };
}
