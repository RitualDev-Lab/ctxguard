import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SAMPLE_CTXGUARD_TOML } from "../security/policy.js";
import { generateSkillMarkdown } from "../skill/generator.js";

export type FleetClientId =
  | "claude-code"
  | "cursor"
  | "windsurf"
  | "cline-roo"
  | "opencode"
  | "copilot"
  | "codex"
  | "antigravity";

export type FleetClientFormat =
  | "claude-hooks"
  | "mcp-servers-json"
  | "opencode-json"
  | "vscode-servers-json"
  | "codex-toml";

export interface FleetClientResult {
  id: FleetClientId;
  name: string;
  scope: "project" | "user";
  detected: boolean;
  detection_reason: string;
  config_path: string;
  auxiliary_paths: string[];
  wired: boolean;
  verified: boolean;
  status: "wired" | "already-configured" | "planned" | "skipped" | "error";
  detail: string;
}

export interface FleetInitOptions {
  homeDir?: string;
  platform?: NodeJS.Platform;
  claudeGlobal?: boolean;
  wireAll?: boolean;
  allUsers?: boolean;
  userHomes?: string[];
  clients?: FleetClientId[];
  dryRun?: boolean;
  skill?: boolean;
  policy?: boolean;
}

export interface FleetInitReport {
  workspace_dir: string;
  dry_run: boolean;
  clients: FleetClientResult[];
  installed_files: string[];
  summary: {
    total_supported: number;
    discovered: number;
    wired: number;
    verified: number;
    skipped: number;
  };
}

interface ClientTargetSpec {
  id: FleetClientId;
  name: string;
  format: FleetClientFormat;
  defaultScope: "project" | "user";
  detect: (ctx: AdapterContext) => { detected: boolean; reason: string; configPath?: string };
  resolveConfigPath: (ctx: AdapterContext) => string;
}

interface AdapterContext {
  workspaceDir: string;
  homeDir: string;
  platform: NodeJS.Platform;
  claudeGlobal: boolean;
}

const MCP_SERVER_STDIO = {
  command: "npx",
  args: ["-y", "@ritualdev-lab/ctxguard", "mcp"],
};

function clineGlobalSettingsPath(homeDir: string, platform: NodeJS.Platform): string {
  if (platform === "win32") {
    return path.join(
      homeDir,
      "AppData",
      "Roaming",
      "Code",
      "User",
      "globalStorage",
      "saoudrizwan.claude-dev",
      "settings",
      "cline_mcp_settings.json",
    );
  }
  if (platform === "darwin") {
    return path.join(
      homeDir,
      "Library",
      "Application Support",
      "Code",
      "User",
      "globalStorage",
      "saoudrizwan.claude-dev",
      "settings",
      "cline_mcp_settings.json",
    );
  }
  return path.join(
    homeDir,
    ".config",
    "Code",
    "User",
    "globalStorage",
    "saoudrizwan.claude-dev",
    "settings",
    "cline_mcp_settings.json",
  );
}

const CLIENT_TARGETS: ClientTargetSpec[] = [
  {
    id: "claude-code",
    name: "Claude Code",
    format: "claude-hooks",
    defaultScope: "project",
    detect: ({ workspaceDir, homeDir }) => {
      if (fs.existsSync(path.join(workspaceDir, ".claude"))) {
        return { detected: true, reason: "found workspace .claude directory" };
      }
      if (fs.existsSync(path.join(workspaceDir, ".mcp.json"))) {
        return { detected: true, reason: "found workspace .mcp.json" };
      }
      if (fs.existsSync(path.join(homeDir, ".claude"))) {
        return { detected: true, reason: "found user ~/.claude directory" };
      }
      return { detected: true, reason: "default workspace baseline" };
    },
    resolveConfigPath: ({ workspaceDir, homeDir, claudeGlobal }) =>
      claudeGlobal
        ? path.join(homeDir, ".claude", "settings.json")
        : path.join(workspaceDir, ".claude", "settings.json"),
  },
  {
    id: "cursor",
    name: "Cursor",
    format: "mcp-servers-json",
    defaultScope: "project",
    detect: ({ workspaceDir, homeDir }) => {
      const wsCursor = path.join(workspaceDir, ".cursor");
      const homeCursor = path.join(homeDir, ".cursor");
      if (fs.existsSync(wsCursor)) return { detected: true, reason: "found workspace .cursor/" };
      if (fs.existsSync(homeCursor)) return { detected: true, reason: "found ~/.cursor/" };
      return { detected: false, reason: "no .cursor directory detected" };
    },
    resolveConfigPath: ({ workspaceDir }) => path.join(workspaceDir, ".cursor", "mcp.json"),
  },
  {
    id: "windsurf",
    name: "Windsurf",
    format: "mcp-servers-json",
    defaultScope: "user",
    detect: ({ workspaceDir, homeDir }) => {
      const wsWindsurf = path.join(workspaceDir, ".windsurf");
      const homeWindsurf = path.join(homeDir, ".codeium", "windsurf");
      if (fs.existsSync(wsWindsurf)) {
        return {
          detected: true,
          reason: "found workspace .windsurf/",
          configPath: path.join(wsWindsurf, "mcp_config.json"),
        };
      }
      if (fs.existsSync(homeWindsurf)) {
        return {
          detected: true,
          reason: "found ~/.codeium/windsurf/",
          configPath: path.join(homeWindsurf, "mcp_config.json"),
        };
      }
      return { detected: false, reason: "no Windsurf config directory detected" };
    },
    resolveConfigPath: ({ workspaceDir, homeDir }) => {
      const wsWindsurf = path.join(workspaceDir, ".windsurf");
      if (fs.existsSync(wsWindsurf)) {
        return path.join(wsWindsurf, "mcp_config.json");
      }
      return path.join(homeDir, ".codeium", "windsurf", "mcp_config.json");
    },
  },
  {
    id: "cline-roo",
    name: "Cline / Roo Code",
    format: "mcp-servers-json",
    defaultScope: "project",
    detect: ({ workspaceDir, homeDir, platform }) => {
      const wsRoo = path.join(workspaceDir, ".roo");
      const clineSettings = clineGlobalSettingsPath(homeDir, platform);
      const clineExtRoot = path.dirname(path.dirname(clineSettings));
      if (fs.existsSync(wsRoo)) {
        return {
          detected: true,
          reason: "found workspace .roo/",
          configPath: path.join(wsRoo, "mcp.json"),
        };
      }
      if (fs.existsSync(clineSettings) || fs.existsSync(clineExtRoot)) {
        return {
          detected: true,
          reason: "found VS Code Cline globalStorage",
          configPath: clineSettings,
        };
      }
      return { detected: false, reason: "no .roo/ or Cline extension directory detected" };
    },
    resolveConfigPath: ({ workspaceDir, homeDir, platform }) => {
      const clineSettings = clineGlobalSettingsPath(homeDir, platform);
      const clineExtRoot = path.dirname(path.dirname(clineSettings));
      if (!fs.existsSync(path.join(workspaceDir, ".roo")) && fs.existsSync(clineExtRoot)) {
        return clineSettings;
      }
      return path.join(workspaceDir, ".roo", "mcp.json");
    },
  },
  {
    id: "opencode",
    name: "OpenCode",
    format: "opencode-json",
    defaultScope: "project",
    detect: ({ workspaceDir, homeDir }) => {
      const wsOpenCode = path.join(workspaceDir, "opencode.json");
      const homeOpenCode = path.join(homeDir, ".config", "opencode", "opencode.json");
      if (fs.existsSync(wsOpenCode)) {
        return { detected: true, reason: "found workspace opencode.json", configPath: wsOpenCode };
      }
      if (fs.existsSync(path.dirname(homeOpenCode))) {
        return {
          detected: true,
          reason: "found ~/.config/opencode/",
          configPath: homeOpenCode,
        };
      }
      return { detected: false, reason: "no opencode.json or ~/.config/opencode/ detected" };
    },
    resolveConfigPath: ({ workspaceDir, homeDir }) => {
      const homeDirPath = path.join(homeDir, ".config", "opencode");
      if (!fs.existsSync(path.join(workspaceDir, "opencode.json")) && fs.existsSync(homeDirPath)) {
        return path.join(homeDirPath, "opencode.json");
      }
      return path.join(workspaceDir, "opencode.json");
    },
  },
  {
    id: "copilot",
    name: "GitHub Copilot (VS Code MCP)",
    format: "vscode-servers-json",
    defaultScope: "project",
    detect: ({ workspaceDir }) => {
      if (fs.existsSync(path.join(workspaceDir, ".vscode"))) {
        return { detected: true, reason: "found workspace .vscode/" };
      }
      if (fs.existsSync(path.join(workspaceDir, ".github"))) {
        return { detected: true, reason: "found workspace .github/" };
      }
      return { detected: false, reason: "no .vscode/ or .github/ directory detected" };
    },
    resolveConfigPath: ({ workspaceDir }) => path.join(workspaceDir, ".vscode", "mcp.json"),
  },
  {
    id: "codex",
    name: "Codex CLI",
    format: "codex-toml",
    defaultScope: "user",
    detect: ({ workspaceDir, homeDir }) => {
      const wsCodex = path.join(workspaceDir, ".codex");
      const homeCodex = path.join(homeDir, ".codex");
      if (fs.existsSync(wsCodex)) {
        return {
          detected: true,
          reason: "found workspace .codex/",
          configPath: path.join(wsCodex, "config.toml"),
        };
      }
      if (fs.existsSync(homeCodex)) {
        return {
          detected: true,
          reason: "found ~/.codex/",
          configPath: path.join(homeCodex, "config.toml"),
        };
      }
      return { detected: false, reason: "no .codex/ directory detected" };
    },
    resolveConfigPath: ({ workspaceDir, homeDir }) => {
      const wsCodex = path.join(workspaceDir, ".codex");
      if (fs.existsSync(wsCodex)) {
        return path.join(wsCodex, "config.toml");
      }
      return path.join(homeDir, ".codex", "config.toml");
    },
  },
  {
    id: "antigravity",
    name: "Antigravity",
    format: "mcp-servers-json",
    defaultScope: "user",
    detect: ({ homeDir }) => {
      const agyDir = path.join(homeDir, ".gemini", "antigravity");
      if (fs.existsSync(agyDir)) {
        return {
          detected: true,
          reason: "found ~/.gemini/antigravity/",
          configPath: path.join(agyDir, "mcp_config.json"),
        };
      }
      return { detected: false, reason: "no ~/.gemini/antigravity directory detected" };
    },
    resolveConfigPath: ({ homeDir }) =>
      path.join(homeDir, ".gemini", "antigravity", "mcp_config.json"),
  },
];

function readJsonSafe(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function writeJsonAtomic(filePath: string, data: Record<string, unknown>): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, "utf-8");
}

function wireClaudeHooksAndMcp(
  settingsPath: string,
  mcpPath: string,
): { changed: boolean; auxiliary: string[] } {
  const existing = readJsonSafe(settingsPath);
  const hooksObj = (existing.hooks as Record<string, unknown[]> | undefined) ?? {};
  const preHooks = Array.isArray(hooksObj.PreToolUse) ? [...hooksObj.PreToolUse] : [];
  const postHooks = Array.isArray(hooksObj.PostToolUse) ? [...hooksObj.PostToolUse] : [];
  let changed = false;

  if (!JSON.stringify(preHooks).includes("ctxguard hook")) {
    preHooks.push({
      matcher: "Bash",
      hooks: [{ type: "command", command: "ctxguard hook" }],
    });
    changed = true;
  }

  if (!JSON.stringify(postHooks).includes("ctxguard hook")) {
    postHooks.push({
      matcher: "Bash|Read",
      hooks: [{ type: "command", command: "ctxguard hook" }],
    });
    changed = true;
  }

  existing.hooks = {
    ...hooksObj,
    PreToolUse: preHooks,
    PostToolUse: postHooks,
  };
  writeJsonAtomic(settingsPath, existing);

  const mcpChanged = wireMcpServersJson(mcpPath);
  return { changed: changed || mcpChanged, auxiliary: [mcpPath] };
}

function wireMcpServersJson(filePath: string): boolean {
  const obj = readJsonSafe(filePath);
  const servers = (obj.mcpServers as Record<string, unknown> | undefined) ?? {};
  const alreadyPresent = Boolean(servers.ctxguard);
  if (!alreadyPresent) {
    servers.ctxguard = { ...MCP_SERVER_STDIO };
  }
  obj.mcpServers = servers;
  writeJsonAtomic(filePath, obj);
  return !alreadyPresent;
}

function wireVsCodeServersJson(filePath: string): boolean {
  const obj = readJsonSafe(filePath);
  const servers = (obj.servers as Record<string, unknown> | undefined) ?? {};
  const alreadyPresent = Boolean(servers.ctxguard);
  if (!alreadyPresent) {
    servers.ctxguard = {
      type: "stdio",
      ...MCP_SERVER_STDIO,
    };
  }
  obj.servers = servers;
  writeJsonAtomic(filePath, obj);
  return !alreadyPresent;
}

function wireOpenCodeJson(filePath: string): boolean {
  const obj = readJsonSafe(filePath);
  const mcpMap = (obj.mcp as Record<string, unknown> | undefined) ?? {};
  const alreadyPresent = Boolean(mcpMap.ctxguard);
  if (!alreadyPresent) {
    mcpMap.ctxguard = {
      type: "local",
      command: ["npx", "-y", "@ritualdev-lab/ctxguard", "mcp"],
      enabled: true,
    };
  }
  obj.mcp = mcpMap;
  writeJsonAtomic(filePath, obj);
  return !alreadyPresent;
}

function wireCodexToml(filePath: string): boolean {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf-8") : "";
  if (/^\s*\[mcp_servers\.ctxguard\]\s*$/m.test(existing)) {
    return false;
  }
  const block = [
    "[mcp_servers.ctxguard]",
    'command = "npx"',
    'args = ["-y", "@ritualdev-lab/ctxguard", "mcp"]',
    "",
  ].join("\n");
  const separator = existing.trim().length > 0 ? (existing.endsWith("\n") ? "\n" : "\n\n") : "";
  fs.writeFileSync(filePath, `${existing}${separator}${block}`, "utf-8");
  return true;
}

/**
 * Verify that an installed client configuration file exists on disk and contains a valid ctxguard wiring.
 */
export function verifyClientConfig(
  format: FleetClientFormat,
  configPath: string,
  auxiliaryPaths: string[] = [],
): { verified: boolean; detail: string } {
  if (!fs.existsSync(configPath)) {
    return { verified: false, detail: `Missing config file: ${configPath}` };
  }

  try {
    if (format === "codex-toml") {
      const content = fs.readFileSync(configPath, "utf-8");
      const ok =
        /\[mcp_servers\.ctxguard\]/.test(content) &&
        /command\s*=/.test(content) &&
        content.includes("ctxguard");
      return {
        verified: ok,
        detail: ok
          ? "Verified [mcp_servers.ctxguard] TOML block"
          : "Missing [mcp_servers.ctxguard] entry in TOML",
      };
    }

    const parsed = JSON.parse(fs.readFileSync(configPath, "utf-8")) as Record<string, unknown>;
    if (format === "claude-hooks") {
      const hooks = parsed.hooks as Record<string, unknown> | undefined;
      const hooksOk =
        Boolean(hooks) &&
        JSON.stringify(hooks).includes("ctxguard hook") &&
        auxiliaryPaths.every(
          (aux) =>
            fs.existsSync(aux) &&
            Boolean(
              (
                JSON.parse(fs.readFileSync(aux, "utf-8")) as {
                  mcpServers?: Record<string, unknown>;
                }
              ).mcpServers?.ctxguard,
            ),
        );
      return {
        verified: hooksOk,
        detail: hooksOk
          ? "Verified PreToolUse/PostToolUse hooks + .mcp.json entry"
          : "Claude hook or .mcp.json entry incomplete",
      };
    }

    if (format === "mcp-servers-json") {
      const servers = parsed.mcpServers as Record<string, unknown> | undefined;
      const ok = Boolean(servers?.ctxguard);
      return {
        verified: ok,
        detail: ok ? "Verified mcpServers.ctxguard entry" : "Missing mcpServers.ctxguard",
      };
    }

    if (format === "vscode-servers-json") {
      const servers = parsed.servers as Record<string, unknown> | undefined;
      const ok = Boolean(servers?.ctxguard);
      return {
        verified: ok,
        detail: ok ? "Verified Copilot/VS Code servers.ctxguard entry" : "Missing servers.ctxguard",
      };
    }

    if (format === "opencode-json") {
      const mcp = parsed.mcp as Record<string, unknown> | undefined;
      const ok = Boolean(mcp?.ctxguard);
      return {
        verified: ok,
        detail: ok ? "Verified OpenCode mcp.ctxguard entry" : "Missing mcp.ctxguard",
      };
    }
  } catch (err) {
    return {
      verified: false,
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  return { verified: false, detail: "Unsupported client format" };
}

/**
 * Auto-discover, wire, and verify AI coding clients across the workspace and user home in one pass.
 */
export function discoverAndWireFleet(
  workspaceDir: string,
  options: FleetInitOptions = {},
): FleetInitReport {
  const ctx: AdapterContext = {
    workspaceDir,
    homeDir: options.homeDir ?? os.homedir(),
    platform: options.platform ?? process.platform,
    claudeGlobal: options.claudeGlobal ?? false,
  };
  const dryRun = options.dryRun ?? false;
  const requestedSet = options.clients ? new Set(options.clients) : null;
  const results: FleetClientResult[] = [];
  const installedFiles = new Set<string>();

  for (const spec of CLIENT_TARGETS) {
    const det = spec.detect(ctx);
    const configPath = det.configPath ?? spec.resolveConfigPath(ctx);
    const scope: "project" | "user" = configPath.startsWith(workspaceDir) ? "project" : "user";
    const auxiliaryPaths = spec.id === "claude-code" ? [path.join(workspaceDir, ".mcp.json")] : [];

    const shouldWire =
      spec.id === "claude-code" ||
      options.wireAll === true ||
      (requestedSet ? requestedSet.has(spec.id) : det.detected);

    if (!shouldWire) {
      results.push({
        id: spec.id,
        name: spec.name,
        scope,
        detected: det.detected,
        detection_reason: det.reason,
        config_path: configPath,
        auxiliary_paths: auxiliaryPaths,
        wired: false,
        verified: false,
        status: "skipped",
        detail: det.reason,
      });
      continue;
    }

    if (dryRun) {
      results.push({
        id: spec.id,
        name: spec.name,
        scope,
        detected: det.detected,
        detection_reason: det.reason,
        config_path: configPath,
        auxiliary_paths: auxiliaryPaths,
        wired: false,
        verified: false,
        status: "planned",
        detail: `Would wire ${spec.name} (${spec.format}) at ${configPath}`,
      });
      continue;
    }

    try {
      let changed = false;
      if (spec.format === "claude-hooks") {
        changed = wireClaudeHooksAndMcp(configPath, auxiliaryPaths[0]).changed;
      } else if (spec.format === "mcp-servers-json") {
        changed = wireMcpServersJson(configPath);
      } else if (spec.format === "vscode-servers-json") {
        changed = wireVsCodeServersJson(configPath);
      } else if (spec.format === "opencode-json") {
        changed = wireOpenCodeJson(configPath);
      } else if (spec.format === "codex-toml") {
        changed = wireCodexToml(configPath);
      }

      const check = verifyClientConfig(spec.format, configPath, auxiliaryPaths);
      installedFiles.add(configPath);
      for (const aux of auxiliaryPaths) {
        installedFiles.add(aux);
      }

      results.push({
        id: spec.id,
        name: spec.name,
        scope,
        detected: det.detected,
        detection_reason: det.reason,
        config_path: configPath,
        auxiliary_paths: auxiliaryPaths,
        wired: true,
        verified: check.verified,
        status: changed ? "wired" : "already-configured",
        detail: check.detail,
      });
    } catch (err) {
      results.push({
        id: spec.id,
        name: spec.name,
        scope,
        detected: det.detected,
        detection_reason: det.reason,
        config_path: configPath,
        auxiliary_paths: auxiliaryPaths,
        wired: false,
        verified: false,
        status: "error",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  if (!dryRun && (options.skill ?? true)) {
    const skillPath = path.join(workspaceDir, "SKILL.md");
    if (!fs.existsSync(skillPath)) {
      fs.writeFileSync(skillPath, generateSkillMarkdown(workspaceDir), "utf-8");
      installedFiles.add(skillPath);
    }
  }

  if (!dryRun && options.policy) {
    const policyPath = path.join(workspaceDir, "ctxguard.toml");
    if (!fs.existsSync(policyPath)) {
      fs.writeFileSync(policyPath, SAMPLE_CTXGUARD_TOML, "utf-8");
      installedFiles.add(policyPath);
    }
  }

  return {
    workspace_dir: workspaceDir,
    dry_run: dryRun,
    clients: results,
    installed_files: [...installedFiles],
    summary: {
      total_supported: CLIENT_TARGETS.length,
      discovered: results.filter((r) => r.detected).length,
      wired: results.filter((r) => r.wired).length,
      verified: results.filter((r) => r.verified).length,
      skipped: results.filter((r) => r.status === "skipped").length,
    },
  };
}

export function formatFleetReport(report: FleetInitReport): string {
  const lines = [
    `ctxguard fleet onboarding (${report.dry_run ? "dry-run" : "applied"}): ${report.summary.wired}/${report.summary.total_supported} clients wired, ${report.summary.verified} verified`,
  ];
  for (const client of report.clients) {
    const tag =
      client.status === "wired"
        ? client.verified
          ? "[WIRED+VERIFIED]"
          : "[WIRED]"
        : client.status === "already-configured"
          ? "[VERIFIED]"
          : client.status === "planned"
            ? "[PLANNED]"
            : client.status === "error"
              ? "[ERROR]"
              : "[SKIPPED]";
    lines.push(`  ${tag} ${client.name} (${client.id}): ${client.config_path} — ${client.detail}`);
  }
  return lines.join("\n");
}

const WIN_SYSTEM_PROFILES = new Set([
  "public",
  "default",
  "default user",
  "all users",
  "defaultapppool",
]);

/**
 * Discovers user home profiles across the workstation for zero-touch MDM enrollment.
 */
export function discoverMultiUserHomes(
  options: {
    allUsers?: boolean;
    userHomes?: string[];
    platform?: NodeJS.Platform;
  } = {},
): string[] {
  if (options.userHomes && options.userHomes.length > 0) {
    return Array.from(new Set(options.userHomes.filter((h) => fs.existsSync(h))));
  }
  const targetPlatform = options.platform ?? process.platform;
  const homes = new Set<string>();
  if (fs.existsSync(os.homedir())) homes.add(os.homedir());
  const isAdmin =
    targetPlatform === "win32"
      ? (process.env.USERNAME || "").toUpperCase() === "SYSTEM"
      : typeof process.getuid === "function" && process.getuid() === 0;
  if (!(options.allUsers ?? isAdmin)) return Array.from(homes);

  const root =
    targetPlatform === "win32"
      ? path.dirname(os.homedir() || "C:\\Users\\Default")
      : targetPlatform === "darwin"
        ? "/Users"
        : "/home";
  try {
    for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name.startsWith(".")) continue;
      const lower = entry.name.toLowerCase();
      if (targetPlatform === "win32" && WIN_SYSTEM_PROFILES.has(lower)) continue;
      if (targetPlatform === "darwin" && lower === "shared") continue;
      if (targetPlatform === "linux" && lower === "lost+found") continue;
      homes.add(path.join(root, entry.name));
    }
  } catch {
    // non-fatal
  }
  return Array.from(homes);
}

/**
 * Zero-touch multi-user onboarding for MDM: wires global AI clients per user profile without creating workspace files.
 */
export function discoverMultiUserFleet(options: FleetInitOptions = {}): FleetInitReport {
  const homes = discoverMultiUserHomes({
    allUsers: options.allUsers ?? true,
    userHomes: options.userHomes,
    platform: options.platform,
  });
  const combinedClients: FleetClientResult[] = [];
  const installedFiles = new Set<string>();

  for (const home of homes) {
    const rep = discoverAndWireFleet(home, {
      ...options,
      homeDir: home,
      claudeGlobal: true,
      skill: false,
      policy: false,
    });
    for (const c of rep.clients) {
      combinedClients.push(c);
    }
    for (const f of rep.installed_files) {
      installedFiles.add(f);
    }
  }

  return {
    workspace_dir: homes.join(", "),
    dry_run: options.dryRun ?? false,
    clients: combinedClients,
    installed_files: [...installedFiles],
    summary: {
      total_supported: combinedClients.length,
      discovered: combinedClients.filter((r) => r.detected).length,
      wired: combinedClients.filter((r) => r.wired).length,
      verified: combinedClients.filter((r) => r.verified).length,
      skipped: combinedClients.filter((r) => r.status === "skipped").length,
    },
  };
}

export const SUPPORTED_FLEET_CLIENTS: FleetClientId[] = CLIENT_TARGETS.map((c) => c.id);
