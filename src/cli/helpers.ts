import { CTXGUARD_VERSION } from "../version.js";

export const VERSION = CTXGUARD_VERSION;

export const HELP_TEXT = `
⚡ ctxguard — Enterprise Context Optimization & Prompt-Cache Gateway
Version: ${VERSION}

USAGE:
  ctxguard <command> [options]

CORE COMMANDS (Start here):
  init [opts]               Auto-discover, wire & verify all 8 AI coding clients + policy
  wrap [opts] -- <cmd...>   Run a shell command with noise stripping, dedup & token cap
  mcp                       Start stdio MCP Context Proxy server (ctx_read_file, ctx_exec, ...)
  bench [file.jsonl]        Replay sample or recorded session logs to measure token/USD savings

DAILY UTILITIES:
  read <file> [opts]        Output AST skeleton, targeted line span, or SHA-256 session diff
  compact [opts]            Read stdin and emit noise-stripped, deduplicated, budgeted output
  proxy [opts]              Start zero-buffering SSE LLM Reverse Proxy + /dashboard + /metrics
  dashboard [opts]          Start standalone live web telemetry dashboard (/dashboard)
  doctor [opts]             Check active engine (rust vs ts-fallback), hooks, policy & audit health
  stats                     Show cumulative token savings, USD saved & cache-hit analytics
  gate [opts]               Run CI log compactor + blob & ctxguard.toml policy gate

ADVANCED & ENTERPRISE:
  index [opts]              Build/refresh commit-keyed Semantic Repo Index (--export / --import)
  symbol <name> [opts]      Query symbol definitions, callers (--callers), or impact (--impact)
  path <from> <to>          Trace shortest call/import chain between two symbols or files
  refactor <op> [opts]      Run AST-scoped 'rename <old> <new>' or 'regex <pat> <rep>'
  sandbox [opts] -- <cmd>   Run risky command inside isolated CoW overlay before mutating workspace
  checkpoint <action>       Manage Plan-and-Verify snapshots (create | diff | rollback | list)
  handoff [opts]            Emit or --verify HMAC-signed Sub-Agent Context Handoff Capsule
  hook                      Process Claude Code PreToolUse/PostToolUse hook JSON from stdin
  skill [opts]              Generate repo-tailored SKILL.md (or --distill golden trajectories)
  debt [opts]               Surface Context Debt hotspots & anti-patterns from audit/metrics logs
  audit verify [--json]     Verify HMAC-SHA256 integrity of .ctxguard/audit.jsonl
  audit ship <v> <url>      Stream audit records to SIEM (datadog | splunk | loki)
  policy check <target>     Evaluate ctxguard.toml policy against path, command, or SQL (--type sql)
  policy optimize [--apply] Tune compression rules from audit/metrics logs
  policy sync <src>         Verify and apply signed remote ctxguard.toml policy bundle
  fabric status [--json]    Inspect unified ctxguard + AgentShield + DBShield policy/vault/audit contract
  login --org <org> [opts]  Enroll workspace into hosted Control Plane with SSO/SCIM identity mapping
  sync [opts]               Sync telemetry, pull signed org policy bundle & send Context Debt digest

COMMON OPTIONS:
  --max-tokens <n>          Maximum output token budget
  --session <id>            Session identifier for SHA-256 diff cache (default: default)
  --turn <n>                Explicit turn depth for adaptive token budgeting
  --adaptive                Enable turn-depth adaptive token caps (4000 -> 800)
  --user <id>               User attribution ID for multi-user telemetry
  --start <line>            1-based start line for 'read'
  --end <line>              1-based end line for 'read'
  --full                    Bypass AST skeleton on first read
  --mode <auto|log|json|code|diff|diagnostics> Compaction mode for 'compact' (default: auto)
  --port <n>                HTTP port for proxy / dashboard (default: 4870)
  --host <addr>             HTTP bind host (default: 127.0.0.1)
  --upstream <url>          Upstream LLM API base URL (default: https://api.anthropic.com)
  --proxy <url>             Proxy URL for 'doctor' health ping (default: http://127.0.0.1:4870)
  --sample                  Run built-in multi-turn session fixture in 'bench'
  --markdown                Print a shareable Markdown summary card in 'bench'
  --share                   Write signed SVG/JSON/Markdown benchmark artifacts in 'bench'
  --type <path|command>     Target type for 'policy check' (default: path)
  --write                   Write generated SKILL.md to disk in 'skill' command
  --policy                  Write starter ctxguard.toml policy file during 'init'
  --claude-global           Install hook into ~/.claude/settings.json during 'init'
  --all-users               Scan & configure all local OS user profiles for MDM fleet rollout
  --all                     Wire every supported client (Cursor, Windsurf, Cline/Roo, OpenCode, Copilot, Codex, Antigravity)
  --clients <list>          Comma-separated client IDs for 'init'
  --dry-run                 Preview fleet onboarding changes without writing files
  --json                    Machine-readable JSON output
  --stats                   Print savings metrics summary to stderr after wrap/read
  -h, --help                Show help
  -v, --version             Show version
`;

export function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

export function getNumFlag(args: string[], flag: string): number | undefined {
  const raw = getFlagValue(args, flag);
  if (!raw) return undefined;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

export async function readAllStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf-8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
  });
}
