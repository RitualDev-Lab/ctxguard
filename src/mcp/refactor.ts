import fs from "node:fs";
import path from "node:path";
import type { CtxGuardEngine } from "../core/engine.js";

export type LexRegionKind = "code" | "string" | "comment";

export interface LexRegion {
  kind: LexRegionKind;
  start: number;
  end: number;
}

export interface FileEditPreview {
  file: string;
  replacements: number;
  sample_hunk: string;
}

export interface RefactorOperationResult {
  operation: "rename_symbol" | "regex_replace_ast";
  dry_run: boolean;
  files_scanned: number;
  modified_files: string[];
  total_replacements: number;
  previews: FileEditPreview[];
}

const SOURCE_EXTS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".pyi",
  ".rs",
  ".go",
]);

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "target",
  ".ctxguard",
  ".next",
  "__pycache__",
  ".venv",
]);

function collectSourceFiles(workspaceDir: string, requestedFiles?: string[]): string[] {
  if (requestedFiles && requestedFiles.length > 0) {
    return requestedFiles.map((f) => f.replace(/\\/g, "/").replace(/^\.\//, ""));
  }
  const results: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path.join(dir, entry.name));
        continue;
      }
      if (entry.isFile() && SOURCE_EXTS.has(path.extname(entry.name).toLowerCase())) {
        results.push(path.relative(workspaceDir, path.join(dir, entry.name)).replace(/\\/g, "/"));
      }
    }
  };
  walk(workspaceDir);
  return results.sort();
}

/**
 * Partition source text into `code`, `string`, and `comment` spans across TS/JS/Py/Rust/Go
 * so deterministic refactors skip comments and string literals safely.
 */
export function scanLexRegions(source: string, filePath: string): LexRegion[] {
  const ext = path.extname(filePath).toLowerCase();
  const isPython = ext === ".py" || ext === ".pyi";
  const regions: LexRegion[] = [];
  let i = 0;
  let codeStart = 0;

  const flushCode = (end: number) => {
    if (end > codeStart) {
      regions.push({ kind: "code", start: codeStart, end });
    }
  };

  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1] ?? "";

    // Python line comments `# ...`
    if (isPython && ch === "#") {
      flushCode(i);
      const start = i;
      while (i < source.length && source[i] !== "\n") i += 1;
      regions.push({ kind: "comment", start, end: i });
      codeStart = i;
      continue;
    }

    // C-family line comment `// ...`
    if (!isPython && ch === "/" && next === "/") {
      flushCode(i);
      const start = i;
      while (i < source.length && source[i] !== "\n") i += 1;
      regions.push({ kind: "comment", start, end: i });
      codeStart = i;
      continue;
    }

    // C-family block comment `/* ... */`
    if (!isPython && ch === "/" && next === "*") {
      flushCode(i);
      const start = i;
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        i += 1;
      }
      i = Math.min(source.length, i + 2);
      regions.push({ kind: "comment", start, end: i });
      codeStart = i;
      continue;
    }

    // Python triple-quoted strings `"""..."""` or `'''...'''`
    if (isPython && (source.startsWith('"""', i) || source.startsWith("'''", i))) {
      flushCode(i);
      const quote = source.slice(i, i + 3);
      const start = i;
      i += 3;
      while (i < source.length && !source.startsWith(quote, i)) {
        if (source[i] === "\\") i += 2;
        else i += 1;
      }
      i = Math.min(source.length, i + 3);
      regions.push({ kind: "string", start, end: i });
      codeStart = i;
      continue;
    }

    // Quoted strings `"..."`, `'...'`, or JS template literals `` `...` ``
    if (ch === '"' || ch === "'" || (!isPython && ch === "`")) {
      flushCode(i);
      const quote = ch;
      const start = i;
      i += 1;
      while (i < source.length && source[i] !== quote) {
        if (source[i] === "\\") {
          i += 2;
        } else {
          i += 1;
        }
      }
      i = Math.min(source.length, i + 1);
      regions.push({ kind: "string", start, end: i });
      codeStart = i;
      continue;
    }

    i += 1;
  }

  flushCode(source.length);
  return regions;
}

function buildCompactHunk(before: string, after: string, maxLines = 4): string {
  const bLines = before.split(/\r?\n/);
  const aLines = after.split(/\r?\n/);
  const diffs: string[] = [];
  const limit = Math.max(bLines.length, aLines.length);
  for (let idx = 0; idx < limit; idx += 1) {
    if (bLines[idx] !== aLines[idx]) {
      diffs.push(`L${idx + 1}: - ${bLines[idx]?.trim() ?? ""} | + ${aLines[idx]?.trim() ?? ""}`);
      if (diffs.length >= maxLines) break;
    }
  }
  return diffs.join("\n");
}

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function applyRegionScopedReplace(
  source: string,
  filePath: string,
  matcher: RegExp,
  replacer: string,
  includeStrings: boolean,
): { updated: string; replacements: number } {
  const regions = scanLexRegions(source, filePath);
  const globalFlags = matcher.flags.includes("g") ? matcher.flags : `${matcher.flags}g`;
  const re = new RegExp(matcher.source, globalFlags);

  let replacements = 0;
  let updated = "";

  for (const region of regions) {
    const chunk = source.slice(region.start, region.end);
    const eligible = region.kind === "code" || (includeStrings && region.kind === "string");
    if (!eligible) {
      updated += chunk;
      continue;
    }
    re.lastIndex = 0;
    const replaced = chunk.replace(re, (...args) => {
      replacements += 1;
      // Support standard `$1`, `$$`, `$&` backreferences cleanly when matches succeed
      const fullMatch = args[0] as string;
      const captures = args.slice(1, -2) as Array<string | undefined>;
      return replacer.replace(/\$(\$|&|\d+)/g, (tok, key: string) => {
        if (key === "$") return "$";
        if (key === "&") return fullMatch;
        const idx = Number.parseInt(key, 10) - 1;
        return captures[idx] ?? tok;
      });
    });
    updated += replaced;
  }

  return { updated, replacements };
}

function runWorkspaceAstRefactor(
  workspaceDir: string,
  engine: CtxGuardEngine,
  opts: {
    operation: "rename_symbol" | "regex_replace_ast";
    auditTarget: string;
    matcher: RegExp;
    replacement: string;
    files?: string[];
    includeStrings?: boolean;
    dryRun?: boolean;
  },
): RefactorOperationResult {
  const candidateFiles = collectSourceFiles(workspaceDir, opts.files);
  const modifiedFiles: string[] = [];
  const previews: FileEditPreview[] = [];
  let totalReplacements = 0;

  for (const rel of candidateFiles) {
    if (!engine.checkPathPolicy(rel).allowed) continue;

    const abs = path.resolve(workspaceDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;

    const raw = fs.readFileSync(abs, "utf-8");
    const { updated, replacements } = applyRegionScopedReplace(
      raw,
      rel,
      opts.matcher,
      opts.replacement,
      opts.includeStrings ?? false,
    );
    if (replacements > 0 && updated !== raw) {
      modifiedFiles.push(rel);
      totalReplacements += replacements;
      previews.push({
        file: rel,
        replacements,
        sample_hunk: buildCompactHunk(raw, updated),
      });
      if (!opts.dryRun) {
        fs.writeFileSync(abs, updated, "utf-8");
      }
    }
  }

  engine.recordAudit({
    action: `mcp:${opts.operation}`,
    target: opts.auditTarget,
    decision: "allow",
    raw_tokens: candidateFiles.length,
    kept_tokens: totalReplacements,
  });

  return {
    operation: opts.operation,
    dry_run: opts.dryRun ?? false,
    files_scanned: candidateFiles.length,
    modified_files: modifiedFiles,
    total_replacements: totalReplacements,
    previews,
  };
}

/**
 * Deterministically rename a symbol identifier across workspace source files,
 * skipping comments and string literals unless otherwise specified.
 */
export function renameSymbolAcrossWorkspace(
  workspaceDir: string,
  engine: CtxGuardEngine,
  opts: {
    oldName: string;
    newName: string;
    files?: string[];
    includeStrings?: boolean;
    dryRun?: boolean;
  },
): RefactorOperationResult {
  const oldIdent = opts.oldName.trim();
  const newIdent = opts.newName.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(oldIdent) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(newIdent)) {
    throw new Error("oldName and newName must be valid code identifiers");
  }

  return runWorkspaceAstRefactor(workspaceDir, engine, {
    operation: "rename_symbol",
    auditTarget: `${oldIdent} -> ${newIdent}`,
    matcher: new RegExp(`\\b${escapeRegExp(oldIdent)}\\b`, "g"),
    replacement: newIdent,
    files: opts.files,
    includeStrings: opts.includeStrings,
    dryRun: opts.dryRun,
  });
}

/**
 * Deterministically apply regex search-and-replace scoped strictly to code AST spans
 * (skipping comments and string literals by default).
 */
export function regexReplaceAstScoped(
  workspaceDir: string,
  engine: CtxGuardEngine,
  opts: {
    pattern: string;
    replacement: string;
    flags?: string;
    files?: string[];
    includeStrings?: boolean;
    dryRun?: boolean;
  },
): RefactorOperationResult {
  return runWorkspaceAstRefactor(workspaceDir, engine, {
    operation: "regex_replace_ast",
    auditTarget: opts.pattern,
    matcher: new RegExp(opts.pattern, opts.flags ?? "g"),
    replacement: opts.replacement,
    files: opts.files,
    includeStrings: opts.includeStrings,
    dryRun: opts.dryRun,
  });
}
