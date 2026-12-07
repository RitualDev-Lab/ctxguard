import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface IndexedSymbol {
  name: string;
  kind: string;
  file: string;
  start_line: number;
  end_line: number;
  signature: string;
  calls: string[];
}

export interface FileIndexRecord {
  file: string;
  sha256: string;
  imports: string[];
  symbols: IndexedSymbol[];
}

export interface SemanticIndexSnapshot {
  version: number;
  commit_sha: string;
  dirty_tree_hash: string;
  index_key: string;
  updated_at: string;
  file_count: number;
  symbol_count: number;
  files: Record<string, FileIndexRecord>;
}

export interface CallerMatch {
  caller_symbol: string;
  file: string;
  line: number;
  signature: string;
}

export interface ImpactReport {
  target: string;
  definitions: IndexedSymbol[];
  direct_callers: CallerMatch[];
  transitive_symbols: string[];
  affected_files: string[];
}

const INDEXABLE_EXTS = new Set([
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

function gitOutput(workspaceDir: string, args: string[]): string {
  try {
    return execFileSync("git", args, {
      cwd: workspaceDir,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "";
  }
}

export function computeWorkspaceStateKey(workspaceDir: string): {
  commitSha: string;
  dirtyHash: string;
  indexKey: string;
} {
  const commitSha = gitOutput(workspaceDir, ["rev-parse", "HEAD"]) || "nogit";
  const porcelain = gitOutput(workspaceDir, ["status", "--porcelain"]) || "";
  const hash = crypto.createHash("sha256");
  hash.update(porcelain);

  if (porcelain) {
    for (const line of porcelain.split(/\r?\n/)) {
      const rel = line.slice(3).trim();
      if (!rel) continue;
      const abs = path.resolve(workspaceDir, rel);
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        hash.update(rel);
        hash.update(fs.readFileSync(abs));
      }
    }
  }

  const dirtyHash = hash.digest("hex").slice(0, 16);
  return {
    commitSha,
    dirtyHash,
    indexKey: `${commitSha.slice(0, 12)}:${dirtyHash}`,
  };
}

function walkSourceFiles(dir: string, root: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        walkSourceFiles(path.join(dir, entry.name), root, out);
      }
      continue;
    }
    if (entry.isFile() && INDEXABLE_EXTS.has(path.extname(entry.name).toLowerCase())) {
      out.push(path.relative(root, path.join(dir, entry.name)).replace(/\\/g, "/"));
    }
  }
  return out;
}

function extractFileSymbolsAndCalls(
  relPath: string,
  content: string,
): Omit<FileIndexRecord, "sha256"> {
  const lines = content.split(/\r?\n/);
  const imports: string[] = [];
  const symbols: IndexedSymbol[] = [];
  const ext = path.extname(relPath).toLowerCase();

  for (const line of lines) {
    const trimmed = line.trim();
    if (
      trimmed.startsWith("import ") ||
      trimmed.startsWith("from ") ||
      trimmed.startsWith("use ")
    ) {
      imports.push(trimmed.slice(0, 140));
    }
  }

  const defRegex =
    ext === ".py" || ext === ".pyi"
      ? /^(\s*)(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)/
      : /^(?:export\s+)?(?:default\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(function\*?|class|interface|type|enum|fn|struct|impl|func)\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)/;
  const callRegex = /\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  const ignoreCalls = new Set([
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "sizeof",
    "match",
  ]);

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trimStart();
    const match = defRegex.exec(trimmed);
    if (!match) continue;

    const kind = ext === ".py" || ext === ".pyi" ? match[2] : match[1];
    const name = ext === ".py" || ext === ".pyi" ? match[3] : match[2];
    const startLine = i + 1;

    // Estimate symbol body span cleanly
    let endLine = Math.min(lines.length, startLine + 40);
    if (ext !== ".py" && ext !== ".pyi" && lines[i].includes("{")) {
      let depth = 0;
      for (let j = i; j < Math.min(lines.length, i + 200); j += 1) {
        for (const ch of lines[j]) {
          if (ch === "{") depth += 1;
          else if (ch === "}") depth -= 1;
        }
        if (depth <= 0 && j > i) {
          endLine = j + 1;
          break;
        }
      }
    } else if (ext === ".py" || ext === ".pyi") {
      const baseIndent = lines[i].length - trimmed.length;
      for (let j = i + 1; j < Math.min(lines.length, i + 200); j += 1) {
        const next = lines[j];
        if (!next.trim()) continue;
        const indent = next.length - next.trimStart().length;
        if (indent <= baseIndent && !next.trimStart().startsWith("#")) {
          endLine = j;
          break;
        }
        endLine = j + 1;
      }
    }

    const bodySlice = lines.slice(i, endLine).join("\n");
    const calls = new Set<string>();
    callRegex.lastIndex = 0;
    let cMatch = callRegex.exec(bodySlice);
    while (cMatch) {
      const callee = cMatch[1];
      if (callee !== name && !ignoreCalls.has(callee)) {
        calls.add(callee);
      }
      cMatch = callRegex.exec(bodySlice);
    }

    symbols.push({
      name,
      kind,
      file: relPath,
      start_line: startLine,
      end_line: endLine,
      signature: trimmed.slice(0, 120),
      calls: Array.from(calls).sort(),
    });
  }

  return { file: relPath, imports, symbols };
}

/**
 * Persistent cross-session Semantic Repository Index keyed by git commit SHA + dirty tree hashes.
 * Syncs with SQLite (`node:sqlite` on Node 22.5+) when available and stores portable JSON state in `.ctxguard/`.
 */
export class PersistentSemanticIndex {
  public readonly jsonPath: string;
  public readonly sqlitePath: string;

  constructor(private readonly workspaceDir = process.cwd()) {
    this.jsonPath = path.join(workspaceDir, ".ctxguard", "semantic-index.json");
    this.sqlitePath = path.join(workspaceDir, ".ctxguard", "semantic-index.sqlite");
  }

  loadCached(): SemanticIndexSnapshot | null {
    try {
      if (fs.existsSync(this.jsonPath)) {
        return JSON.parse(fs.readFileSync(this.jsonPath, "utf-8")) as SemanticIndexSnapshot;
      }
    } catch {
      return null;
    }
    return null;
  }

  private async persistSqlite(snapshot: SemanticIndexSnapshot): Promise<void> {
    try {
      const modName = "node:sqlite";
      const sqliteMod = (await import(modName)) as {
        DatabaseSync?: new (
          path: string,
        ) => {
          exec(sql: string): void;
          prepare(sql: string): { run(...args: unknown[]): void };
          close(): void;
        };
      };
      if (!sqliteMod.DatabaseSync) return;
      const db = new sqliteMod.DatabaseSync(this.sqlitePath);
      db.exec(`
        CREATE TABLE IF NOT EXISTS index_meta (
          index_key TEXT PRIMARY KEY,
          commit_sha TEXT NOT NULL,
          dirty_tree_hash TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS symbols (
          file TEXT NOT NULL,
          name TEXT NOT NULL,
          kind TEXT NOT NULL,
          start_line INTEGER NOT NULL,
          end_line INTEGER NOT NULL,
          signature TEXT NOT NULL,
          calls_json TEXT NOT NULL
        );
        DELETE FROM symbols;
      `);
      db.prepare(
        "INSERT OR REPLACE INTO index_meta (index_key, commit_sha, dirty_tree_hash, updated_at) VALUES (?, ?, ?, ?)",
      ).run(snapshot.index_key, snapshot.commit_sha, snapshot.dirty_tree_hash, snapshot.updated_at);
      const ins = db.prepare(
        "INSERT INTO symbols (file, name, kind, start_line, end_line, signature, calls_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
      );
      for (const fRec of Object.values(snapshot.files)) {
        for (const sym of fRec.symbols) {
          ins.run(
            sym.file,
            sym.name,
            sym.kind,
            sym.start_line,
            sym.end_line,
            sym.signature,
            JSON.stringify(sym.calls),
          );
        }
      }
      db.close();
    } catch {
      // Node 20 or restricted builds continue seamlessly with `.ctxguard/semantic-index.json`.
    }
  }

  /**
   * Incrementally indexes changed/new source files and updates persisted snapshot.
   */
  async refresh(force = false): Promise<SemanticIndexSnapshot> {
    const state = computeWorkspaceStateKey(this.workspaceDir);
    const cached = force ? null : this.loadCached();
    if (cached && cached.index_key === state.indexKey) {
      return cached;
    }

    const relFiles = walkSourceFiles(this.workspaceDir, this.workspaceDir);
    const nextFiles: Record<string, FileIndexRecord> = {};
    let symbolCount = 0;

    for (const rel of relFiles) {
      const abs = path.join(this.workspaceDir, rel);
      const raw = fs.readFileSync(abs, "utf-8");
      const sha256 = crypto.createHash("sha256").update(raw).digest("hex");
      const prev = cached?.files[rel];
      const rec: FileIndexRecord =
        prev && prev.sha256 === sha256
          ? prev
          : {
              sha256,
              ...extractFileSymbolsAndCalls(rel, raw),
            };
      nextFiles[rel] = rec;
      symbolCount += rec.symbols.length;
    }

    const snapshot: SemanticIndexSnapshot = {
      version: 1,
      commit_sha: state.commitSha,
      dirty_tree_hash: state.dirtyHash,
      index_key: state.indexKey,
      updated_at: new Date().toISOString(),
      file_count: relFiles.length,
      symbol_count: symbolCount,
      files: nextFiles,
    };

    fs.mkdirSync(path.dirname(this.jsonPath), { recursive: true });
    fs.writeFileSync(this.jsonPath, JSON.stringify(snapshot, null, 2), "utf-8");
    await this.persistSqlite(snapshot);
    return snapshot;
  }

  async findSymbol(query: string): Promise<IndexedSymbol[]> {
    const snap = await this.refresh();
    const q = query.trim().toLowerCase();
    const matches: IndexedSymbol[] = [];
    for (const fRec of Object.values(snap.files)) {
      for (const sym of fRec.symbols) {
        if (sym.name.toLowerCase() === q || sym.name.toLowerCase().includes(q)) {
          matches.push(sym);
        }
      }
    }
    return matches.sort((a, b) => {
      const aExact = a.name.toLowerCase() === q ? 0 : 1;
      const bExact = b.name.toLowerCase() === q ? 0 : 1;
      return aExact - bExact || a.file.localeCompare(b.file);
    });
  }

  async findCallers(targetSymbol: string): Promise<CallerMatch[]> {
    const snap = await this.refresh();
    const callers: CallerMatch[] = [];
    for (const fRec of Object.values(snap.files)) {
      for (const sym of fRec.symbols) {
        if (sym.calls.includes(targetSymbol)) {
          callers.push({
            caller_symbol: sym.name,
            file: sym.file,
            line: sym.start_line,
            signature: sym.signature,
          });
        }
      }
    }
    return callers;
  }

  async analyzeImpact(targetSymbol: string, hops = 2): Promise<ImpactReport> {
    const snap = await this.refresh();
    const definitions: IndexedSymbol[] = [];
    const reverse = new Map<string, CallerMatch[]>();

    for (const fRec of Object.values(snap.files)) {
      for (const sym of fRec.symbols) {
        if (sym.name === targetSymbol) definitions.push(sym);
        for (const callee of sym.calls) {
          const list = reverse.get(callee) ?? [];
          list.push({
            caller_symbol: sym.name,
            file: sym.file,
            line: sym.start_line,
            signature: sym.signature,
          });
          reverse.set(callee, list);
        }
      }
    }

    const directCallers = reverse.get(targetSymbol) ?? [];
    const affectedFiles = new Set<string>(definitions.map((d) => d.file));
    const visited = new Set<string>([targetSymbol]);
    let frontier = directCallers;

    for (let h = 0; h < Math.max(1, hops); h += 1) {
      const nextFrontier: CallerMatch[] = [];
      for (const hit of frontier) {
        affectedFiles.add(hit.file);
        if (!visited.has(hit.caller_symbol)) {
          visited.add(hit.caller_symbol);
          for (const up of reverse.get(hit.caller_symbol) ?? []) {
            nextFrontier.push(up);
          }
        }
      }
      frontier = nextFrontier;
      if (frontier.length === 0) break;
    }

    visited.delete(targetSymbol);
    return {
      target: targetSymbol,
      definitions,
      direct_callers: directCallers,
      transitive_symbols: Array.from(visited).sort(),
      affected_files: Array.from(affectedFiles).sort(),
    };
  }

  async exportBundle(
    outFile?: string,
  ): Promise<{ bundlePath: string; snapshot: SemanticIndexSnapshot }> {
    const snapshot = await this.refresh();
    const target = outFile ?? path.join(this.workspaceDir, ".ctxguard", "team-semantic-index.json");
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, JSON.stringify(snapshot, null, 2), "utf-8");
    return { bundlePath: target, snapshot };
  }

  importBundle(bundleFile: string): SemanticIndexSnapshot {
    const data = JSON.parse(fs.readFileSync(bundleFile, "utf-8")) as SemanticIndexSnapshot;
    fs.mkdirSync(path.dirname(this.jsonPath), { recursive: true });
    fs.writeFileSync(this.jsonPath, JSON.stringify(data, null, 2), "utf-8");
    return data;
  }
}
