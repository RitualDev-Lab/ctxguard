import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface CheckpointFileEntry {
  sha256: string;
  content_b64: string;
}

export interface CheckpointMetadata {
  id: string;
  label: string;
  session_id: string;
  created_at: string;
  git_head: string | null;
  git_tree: string | null;
  file_count: number;
}

interface StoredCheckpoint extends CheckpointMetadata {
  files: Record<string, CheckpointFileEntry>;
}

export interface CheckpointDiffEntry {
  file: string;
  change: "modified" | "added" | "deleted";
  hunk_preview: string;
}

export interface CheckpointDiffSummary {
  checkpoint_id: string;
  label: string;
  has_changes: boolean;
  modified_count: number;
  added_count: number;
  deleted_count: number;
  entries: CheckpointDiffEntry[];
  summary_markdown: string;
}

export interface CheckpointRollbackResult {
  checkpoint_id: string;
  restored_files: string[];
  removed_added_files: string[];
}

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

const MAX_SNAPSHOT_BYTES = 1024 * 1024;

function tryGit(workspaceDir: string, args: string[]): string | null {
  try {
    const out = execFileSync("git", args, {
      cwd: workspaceDir,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    return out || null;
  } catch {
    return null;
  }
}

function collectWorkspaceFiles(workspaceDir: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          walk(path.join(dir, entry.name));
        }
        continue;
      }
      if (!entry.isFile()) continue;
      const full = path.join(dir, entry.name);
      const st = fs.statSync(full);
      if (st.size <= MAX_SNAPSHOT_BYTES) {
        out.push(path.relative(workspaceDir, full).replace(/\\/g, "/"));
      }
    }
  };
  walk(workspaceDir);
  return out.sort();
}

function compactTextDiff(beforeText: string, afterText: string, maxLines = 4): string {
  const bLines = beforeText.split(/\r?\n/);
  const aLines = afterText.split(/\r?\n/);
  const hunks: string[] = [];
  const limit = Math.max(bLines.length, aLines.length);
  for (let i = 0; i < limit; i += 1) {
    if (bLines[i] !== aLines[i]) {
      if (bLines[i] !== undefined) hunks.push(`- L${i + 1}: ${bLines[i]}`);
      if (aLines[i] !== undefined) hunks.push(`+ L${i + 1}: ${aLines[i]}`);
      if (hunks.length >= maxLines) break;
    }
  }
  return hunks.join("\n");
}

/**
 * Lightweight Plan-and-Verify workspace checkpoints stored in `.ctxguard/checkpoints/`.
 * Captures git tree references when available alongside portable file snapshots so
 * rollbacks and failure-diff summaries work deterministically across any workspace.
 */
export class CheckpointManager {
  public readonly dir: string;
  private readonly latestPath: string;

  constructor(private readonly workspaceDir = process.cwd()) {
    this.dir = path.join(workspaceDir, ".ctxguard", "checkpoints");
    this.latestPath = path.join(this.dir, "latest.json");
  }

  private checkpointPath(id: string): string {
    return path.join(this.dir, `${id}.json`);
  }

  private loadCheckpoint(checkpointId?: string): StoredCheckpoint | null {
    let targetId = checkpointId;
    if (!targetId && fs.existsSync(this.latestPath)) {
      try {
        const latest = JSON.parse(fs.readFileSync(this.latestPath, "utf-8")) as { id?: string };
        targetId = latest.id;
      } catch {
        return null;
      }
    }
    if (!targetId) return null;
    const p = this.checkpointPath(targetId);
    if (!fs.existsSync(p)) return null;
    try {
      return JSON.parse(fs.readFileSync(p, "utf-8")) as StoredCheckpoint;
    } catch {
      return null;
    }
  }

  /**
   * Snapshot current workspace file states and git metadata prior to risky multi-file edits.
   */
  create(label = "pre-edit", sessionId = "default"): CheckpointMetadata {
    fs.mkdirSync(this.dir, { recursive: true });
    const id = `chk-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`;
    const files: Record<string, CheckpointFileEntry> = {};

    for (const rel of collectWorkspaceFiles(this.workspaceDir)) {
      const abs = path.join(this.workspaceDir, rel);
      const buf = fs.readFileSync(abs);
      files[rel] = {
        sha256: crypto.createHash("sha256").update(buf).digest("hex"),
        content_b64: buf.toString("base64"),
      };
    }

    const stored: StoredCheckpoint = {
      id,
      label,
      session_id: sessionId,
      created_at: new Date().toISOString(),
      git_head: tryGit(this.workspaceDir, ["rev-parse", "HEAD"]),
      git_tree: tryGit(this.workspaceDir, ["write-tree"]),
      file_count: Object.keys(files).length,
      files,
    };

    fs.writeFileSync(this.checkpointPath(id), JSON.stringify(stored, null, 2), "utf-8");
    fs.writeFileSync(this.latestPath, JSON.stringify({ id }, null, 2), "utf-8");

    const { files: _omitted, ...meta } = stored;
    return meta;
  }

  list(): CheckpointMetadata[] {
    if (!fs.existsSync(this.dir)) return [];
    const items: CheckpointMetadata[] = [];
    for (const entry of fs.readdirSync(this.dir)) {
      if (!entry.startsWith("chk-") || !entry.endsWith(".json")) continue;
      try {
        const parsed = JSON.parse(
          fs.readFileSync(path.join(this.dir, entry), "utf-8"),
        ) as StoredCheckpoint;
        const { files: _omitted, ...meta } = parsed;
        items.push(meta);
      } catch {
        // ignore corrupt metadata file
      }
    }
    return items.sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  /**
   * Compute a compact semantic diff summary between a checkpoint and the current workspace.
   */
  diff(checkpointId?: string): CheckpointDiffSummary | null {
    const snap = this.loadCheckpoint(checkpointId);
    if (!snap) return null;

    const currentFiles = new Set(collectWorkspaceFiles(this.workspaceDir));
    const entries: CheckpointDiffEntry[] = [];
    let modifiedCount = 0;
    let addedCount = 0;
    let deletedCount = 0;

    for (const [rel, prevEntry] of Object.entries(snap.files)) {
      const abs = path.join(this.workspaceDir, rel);
      if (!currentFiles.has(rel) || !fs.existsSync(abs)) {
        deletedCount += 1;
        entries.push({ file: rel, change: "deleted", hunk_preview: `(deleted since ${snap.id})` });
        continue;
      }
      const curBuf = fs.readFileSync(abs);
      const curHash = crypto.createHash("sha256").update(curBuf).digest("hex");
      if (curHash !== prevEntry.sha256) {
        modifiedCount += 1;
        const beforeText = Buffer.from(prevEntry.content_b64, "base64").toString("utf-8");
        const afterText = curBuf.toString("utf-8");
        entries.push({
          file: rel,
          change: "modified",
          hunk_preview: compactTextDiff(beforeText, afterText),
        });
      }
    }

    for (const rel of currentFiles) {
      if (!snap.files[rel]) {
        addedCount += 1;
        const snippet = fs
          .readFileSync(path.join(this.workspaceDir, rel), "utf-8")
          .split(/\r?\n/)
          .slice(0, 3)
          .join("\n");
        entries.push({ file: rel, change: "added", hunk_preview: snippet });
      }
    }

    const lines = [
      `[ctxguard checkpoint ${snap.id} (${snap.label}): modified=${modifiedCount}, added=${addedCount}, deleted=${deletedCount}]`,
    ];
    for (const e of entries.slice(0, 8)) {
      lines.push(`• ${e.change.toUpperCase()} ${e.file}`);
      if (e.hunk_preview) lines.push(e.hunk_preview);
    }

    return {
      checkpoint_id: snap.id,
      label: snap.label,
      has_changes: entries.length > 0,
      modified_count: modifiedCount,
      added_count: addedCount,
      deleted_count: deletedCount,
      entries,
      summary_markdown: lines.join("\n"),
    };
  }

  /**
   * Deterministically roll back workspace files to a stored checkpoint, removing added files.
   */
  rollback(checkpointId?: string): CheckpointRollbackResult {
    const snap = this.loadCheckpoint(checkpointId);
    if (!snap) {
      throw new Error(`Checkpoint not found: ${checkpointId ?? "latest"}`);
    }

    const currentFiles = collectWorkspaceFiles(this.workspaceDir);
    const removedAddedFiles: string[] = [];
    const restoredFiles: string[] = [];

    for (const rel of currentFiles) {
      if (!snap.files[rel]) {
        fs.rmSync(path.join(this.workspaceDir, rel), { force: true });
        removedAddedFiles.push(rel);
      }
    }

    for (const [rel, entry] of Object.entries(snap.files)) {
      const abs = path.join(this.workspaceDir, rel);
      const expected = Buffer.from(entry.content_b64, "base64");
      const same =
        fs.existsSync(abs) &&
        crypto.createHash("sha256").update(fs.readFileSync(abs)).digest("hex") === entry.sha256;
      if (!same) {
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, expected);
        restoredFiles.push(rel);
      }
    }

    return {
      checkpoint_id: snap.id,
      restored_files: restoredFiles,
      removed_added_files: removedAddedFiles,
    };
  }
}
