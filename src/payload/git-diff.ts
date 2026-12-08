import fs from "node:fs";
import path from "node:path";

const LOCKFILE_RE =
  /(?:^|\/)(?:pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lockb|Cargo\.lock|poetry\.lock|go\.sum|composer\.lock|Gemfile\.lock|uv\.lock)$/i;
const GENERATED_RE = /(?:\.min\.(?:js|css)|\.bundle\.js|\.pb\.go|\.generated\.[a-z]+)$/i;

export function looksLikeGitDiff(raw: string): boolean {
  const lines = raw.split(/\r?\n/, 15);
  return lines.some((l) => l.startsWith("diff --git "));
}

function isCollapsedArtifact(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  return (
    LOCKFILE_RE.test(normalized) ||
    GENERATED_RE.test(normalized) ||
    normalized.startsWith("dist/") ||
    normalized.includes("/dist/")
  );
}

function resolveEnclosingSymbolFromWorkspace(
  workspaceDir: string | undefined,
  relPath: string,
  hunkLine: number,
  hunkHeaderSuffix: string,
): string | null {
  if (hunkHeaderSuffix.trim()) {
    return hunkHeaderSuffix.trim();
  }
  if (!workspaceDir || hunkLine <= 0) return null;

  const abs = path.resolve(workspaceDir, relPath);
  if (!fs.existsSync(abs)) return null;
  try {
    const fileLines = fs.readFileSync(abs, "utf-8").split(/\r?\n/);
    const idxStart = Math.min(fileLines.length - 1, hunkLine - 1);
    const sigPattern =
      /^\s*(?:export\s+)?(?:async\s+)?(?:function\s+[A-Za-z0-9_]+|class\s+[A-Za-z0-9_]+|interface\s+[A-Za-z0-9_]+|(?:pub\s+)?(?:async\s+)?fn\s+[A-Za-z0-9_]+|def\s+[A-Za-z0-9_]+|func\s+(?:\([^)]+\)\s*)?[A-Za-z0-9_]+)/;
    for (let i = idxStart; i >= Math.max(0, idxStart - 80); i -= 1) {
      if (sigPattern.test(fileLines[i])) {
        return fileLines[i].trim().slice(0, 100);
      }
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Slices unified `git diff` output semantically:
 * - Auto-collapses lockfiles (`pnpm-lock.yaml`, `Cargo.lock`, etc.) & generated files into dep summaries.
 * - Annotates source hunks with enclosing AST function/class signatures.
 */
export function sliceSemanticGitDiff(raw: string, workspaceDir?: string): string {
  const lines = raw.split(/\r?\n/);
  const blocks: string[][] = [];
  let current: string[] = [];

  for (const line of lines) {
    if (line.startsWith("diff --git ")) {
      if (current.length > 0) blocks.push(current);
      current = [line];
    } else {
      current.push(line);
    }
  }
  if (current.length > 0) blocks.push(current);

  const out: string[] = [];
  let lockfilesCollapsed = 0;

  for (const blk of blocks) {
    const header = blk[0] ?? "";
    const diffPrefix = "diff --git a/";
    let relPath = "";
    if (header.startsWith(diffPrefix)) {
      const bIdx = header.indexOf(" b/", diffPrefix.length + 1);
      if (bIdx !== -1 && bIdx + 3 < header.length) {
        relPath = header.slice(bIdx + 3);
      }
    }

    if (relPath && isCollapsedArtifact(relPath)) {
      lockfilesCollapsed += 1;
      let added = 0;
      let removed = 0;
      let depHits = 0;
      for (const l of blk.slice(1)) {
        if (l.startsWith("+++") || l.startsWith("---")) continue;
        if (l.startsWith("+")) {
          added += 1;
          if (/["']?name["']?\s*=|\bversion\s*[:=]|\/[^/\s]+@[\d.]+/i.test(l)) depHits += 1;
        } else if (l.startsWith("-")) {
          removed += 1;
        }
      }
      const depNote = depHits > 0 ? `, ~${depHits} package/dep entries` : "";
      out.push(
        `${header}\n[ctxguard semantic diff: collapsed generated/lockfile '${relPath}' (+${added}/-${removed} lines${depNote})]`,
      );
      continue;
    }

    for (const l of blk) {
      const hunkMatch = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(l);
      if (hunkMatch) {
        const lineNum = Number.parseInt(hunkMatch[1], 10);
        const enclosing = resolveEnclosingSymbolFromWorkspace(
          workspaceDir,
          relPath,
          lineNum,
          hunkMatch[2] ?? "",
        );
        if (enclosing && !(hunkMatch[2] ?? "").trim()) {
          out.push(`${l} [enclosing: ${enclosing}]`);
        } else {
          out.push(l);
        }
      } else {
        out.push(l);
      }
    }
  }

  if (lockfilesCollapsed > 0) {
    out.push(
      `[ctxguard semantic diff: collapsed ${lockfilesCollapsed} lockfile/generated artifacts]`,
    );
  }
  return out.join("\n");
}
