/**
 * Shared directory exclusion list for workspace traversals (checkpoints, semantic indexing, AST refactors, CoW overlays).
 */
export const WORKSPACE_SKIP_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".git",
  "dist",
  "target",
  ".ctxguard",
  ".next",
  "__pycache__",
  ".venv",
]);
