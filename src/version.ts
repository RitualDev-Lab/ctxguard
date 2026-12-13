import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const FALLBACK_VERSION = "0.1.4";

function resolvePackageVersion(): string {
  try {
    let dir = path.dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 4; i++) {
      const candidate = path.join(dir, "package.json");
      if (fs.existsSync(candidate)) {
        const parsed = JSON.parse(fs.readFileSync(candidate, "utf-8")) as { version?: string };
        if (typeof parsed.version === "string" && parsed.version.length > 0) {
          return parsed.version;
        }
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch {
    // Fall back when running in an isolated bundle without package.json.
  }
  return FALLBACK_VERSION;
}

export const CTXGUARD_VERSION = resolvePackageVersion();
