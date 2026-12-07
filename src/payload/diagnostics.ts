interface DiagnosticGroup {
  key: string;
  tool: string;
  code: string;
  rootCause: string;
  sampleMessage: string;
  locations: string[];
  files: Set<string>;
  count: number;
}

const TSC_RE = /^(.+?)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$/;
const MYPY_RE = /^(.+?):(\d+):(?:\d+:)?\s+error:\s+(.+?)(?:\s+\[([a-z-]+)\])?$/i;
const CARGO_RE = /^error(?:\[(E\d+)\])?:\s+(.+)$/;
const CARGO_LOC_RE = /^\s*-->\s+(.+:\d+:\d+)$/;
const ESLINT_LOC_RE = /^\s*(\d+:\d+)\s+error\s+(.+?)\s{2,}([@a-z0-9_/-]+)$/i;

function extractRootCauseSymbol(msg: string): string {
  const quoted = /'([^']{1,60})'/.exec(msg);
  if (quoted) return quoted[1];
  const backticked = /`([^`]{1,60})`/.exec(msg);
  if (backticked) return backticked[1];
  return msg.slice(0, 64);
}

export function looksLikeDiagnostics(raw: string): boolean {
  let matches = 0;
  for (const line of raw.split(/\r?\n/)) {
    if (
      TSC_RE.test(line) ||
      CARGO_RE.test(line) ||
      MYPY_RE.test(line) ||
      ESLINT_LOC_RE.test(line)
    ) {
      matches += 1;
      if (matches >= 3) return true;
    }
  }
  return false;
}

/**
 * Groups cascading `tsc`, `cargo check`, `mypy`, and `eslint` errors by root-cause symbol/code.
 */
export function groupCompilerDiagnostics(raw: string): string {
  const groups = new Map<string, DiagnosticGroup>();
  const passthrough: string[] = [];
  const lines = raw.split(/\r?\n/);

  let lastCargoKey: string | null = null;
  let currentEslintFile = "";
  let totalGrouped = 0;

  const addDiag = (
    tool: string,
    code: string,
    file: string,
    loc: string,
    message: string,
  ): void => {
    totalGrouped += 1;
    const rootCause = extractRootCauseSymbol(message);
    const key = `${tool}::${code}::${rootCause}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        key,
        tool,
        code,
        rootCause,
        sampleMessage: message,
        locations: [],
        files: new Set(),
        count: 0,
      };
      groups.set(key, g);
    }
    g.count += 1;
    if (file) g.files.add(file);
    if (loc && g.locations.length < 3 && !g.locations.includes(loc)) {
      g.locations.push(loc);
    }
  };

  for (const line of lines) {
    const trimmed = line.trimEnd();
    if (!trimmed) continue;

    const tsc = TSC_RE.exec(trimmed);
    if (tsc) {
      addDiag("tsc", tsc[4], tsc[1], `${tsc[1]}:${tsc[2]}:${tsc[3]}`, tsc[5]);
      lastCargoKey = null;
      continue;
    }

    const cargo = CARGO_RE.exec(trimmed);
    if (cargo) {
      const code = cargo[1] ?? "RUSTC";
      const rootCause = extractRootCauseSymbol(cargo[2]);
      lastCargoKey = `cargo::${code}::${rootCause}`;
      addDiag("cargo", code, "", "", cargo[2]);
      continue;
    }

    const cargoLoc = CARGO_LOC_RE.exec(trimmed);
    if (cargoLoc && lastCargoKey) {
      const g = groups.get(lastCargoKey);
      if (g) {
        const fileOnly = cargoLoc[1].split(":")[0] ?? cargoLoc[1];
        g.files.add(fileOnly);
        if (g.locations.length < 3) g.locations.push(cargoLoc[1]);
      }
      continue;
    }

    const mypy = MYPY_RE.exec(trimmed);
    if (mypy) {
      addDiag("mypy", mypy[4] ?? "mypy", mypy[1], `${mypy[1]}:${mypy[2]}`, mypy[3]);
      continue;
    }

    if (/^[A-Za-z0-9_./\\-]+\.[tj]sx?$/.test(trimmed)) {
      currentEslintFile = trimmed;
      continue;
    }
    const eslint = ESLINT_LOC_RE.exec(trimmed);
    if (eslint && currentEslintFile) {
      addDiag(
        "eslint",
        eslint[3],
        currentEslintFile,
        `${currentEslintFile}:${eslint[1]}`,
        eslint[2],
      );
      continue;
    }

    if (passthrough.length < 6 && !/^\s*\d+\s*\|/.test(trimmed)) {
      passthrough.push(trimmed);
    }
  }

  if (groups.size === 0) return raw;

  const sorted = Array.from(groups.values()).sort((a, b) => b.count - a.count);
  const out: string[] = [
    `[ctxguard diagnostics: grouped ${totalGrouped} errors into ${sorted.length} root-cause clusters]`,
  ];

  for (const g of sorted) {
    const filesList = Array.from(g.files).slice(0, 4).join(", ");
    const extraFiles = g.files.size > 4 ? ` (+${g.files.size - 4} more files)` : "";
    out.push(
      `• [${g.tool}:${g.code}] root='${g.rootCause}' (x${g.count} across ${Math.max(1, g.files.size)} files): ${g.sampleMessage}`,
    );
    if (g.locations.length > 0) {
      out.push(
        `  locations: ${g.locations.join(" | ")}${extraFiles ? ` | files: ${filesList}${extraFiles}` : ""}`,
      );
    }
  }

  if (passthrough.length > 0) {
    out.push("--- summary ---", ...passthrough);
  }
  return out.join("\n");
}
