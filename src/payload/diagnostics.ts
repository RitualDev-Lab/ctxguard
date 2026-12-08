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

type ParsedDiagnostic =
  | { kind: "tsc"; file: string; loc: string; code: string; message: string }
  | { kind: "cargo"; code: string; message: string }
  | { kind: "cargo_loc"; file: string; loc: string }
  | { kind: "mypy"; file: string; loc: string; code: string; message: string }
  | { kind: "eslint_loc"; loc: string; code: string; message: string };

function isAsciiDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
}

function parseTscDiag(trimmed: string): ParsedDiagnostic | null {
  const errIdx = trimmed.indexOf("):");
  if (errIdx <= 0) return null;
  const openIdx = trimmed.lastIndexOf("(", errIdx - 1);
  if (openIdx <= 0) return null;
  const coords = trimmed.slice(openIdx + 1, errIdx);
  const commaIdx = coords.indexOf(",");
  if (commaIdx <= 0) return null;
  const lineStr = coords.slice(0, commaIdx);
  const colStr = coords.slice(commaIdx + 1);
  if (!isAsciiDigits(lineStr) || !isAsciiDigits(colStr)) return null;

  const afterParen = trimmed.slice(errIdx + 2).trimStart();
  if (!afterParen.startsWith("error")) return null;
  const afterError = afterParen.slice(5);
  if (afterError.length === 0 || !/\s/.test(afterError[0])) return null;
  const codeStart = afterError.trimStart();
  if (!codeStart.startsWith("TS")) return null;
  const colonIdx = codeStart.indexOf(":");
  if (colonIdx <= 2) return null;
  const code = codeStart.slice(0, colonIdx);
  if (!isAsciiDigits(code.slice(2))) return null;
  const message = codeStart.slice(colonIdx + 1).trim();
  if (!message) return null;

  const file = trimmed.slice(0, openIdx);
  return { kind: "tsc", file, loc: `${file}:${lineStr}:${colStr}`, code, message };
}

function parseCargoDiag(trimmed: string): ParsedDiagnostic | null {
  if (!trimmed.startsWith("error")) return null;
  if (trimmed.startsWith("error:")) {
    const message = trimmed.slice(6).trim();
    return message ? { kind: "cargo", code: "RUSTC", message } : null;
  }
  if (trimmed.startsWith("error[E")) {
    const closeIdx = trimmed.indexOf("]:", 7);
    if (closeIdx > 7) {
      const code = trimmed.slice(6, closeIdx);
      if (isAsciiDigits(code.slice(1))) {
        const message = trimmed.slice(closeIdx + 2).trim();
        if (message) return { kind: "cargo", code, message };
      }
    }
  }
  return null;
}

function parseCargoLoc(line: string): ParsedDiagnostic | null {
  const t = line.trim();
  if (!t.startsWith("-->")) return null;
  const afterArrow = t.slice(3);
  if (afterArrow.length === 0 || !/\s/.test(afterArrow[0])) return null;
  const loc = afterArrow.trimStart();
  const lastColon = loc.lastIndexOf(":");
  if (lastColon <= 0) return null;
  const prevColon = loc.lastIndexOf(":", lastColon - 1);
  if (prevColon <= 0) return null;
  if (
    !isAsciiDigits(loc.slice(prevColon + 1, lastColon)) ||
    !isAsciiDigits(loc.slice(lastColon + 1))
  ) {
    return null;
  }
  return { kind: "cargo_loc", file: loc.slice(0, prevColon), loc };
}

function parseMypyDiag(trimmed: string): ParsedDiagnostic | null {
  const markerIdx = trimmed.toLowerCase().indexOf(": error:");
  if (markerIdx <= 0) return null;
  const target = trimmed.slice(0, markerIdx);
  const c1 = target.lastIndexOf(":");
  if (c1 <= 0) return null;
  let file = target.slice(0, c1);
  let lineStr = target.slice(c1 + 1);
  if (!isAsciiDigits(lineStr)) return null;
  const c0 = file.lastIndexOf(":");
  if (c0 > 0 && isAsciiDigits(file.slice(c0 + 1))) {
    lineStr = file.slice(c0 + 1);
    file = file.slice(0, c0);
  }
  if (!file) return null;

  let rest = trimmed.slice(markerIdx + ": error:".length).trim();
  if (!rest) return null;
  let code = "mypy";
  if (rest.endsWith("]")) {
    const open = rest.lastIndexOf(" [");
    if (open > 0) {
      const candidate = rest.slice(open + 2, -1);
      if (/^[a-z-]+$/i.test(candidate)) {
        code = candidate;
        rest = rest.slice(0, open).trimEnd();
      }
    }
  }
  return rest ? { kind: "mypy", file, loc: `${file}:${lineStr}`, code, message: rest } : null;
}

function parseEslintLoc(line: string): ParsedDiagnostic | null {
  const t = line.trim();
  const spIdx = t.search(/\s/);
  if (spIdx <= 0) return null;
  const loc = t.slice(0, spIdx);
  const colonIdx = loc.indexOf(":");
  if (
    colonIdx <= 0 ||
    !isAsciiDigits(loc.slice(0, colonIdx)) ||
    !isAsciiDigits(loc.slice(colonIdx + 1))
  ) {
    return null;
  }
  const afterLoc = t.slice(spIdx).trimStart();
  if (!afterLoc.startsWith("error")) return null;
  const afterError = afterLoc.slice(5);
  if (afterError.length === 0 || !/\s/.test(afterError[0])) return null;
  const msgAndRule = afterError.trimStart();
  const lastSpace = msgAndRule.lastIndexOf(" ");
  if (lastSpace < 2) return null;
  const rule = msgAndRule.slice(lastSpace + 1);
  if (!/^[@a-z0-9_/-]+$/i.test(rule)) return null;
  // ESLint aligns rule names after at least two whitespace characters
  if (msgAndRule[lastSpace - 1] !== " " && msgAndRule[lastSpace - 1] !== "\t") return null;
  const message = msgAndRule.slice(0, lastSpace).trimEnd();
  return message ? { kind: "eslint_loc", loc, code: rule, message } : null;
}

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
    const trimmed = line.trimEnd();
    if (!trimmed) continue;
    if (
      parseTscDiag(trimmed) ||
      parseCargoDiag(trimmed) ||
      parseMypyDiag(trimmed) ||
      parseEslintLoc(trimmed)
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

    const tsc = parseTscDiag(trimmed);
    if (tsc && tsc.kind === "tsc") {
      addDiag("tsc", tsc.code, tsc.file, tsc.loc, tsc.message);
      lastCargoKey = null;
      continue;
    }

    const cargo = parseCargoDiag(trimmed);
    if (cargo && cargo.kind === "cargo") {
      const rootCause = extractRootCauseSymbol(cargo.message);
      lastCargoKey = `cargo::${cargo.code}::${rootCause}`;
      addDiag("cargo", cargo.code, "", "", cargo.message);
      continue;
    }

    const cargoLoc = parseCargoLoc(trimmed);
    if (cargoLoc && cargoLoc.kind === "cargo_loc" && lastCargoKey) {
      const g = groups.get(lastCargoKey);
      if (g) {
        const fileOnly = cargoLoc.loc.split(":")[0] ?? cargoLoc.file;
        g.files.add(fileOnly);
        if (g.locations.length < 3) g.locations.push(cargoLoc.loc);
      }
      continue;
    }

    const mypy = parseMypyDiag(trimmed);
    if (mypy && mypy.kind === "mypy") {
      addDiag("mypy", mypy.code, mypy.file, mypy.loc, mypy.message);
      continue;
    }

    if (/^[A-Za-z0-9_./\\-]+\.[tj]sx?$/.test(trimmed)) {
      currentEslintFile = trimmed;
      continue;
    }
    const eslint = parseEslintLoc(trimmed);
    if (eslint && eslint.kind === "eslint_loc" && currentEslintFile) {
      addDiag(
        "eslint",
        eslint.code,
        currentEslintFile,
        `${currentEslintFile}:${eslint.loc}`,
        eslint.message,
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
