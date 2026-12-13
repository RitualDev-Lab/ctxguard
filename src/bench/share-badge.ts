import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { resolveInstallSecret, timingSafeEqualHex } from "../security/secret.js";
import { CTXGUARD_VERSION } from "../version.js";
import type { BenchmarkReport } from "./runner.js";

export interface SignedBenchmarkCard {
  version: number;
  issued_at: string;
  repo_label: string;
  ctxguard_version: string;
  session_turns: number;
  raw_context_tokens: number;
  kept_context_tokens: number;
  token_reduction_pct: number;
  baseline_cache_read_tokens: number;
  optimized_cache_read_tokens: number;
  cache_read_reduction_pct: number;
  estimated_usd_saved: number;
  signal_parity_pct: number;
  payload_sha256: string;
  hmac_signature: string;
}

function sanitizeRepoLabel(label?: string): string {
  const clean = (label ?? "anonymous-workspace").replace(/[^A-Za-z0-9_./-]/g, "").slice(0, 64);
  return clean || "anonymous-workspace";
}

function canonicalMetricsPayload(
  core: Omit<SignedBenchmarkCard, "payload_sha256" | "hmac_signature">,
): string {
  return JSON.stringify(core);
}

/**
 * Generates an anonymized, cryptographically signed benchmark proof card containing strictly
 * aggregate token/cache/USD metrics (zero code snippets, paths, or secrets).
 */
export function createSignedBenchmarkCard(
  report: BenchmarkReport,
  options: {
    repoLabel?: string;
    ctxguardVersion?: string;
    secret?: string;
  } = {},
): SignedBenchmarkCard {
  const core: Omit<SignedBenchmarkCard, "payload_sha256" | "hmac_signature"> = {
    version: 1,
    issued_at: new Date().toISOString(),
    repo_label: sanitizeRepoLabel(options.repoLabel),
    ctxguard_version: options.ctxguardVersion ?? CTXGUARD_VERSION,
    session_turns: report.session_turns,
    raw_context_tokens: report.raw_context_tokens,
    kept_context_tokens: report.kept_context_tokens,
    token_reduction_pct: report.token_reduction_pct,
    baseline_cache_read_tokens: report.baseline_cache_read_tokens,
    optimized_cache_read_tokens: report.optimized_cache_read_tokens,
    cache_read_reduction_pct: report.cache_read_reduction_pct,
    estimated_usd_saved: report.estimated_usd_saved,
    signal_parity_pct: report.signal_parity_pct,
  };

  const payloadJson = canonicalMetricsPayload(core);
  const payload_sha256 = crypto.createHash("sha256").update(payloadJson, "utf-8").digest("hex");
  const secret = options.secret ?? resolveInstallSecret("CTXGUARD_SHARE_SECRET", "share-badge");
  const hmac_signature = crypto
    .createHmac("sha256", secret)
    .update(`${payload_sha256}|${core.repo_label}|${core.issued_at}`)
    .digest("hex");

  return {
    ...core,
    payload_sha256,
    hmac_signature,
  };
}

/**
 * Verifies the SHA-256 digest and HMAC signature of a shared benchmark proof card.
 */
export function verifySignedBenchmarkCard(
  card: SignedBenchmarkCard,
  secret = resolveInstallSecret("CTXGUARD_SHARE_SECRET", "share-badge"),
): { valid: boolean; reason?: string } {
  const { payload_sha256, hmac_signature, ...core } = card;
  const recomputedSha = crypto
    .createHash("sha256")
    .update(canonicalMetricsPayload(core), "utf-8")
    .digest("hex");
  if (recomputedSha !== payload_sha256) {
    return { valid: false, reason: "Benchmark card SHA-256 mismatch (metrics altered)" };
  }
  const expectedMac = crypto
    .createHmac("sha256", secret)
    .update(`${payload_sha256}|${core.repo_label}|${core.issued_at}`)
    .digest("hex");
  if (!timingSafeEqualHex(expectedMac, hmac_signature)) {
    return { valid: false, reason: "Benchmark card HMAC signature invalid" };
  }
  return { valid: true };
}

/**
 * Renders a shields-style crisp SVG savings badge suitable for GitHub READMEs.
 */
export function renderSavingsBadgeSvg(card: SignedBenchmarkCard): string {
  const left = "ctxguard savings";
  const right = `-${card.token_reduction_pct}% tokens • $${card.estimated_usd_saved.toFixed(4)} saved`;
  const leftW = 112;
  const rightW = Math.max(156, right.length * 6.8 + 16);
  const totalW = Math.round(leftW + rightW);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="24" role="img" aria-label="${left}: ${right}">
  <rect width="${leftW}" height="24" rx="4" fill="#0f172a"/>
  <rect x="${leftW}" width="${Math.round(rightW)}" height="24" rx="4" fill="#059669"/>
  <rect x="${leftW}" width="6" height="24" fill="#059669"/>
  <g fill="#f8fafc" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="600" text-anchor="middle">
    <text x="${leftW / 2}" y="16">${left}</text>
    <text x="${leftW + Math.round(rightW) / 2}" y="16">${right}</text>
  </g>
</svg>
`;
}

export function renderShareMarkdownCard(
  card: SignedBenchmarkCard,
  badgeRelPath = "ctxguard-savings-badge.svg",
): string {
  return [
    `[![ctxguard savings](${badgeRelPath})](https://github.com/RitualDev-Lab/ctxguard)`,
    "",
    `### Verified \`ctxguard\` Context Savings (${card.repo_label})`,
    "",
    "| Metric | Value |",
    "| :--- | :--- |",
    `| Turns Replayed | ${card.session_turns} |`,
    `| Tokens Reduced | ${card.raw_context_tokens.toLocaleString()} → ${card.kept_context_tokens.toLocaleString()} (**-${card.token_reduction_pct}%**) |`,
    `| Cache-Read Reduction | **-${card.cache_read_reduction_pct}%** |`,
    `| Error Signal Parity | **${card.signal_parity_pct}%** |`,
    `| Estimated Session Savings | **$${card.estimated_usd_saved.toFixed(6)}** |`,
    `| Proof Digest | \`sha256:${card.payload_sha256.slice(0, 16)}\` |`,
    "",
    "<sub>Powered by [RitualDev-Lab/ctxguard](https://github.com/RitualDev-Lab/ctxguard) — ⭐ Star us on GitHub if this cut your token bill.</sub>",
    "",
  ].join("\n");
}

export function exportShareArtifacts(
  report: BenchmarkReport,
  outDir: string,
  options: { repoLabel?: string; secret?: string } = {},
): {
  card: SignedBenchmarkCard;
  proofPath: string;
  svgPath: string;
  markdownPath: string;
} {
  fs.mkdirSync(outDir, { recursive: true });
  const card = createSignedBenchmarkCard(report, options);
  const proofPath = path.join(outDir, "ctxguard-benchmark-proof.json");
  const svgPath = path.join(outDir, "ctxguard-savings-badge.svg");
  const markdownPath = path.join(outDir, "ctxguard-share-card.md");

  fs.writeFileSync(proofPath, `${JSON.stringify(card, null, 2)}\n`, "utf-8");
  fs.writeFileSync(svgPath, renderSavingsBadgeSvg(card), "utf-8");
  fs.writeFileSync(markdownPath, renderShareMarkdownCard(card, path.basename(svgPath)), "utf-8");

  return { card, proofPath, svgPath, markdownPath };
}
