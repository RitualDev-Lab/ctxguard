import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import * as vscode from "vscode";

interface SavingsEvent {
  timestamp: string;
  user_id?: string;
  command: string;
  mode: string;
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  reduction_pct: number;
  cache_hit: boolean;
  redactions_count?: number;
  estimated_usd_saved?: number;
}

interface TelemetrySummary {
  totalEvents: number;
  rawTokens: number;
  keptTokens: number;
  savedTokens: number;
  reductionPct: number;
  cacheHits: number;
  redactions: number;
  usdSaved: number;
  recent: SavingsEvent[];
}

function getWorkspaceRoot(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

function loadMetricsSummary(root: string): TelemetrySummary {
  const filePath = path.join(root, ".ctxguard", "metrics.jsonl");
  if (!fs.existsSync(filePath)) {
    return {
      totalEvents: 0,
      rawTokens: 0,
      keptTokens: 0,
      savedTokens: 0,
      reductionPct: 0,
      cacheHits: 0,
      redactions: 0,
      usdSaved: 0,
      recent: [],
    };
  }

  const lines = fs
    .readFileSync(filePath, "utf-8")
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  const events: SavingsEvent[] = [];
  for (const line of lines) {
    try {
      events.push(JSON.parse(line) as SavingsEvent);
    } catch {
      // Ignore partial lines.
    }
  }

  let rawTokens = 0;
  let keptTokens = 0;
  let savedTokens = 0;
  let cacheHits = 0;
  let redactions = 0;
  let usdSaved = 0;

  for (const ev of events) {
    rawTokens += ev.raw_tokens || 0;
    keptTokens += ev.kept_tokens || 0;
    savedTokens += ev.saved_tokens || 0;
    if (ev.cache_hit) cacheHits += 1;
    redactions += ev.redactions_count || 0;
    usdSaved += ev.estimated_usd_saved ?? (ev.saved_tokens / 1_000_000) * 3.0;
  }

  const reductionPct = rawTokens === 0 ? 0 : Math.round((savedTokens / rawTokens) * 1000) / 10;

  return {
    totalEvents: events.length,
    rawTokens,
    keptTokens,
    savedTokens,
    reductionPct,
    cacheHits,
    redactions,
    usdSaved: Math.round(usdSaved * 10000) / 10000,
    recent: events.slice(-15).reverse(),
  };
}

function verifyAuditFile(root: string): { valid: boolean; total: number; reason?: string } {
  const auditPath = path.join(root, ".ctxguard", "audit.jsonl");
  if (!fs.existsSync(auditPath)) {
    return { valid: true, total: 0 };
  }
  const secret = process.env.CTXGUARD_AUDIT_SECRET ?? "ctxguard-local-dev-hmac-key";
  const lines = fs
    .readFileSync(auditPath, "utf-8")
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);

  let expectedPrev = "0".repeat(64);
  for (let i = 0; i < lines.length; i += 1) {
    const row = JSON.parse(lines[i]) as Record<string, unknown>;
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, total: lines.length, reason: `prev_hash mismatch at seq ${row.seq}` };
    }
    const canonical = [
      row.seq,
      row.timestamp,
      row.actor,
      row.session_id,
      row.action,
      row.target,
      row.decision,
      row.redactions_count,
      row.raw_tokens,
      row.kept_tokens,
      row.prev_hash,
    ].join("|");
    const expectedHmac = crypto.createHmac("sha256", secret).update(canonical).digest("hex");
    if (row.entry_hmac !== expectedHmac) {
      return { valid: false, total: lines.length, reason: `HMAC mismatch at seq ${row.seq}` };
    }
    expectedPrev = expectedHmac;
  }
  return { valid: true, total: lines.length };
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function buildWebviewHtml(
  summary: TelemetrySummary,
  audit: { valid: boolean; total: number },
): string {
  const rows = summary.recent
    .map(
      (ev) => `<tr>
        <td>${escapeHtml(ev.timestamp.slice(11, 19))}</td>
        <td><code>${escapeHtml(ev.command)}</code></td>
        <td>${escapeHtml(ev.mode)}</td>
        <td>${ev.raw_tokens} &rarr; ${ev.kept_tokens}</td>
        <td>${ev.reduction_pct}%</td>
        <td>${ev.redactions_count ?? 0}</td>
      </tr>`,
    )
    .join("");

  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 16px; }
    .grid { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .card { border: 1px solid var(--vscode-panel-border); border-radius: 8px; padding: 12px; }
    .label { opacity: 0.75; font-size: 11px; text-transform: uppercase; }
    .val { font-size: 20px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--vscode-panel-border); }
  </style>
</head>
<body>
  <h2>ctxguard Live Token Savings Telemetry</h2>
  <p>Audit Ledger: <strong>${audit.valid ? `Valid (${audit.total} entries)` : "TAMPERED"}</strong></p>
  <div class="grid">
    <div class="card"><div class="label">Reduction</div><div class="val">${summary.reductionPct}%</div></div>
    <div class="card"><div class="label">Saved Tokens</div><div class="val">${summary.savedTokens.toLocaleString()}</div></div>
    <div class="card"><div class="label">Est. USD Saved</div><div class="val">$${summary.usdSaved.toFixed(4)}</div></div>
    <div class="card"><div class="label">Secrets Redacted</div><div class="val">${summary.redactions}</div></div>
  </div>
  <table>
    <thead><tr><th>Time</th><th>Command</th><th>Mode</th><th>Tokens</th><th>Saved</th><th>Redacted</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="6">No ctxguard events recorded yet.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

export function activate(context: vscode.ExtensionContext): void {
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = "ctxguard.showDashboard";
  context.subscriptions.push(statusBar);

  let activePanel: vscode.WebviewPanel | undefined;

  const refresh = () => {
    const root = getWorkspaceRoot();
    if (!root) {
      statusBar.hide();
      return;
    }
    const summary = loadMetricsSummary(root);
    statusBar.text = `$(pulse) ctxguard: ${summary.reductionPct}% saved ($${summary.usdSaved.toFixed(3)})`;
    statusBar.tooltip = `Saved ${summary.savedTokens.toLocaleString()} tokens across ${summary.totalEvents} events (${summary.redactions} secrets redacted)`;
    statusBar.show();

    if (activePanel) {
      activePanel.webview.html = buildWebviewHtml(summary, verifyAuditFile(root));
    }
  };

  context.subscriptions.push(
    vscode.commands.registerCommand("ctxguard.showDashboard", () => {
      const root = getWorkspaceRoot();
      if (!root) {
        void vscode.window.showWarningMessage(
          "Open a workspace folder to inspect ctxguard telemetry.",
        );
        return;
      }
      if (!activePanel) {
        activePanel = vscode.window.createWebviewPanel(
          "ctxguardTelemetry",
          "ctxguard Telemetry",
          vscode.ViewColumn.Beside,
          { enableScripts: false },
        );
        activePanel.onDidDispose(() => {
          activePanel = undefined;
        });
      }
      refresh();
      activePanel.reveal();
    }),
    vscode.commands.registerCommand("ctxguard.refreshTelemetry", refresh),
    vscode.commands.registerCommand("ctxguard.verifyAudit", () => {
      const root = getWorkspaceRoot();
      if (!root) return;
      const res = verifyAuditFile(root);
      if (res.valid) {
        void vscode.window.showInformationMessage(
          `ctxguard HMAC audit chain valid (${res.total} entries).`,
        );
      } else {
        void vscode.window.showErrorMessage(
          `ctxguard audit ledger verification failed: ${res.reason}`,
        );
      }
    }),
  );

  const timer = setInterval(refresh, 5000);
  context.subscriptions.push({ dispose: () => clearInterval(timer) });
  refresh();
}

export function deactivate(): void {}
