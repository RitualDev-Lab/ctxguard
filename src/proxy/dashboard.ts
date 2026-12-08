import type { CtxGuardEngine } from "../core/engine.js";
import type { StatsSummary } from "../types.js";

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function renderDashboardHtml(
  engine: CtxGuardEngine,
  summaryOverride?: StatsSummary,
): string {
  const summary = summaryOverride ?? engine.metrics.summarize(20);
  const audit = engine.audit.verify();
  const auditBadge = audit.valid
    ? `<span class="badge ok">HMAC Chain Valid (${audit.total_entries} entries)</span>`
    : `<span class="badge err">HMAC Chain Broken (#${audit.broken_seq ?? "?"})</span>`;

  const userRows = summary.by_user
    .map(
      (u) => `
      <tr>
        <td><code>${escapeHtml(u.user_id)}</code></td>
        <td>${u.events}</td>
        <td>${u.raw_tokens.toLocaleString()}</td>
        <td>${u.kept_tokens.toLocaleString()}</td>
        <td><strong>${u.saved_tokens.toLocaleString()}</strong></td>
        <td>${u.provider_cache_read_tokens.toLocaleString()}</td>
        <td>$${u.estimated_usd_saved.toFixed(4)}</td>
      </tr>`,
    )
    .join("");

  const recentRows = summary.recent
    .slice(-12)
    .reverse()
    .map(
      (ev) => `
      <tr>
        <td>${escapeHtml(ev.timestamp.slice(11, 19))}</td>
        <td><code>${escapeHtml(ev.user_id ?? "local")}</code></td>
        <td><code>${escapeHtml(ev.command)}</code></td>
        <td>${escapeHtml(ev.mode)}</td>
        <td>${ev.raw_tokens} &rarr; ${ev.kept_tokens}</td>
        <td>${ev.provider_cache_read_tokens ?? 0}</td>
        <td>${escapeHtml(ev.cache_miss_reason ?? (ev.cache_hit ? "cache_hit" : "-"))}</td>
      </tr>`,
    )
    .join("");

  const keptRatio =
    summary.total_raw_tokens > 0
      ? Math.max(2, Math.round((summary.total_kept_tokens / summary.total_raw_tokens) * 100))
      : 0;
  const savedRatio = summary.total_raw_tokens > 0 ? 100 - keptRatio : 0;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ctxguard Live Telemetry Waterfall</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0f17; --card: #121826; --border: #232d42; --text: #e6edf7; --muted: #93a3bc; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .badge { padding: 6px 12px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
    .badge.ok { background: rgba(34, 197, 94, 0.15); color: var(--ok); border: 1px solid rgba(34, 197, 94, 0.35); }
    .badge.err { background: rgba(239, 68, 68, 0.15); color: var(--err); border: 1px solid rgba(239, 68, 68, 0.35); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .val { font-size: 1.55rem; font-weight: 700; margin-top: 6px; }
    .bar-wrap { height: 18px; background: #1c2538; border-radius: 999px; overflow: hidden; display: flex; margin-top: 12px; }
    .bar-kept { background: var(--accent); height: 100%; }
    .bar-saved { background: var(--ok); height: 100%; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.86rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 16px; margin-top: 20px; }
    .sponsor-panel { margin-top: 24px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; display: flex; flex-direction: column; gap: 12px; align-items: flex-start; }
    .sponsor-head { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; justify-content: space-between; width: 100%; }
    a { color: var(--accent); text-decoration: none; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>ctxguard Context Optimization &amp; Live SSE Waterfall</h1>
      <div class="sub">Backend: <code>${engine.activeBackend}</code> &bull; Live stream: <a href="/events">/events</a> &bull; <a href="/api/stats">/api/stats</a> &bull; <a href="/metrics">/metrics</a></div>
    </div>
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
      <iframe src="https://github.com/sponsors/RitualDev-Lab/button" title="Sponsor RitualDev-Lab" height="32" width="114" style="border: 0; border-radius: 6px;"></iframe>
      ${auditBadge}
      <span id="sse-state" class="badge ok">SSE Live</span>
    </div>
  </header>

  <section class="grid">
    <div class="card"><div class="label">Overall Reduction</div><div class="val" id="m-pct">${summary.overall_reduction_pct}%</div></div>
    <div class="card"><div class="label">Tokens Saved</div><div class="val" id="m-saved">${summary.total_saved_tokens.toLocaleString()}</div></div>
    <div class="card"><div class="label">Estimated USD Saved</div><div class="val" id="m-usd">$${summary.estimated_usd_saved.toFixed(4)}</div></div>
    <div class="card"><div class="label">Provider Cache Read</div><div class="val" id="m-cr">${summary.provider_cache_read_tokens.toLocaleString()}</div></div>
    <div class="card"><div class="label">Provider Cache Hit %</div><div class="val" id="m-hit">${summary.cache_hit_ratio_pct}%</div></div>
    <div class="card"><div class="label">Secrets Redacted</div><div class="val" id="m-red">${summary.total_redactions}</div></div>
  </section>

  <section class="card">
    <div class="label">Token Footprint: Kept (${keptRatio}%) vs Saved (${savedRatio}%)</div>
    <div class="bar-wrap"><div class="bar-kept" style="width:${keptRatio}%"></div><div class="bar-saved" style="width:${savedRatio}%"></div></div>
  </section>

  <div class="two-col">
    <section class="card">
      <div class="label">Multi-User Breakdown</div>
      <table>
        <thead><tr><th>User</th><th>Events</th><th>Raw</th><th>Kept</th><th>Saved</th><th>Cache Read</th><th>USD Saved</th></tr></thead>
        <tbody>${userRows || '<tr><td colspan="7">No events recorded yet.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="card">
      <div class="label">Live Turn Waterfall</div>
      <table>
        <thead><tr><th>Time</th><th>User</th><th>Command</th><th>Mode</th><th>Tokens</th><th>Cache Read</th><th>Attribution</th></tr></thead>
        <tbody id="waterfall-body">${recentRows || '<tr><td colspan="7">Waiting for turns...</td></tr>'}</tbody>
      </table>
    </section>
  </div>

  <section class="sponsor-panel">
    <div class="sponsor-head">
      <div>
        <div class="label">Support RitualDev-Lab Open-Source R&amp;D</div>
        <div class="sub">Zero paywalls &bull; <a href="https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva" target="_blank" rel="noopener noreferrer">Dodo Payments</a> &bull; <a href="https://ritualdev.in/donate" target="_blank" rel="noopener noreferrer">ritualdev.in/donate</a> &bull; <a href="https://github.com/sponsors/RitualDev-Lab" target="_blank" rel="noopener noreferrer">GitHub Sponsors</a></div>
      </div>
      <iframe src="https://github.com/sponsors/RitualDev-Lab/button" title="Sponsor RitualDev-Lab" height="32" width="114" style="border: 0; border-radius: 6px;"></iframe>
    </div>
    <iframe src="https://github.com/sponsors/RitualDev-Lab/card" title="Sponsor RitualDev-Lab" height="225" width="600" style="border: 0; max-width: 100%;"></iframe>
  </section>

  <script>
    if (window.EventSource) {
      const es = new EventSource('/events');
      const state = document.getElementById('sse-state');
      const tbody = document.getElementById('waterfall-body');
      es.onmessage = (e) => {
        try {
          const d = JSON.parse(e.data);
          if (d.summary) {
            document.getElementById('m-pct').textContent = d.summary.overall_reduction_pct + '%';
            document.getElementById('m-saved').textContent = Number(d.summary.total_saved_tokens).toLocaleString();
            document.getElementById('m-usd').textContent = '$' + Number(d.summary.estimated_usd_saved).toFixed(4);
            document.getElementById('m-cr').textContent = Number(d.summary.provider_cache_read_tokens || 0).toLocaleString();
            document.getElementById('m-hit').textContent = (d.summary.cache_hit_ratio_pct || 0) + '%';
            document.getElementById('m-red').textContent = d.summary.total_redactions;
          }
          if (d.event && tbody) {
            const ev = d.event;
            const tr = document.createElement('tr');
            const cells = [
              String(ev.timestamp || '').slice(11, 19),
              ev.user_id || 'local',
              ev.command || '',
              ev.mode || '',
              (ev.raw_tokens || 0) + ' -> ' + (ev.kept_tokens || 0),
              String(ev.provider_cache_read_tokens || 0),
              ev.cache_miss_reason || (ev.cache_hit ? 'cache_hit' : '-')
            ];
            for (const c of cells) {
              const td = document.createElement('td');
              td.textContent = c;
              tr.appendChild(td);
            }
            tbody.prepend(tr);
            while (tbody.children.length > 15) tbody.removeChild(tbody.lastChild);
          }
        } catch {}
      };
      es.onerror = () => { if (state) { state.textContent = 'Reconnecting...'; state.className = 'badge err'; } };
      es.onopen = () => { if (state) { state.textContent = 'SSE Live'; state.className = 'badge ok'; } };
    }
  </script>
</body>
</html>`;
}
