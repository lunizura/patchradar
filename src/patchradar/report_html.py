from __future__ import annotations

import html

from patchradar.models import MAX_RENDER_DIFF_LINES, PatchDiffReport, Severity
from patchradar.text_safety import sanitize_display_text

_SEV_COLORS: dict[Severity, tuple[str, str]] = {
    Severity.CRITICAL: ("#7f1d1d", "#fecaca"),
    Severity.HIGH: ("#7c2d12", "#fed7aa"),
    Severity.MEDIUM: ("#713f12", "#fef08a"),
    Severity.LOW: ("#1e3a8a", "#bfdbfe"),
    Severity.INFO: ("#064e3b", "#a7f3d0"),
}


def _esc(val: object) -> str:
    return html.escape(sanitize_display_text(val), quote=True)


def _mit_cell(v1: bool, v2: bool) -> str:
    if v1 and not v2:
        return '<span class="badge badge-reg">REGRESSION (ON &rarr; OFF)</span>'
    if not v1 and v2:
        return '<span class="badge badge-hard">HARDENED (OFF &rarr; ON)</span>'
    if v2:
        return '<span class="badge badge-on">ENABLED</span>'
    return '<span class="badge badge-off">DISABLED</span>'


def generate_html_report(report: PatchDiffReport) -> str:
    v1_name = _esc(report.v1_name)
    v2_name = _esc(report.v2_name)
    fmt = _esc(report.format.upper())
    risk = max(0.0, min(100.0, report.risk_score))
    risk_color = "#ef4444" if risk >= 60 else ("#f59e0b" if risk >= 25 else "#22c55e")

    findings_rows: list[str] = []
    for f in report.findings:
        bg, fg = _SEV_COLORS[f.severity]
        rva_txt = f"0x{f.rva_v2:x}" if f.rva_v2 is not None else "-"
        ev_html = "<br>".join(_esc(e) for e in f.evidence)
        findings_rows.append(
            "<tr>"
            f'<td><span class="sev-pill" style="background:{bg};color:{fg}">'
            f"{_esc(f.severity.value.upper())}</span></td>"
            f"<td><code>{_esc(f.kind.value)}</code></td>"
            f"<td><code>{_esc(f.func_name)}</code></td>"
            f"<td><code>{_esc(rva_txt)}</code></td>"
            f"<td>{_esc(f.summary)}</td>"
            f'<td class="evidence">{ev_html}</td>'
            "</tr>"
        )
    if not findings_rows:
        findings_rows.append(
            '<tr><td colspan="6" class="muted">No security findings detected.</td></tr>'
        )

    diff_blocks: list[str] = []
    for m in report.modified:
        fn_name = _esc(m.fn_v2.name if m.fn_v2 else (m.fn_v1.name if m.fn_v1 else "unknown"))
        v1_rva = f"0x{m.fn_v1.rva:x}" if m.fn_v1 else "-"
        v2_rva = f"0x{m.fn_v2.rva:x}" if m.fn_v2 else "-"
        sim_pct = f"{m.similarity * 100:.1f}%"

        rows_html: list[str] = []
        for dl in m.diff_lines[:MAX_RENDER_DIFF_LINES]:
            l_rva = f"0x{dl.v1_rva:x}" if dl.v1_rva is not None else ""
            r_rva = f"0x{dl.v2_rva:x}" if dl.v2_rva is not None else ""
            l_txt = _esc(dl.v1_text)
            r_txt = _esc(dl.v2_text)
            if dl.tag == "equal":
                l_cls, r_cls = "cell-eq", "cell-eq"
            elif dl.tag == "delete":
                l_cls, r_cls = "cell-del", "cell-empty"
            else:
                l_cls, r_cls = "cell-empty", "cell-ins"
            rows_html.append(
                "<tr>"
                f'<td class="rva {l_cls}">{_esc(l_rva)}</td>'
                f'<td class="code {l_cls}">{l_txt}</td>'
                f'<td class="rva {r_cls}">{_esc(r_rva)}</td>'
                f'<td class="code {r_cls}">{r_txt}</td>'
                "</tr>"
            )

        if len(m.diff_lines) > MAX_RENDER_DIFF_LINES:
            rows_html.append(
                '<tr><td colspan="4" class="muted">... '
                f"({len(m.diff_lines) - MAX_RENDER_DIFF_LINES} more diff lines truncated; "
                "use --format json for the full diff)</td></tr>"
            )
        diff_blocks.append(
            '<section class="card diff-card">'
            '<div class="diff-hdr">'
            f"<h3><code>{fn_name}</code></h3>"
            f'<span class="meta">v1: <code>{_esc(v1_rva)}</code> &rarr; '
            f"v2: <code>{_esc(v2_rva)}</code> | tier: <code>{_esc(m.match_tier)}</code> | "
            f"sim: <strong>{_esc(sim_pct)}</strong></span>"
            "</div>"
            '<table class="diff-table">'
            f"<thead><tr><th>v1 RVA</th><th>{v1_name}</th>"
            f"<th>v2 RVA</th><th>{v2_name}</th></tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody>"
            "</table>"
            "</section>"
        )

    if not diff_blocks:
        diff_blocks.append(
            '<section class="card"><p class="muted">No modified functions detected.</p></section>'
        )

    added_items = "".join(
        f"<li><code>{_esc(m.fn_v2.name)}</code> @ <code>0x{m.fn_v2.rva:x}</code> "
        f"({m.fn_v2.size}B)</li>"
        for m in report.added
        if m.fn_v2 is not None
    )
    removed_items = "".join(
        f"<li><code>{_esc(m.fn_v1.name)}</code> @ <code>0x{m.fn_v1.rva:x}</code> "
        f"({m.fn_v1.size}B)</li>"
        for m in report.removed
        if m.fn_v1 is not None
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>PatchRadar Diff: {v1_name} vs {v2_name}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --del-bg: rgba(239, 68, 68, 0.16);
    --ins-bg: rgba(34, 197, 94, 0.16);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1320px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    margin-bottom: 24px;
  }}
  h1, h2, h3 {{ margin: 0 0 8px 0; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }}
  .card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px;
    margin-bottom: 20px;
  }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 16px;
    margin-bottom: 20px;
  }}
  .stat-val {{ font-size: 1.8rem; font-weight: 700; }}
  .gauge-track {{
    width: 100%;
    height: 12px;
    background: #0b1120;
    border-radius: 999px;
    overflow: hidden;
    margin-top: 8px;
  }}
  .gauge-fill {{ height: 100%; width: {risk:.1f}%; background: {risk_color}; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{
    border-bottom: 1px solid var(--border);
    padding: 8px 10px;
    text-align: left;
    vertical-align: top;
  }}
  th {{ color: var(--muted); font-size: 0.85rem; text-transform: uppercase; }}
  .sev-pill, .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
  }}
  .badge-on {{ background: #064e3b; color: #a7f3d0; }}
  .badge-off {{ background: #334155; color: #cbd5e1; }}
  .badge-hard {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-reg {{ background: #7f1d1d; color: #fecaca; }}
  .diff-hdr {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }}
  .meta, .muted, .evidence {{ color: var(--muted); font-size: 0.88rem; }}
  .diff-table td {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; padding: 4px 8px; }}
  .diff-table .rva {{ width: 88px; color: var(--muted); user-select: none; }}
  .diff-table .code {{ width: calc(50% - 88px); white-space: pre-wrap; word-break: break-word; }}
  .cell-del {{ background: var(--del-bg); color: #fecaca; }}
  .cell-ins {{ background: var(--ins-bg); color: #bbf7d0; }}
  .cell-empty {{ background: rgba(15, 23, 42, 0.5); }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>PatchRadar Semantic Patch Inspector</h1>
      <div class="meta">{v1_name} &rarr; {v2_name} &middot; Format: <code>{fmt}</code></div>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="muted">Risk Score</div>
      <div class="stat-val" style="color:{risk_color}">{risk:.1f} / 100</div>
      <div class="gauge-track"><div class="gauge-fill"></div></div>
    </div>
    <div class="card">
      <div class="muted">Function Accounting</div>
      <div class="stat-val">{report.unchanged_count} unchanged</div>
      <div class="meta">{len(report.modified)} modified &middot; {len(report.added)} added &middot; {len(report.removed)} removed</div>
    </div>
    <div class="card">
      <div class="muted">Security Signals</div>
      <div class="stat-val">{len(report.findings)} findings</div>
      <div class="meta">Silent CVE &amp; hardening heuristics</div>
    </div>
  </div>

  <section class="card">
    <h2>Mitigation Matrix</h2>
    <table>
      <thead><tr><th>Mitigation</th><th>v1</th><th>v2</th><th>Delta</th></tr></thead>
      <tbody>
        <tr><td>ASLR</td><td>{report.mitigations_v1.aslr}</td><td>{report.mitigations_v2.aslr}</td><td>{_mit_cell(report.mitigations_v1.aslr, report.mitigations_v2.aslr)}</td></tr>
        <tr><td>NX / DEP</td><td>{report.mitigations_v1.nx}</td><td>{report.mitigations_v2.nx}</td><td>{_mit_cell(report.mitigations_v1.nx, report.mitigations_v2.nx)}</td></tr>
        <tr><td>CFG / RELRO</td><td>{report.mitigations_v1.cfg_or_relro}</td><td>{report.mitigations_v2.cfg_or_relro}</td><td>{_mit_cell(report.mitigations_v1.cfg_or_relro, report.mitigations_v2.cfg_or_relro)}</td></tr>
        <tr><td>Stack Cookie</td><td>{report.mitigations_v1.stack_cookie}</td><td>{report.mitigations_v2.stack_cookie}</td><td>{_mit_cell(report.mitigations_v1.stack_cookie, report.mitigations_v2.stack_cookie)}</td></tr>
      </tbody>
    </table>
  </section>

  <section class="card">
    <h2>Security Findings Leaderboard</h2>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Function</th><th>v2 RVA</th><th>Summary</th><th>Evidence</th></tr></thead>
      <tbody>{"".join(findings_rows)}</tbody>
    </table>
  </section>

  <h2>Side-by-Side Normalized Disassembly Diffs</h2>
  {"".join(diff_blocks)}

  <div class="grid">
    <section class="card">
      <h3>Added Functions ({len(report.added)})</h3>
      <ul>{added_items or '<li class="muted">None</li>'}</ul>
    </section>
    <section class="card">
      <h3>Removed Functions ({len(report.removed)})</h3>
      <ul>{removed_items or '<li class="muted">None</li>'}</ul>
    </section>
  </div>
</div>
</body>
</html>
"""
