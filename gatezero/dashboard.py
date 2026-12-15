"""Self-contained SVG/HTML dashboard generator for GateZero epoch verification reports."""

from __future__ import annotations

import html
from pathlib import Path

from gatezero.circuit import XAGCircuit, evaluate_metrics, lit_wire, live_gate_mask
from gatezero.incentive import EpochReport


def render_xag_depth_svg(circuit: XAGCircuit, title: str, accent: str = "#111111") -> str:
    """Render a layered multiplicative-depth SVG diagram of a live XAG circuit."""
    n_in = circuit.num_inputs
    live = live_gate_mask(circuit)
    m = evaluate_metrics(circuit)

    # Compute exact AND depth per wire
    depth = [0] * (n_in + 1 + len(circuit.gates))
    layers: dict[int, list[tuple[int, str]]] = {0: []}
    for i in range(n_in):
        layers[0].append((i + 1, "IN"))

    for g_idx, g in enumerate(circuit.gates):
        w = n_in + 1 + g_idx
        da = depth[lit_wire(g.a)]
        db = depth[lit_wire(g.b)]
        d = max(da, db) + (1 if g.op == "AND" else 0)
        depth[w] = d
        if live[g_idx]:
            layers.setdefault(d, []).append((w, g.op))

    max_d = max(layers.keys(), default=0)
    width = max(560, 110 + (max_d + 1) * 92)
    height = 240

    # Compute coordinates for each node (sample cleanly if layer has many gates)
    coords: dict[int, tuple[float, float]] = {}
    node_elems: list[str] = []
    for d in range(max_d + 1):
        items = layers.get(d, [])
        x = 58 + d * ((width - 116) / max(1, max_d)) if max_d > 0 else width / 2
        display_items = items[:14]
        span = max(1, len(display_items) - 1)
        for idx, (w, kind) in enumerate(display_items):
            y = 54 + (idx / span) * (height - 96) if len(display_items) > 1 else height / 2
            coords[w] = (x, y)
            if kind == "IN":
                fill, r = "#475569", 4.5
            elif kind == "AND":
                fill, r = accent, 6.0
            else:
                fill, r = "#94a3b8", 4.0
            node_elems.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{fill}" />')
        if len(items) > 14:
            node_elems.append(
                f'<text x="{x:.1f}" y="{height - 14}" text-anchor="middle" font-size="10" fill="#64748b">+{len(items)-14}</text>'
            )
        node_elems.append(
            f'<text x="{x:.1f}" y="38" text-anchor="middle" font-size="10" font-family="monospace" fill="#64748b">L{d}</text>'
        )

    edge_elems: list[str] = []
    for g_idx, g in enumerate(circuit.gates):
        if not live[g_idx]:
            continue
        w = n_in + 1 + g_idx
        if w not in coords:
            continue
        x2, y2 = coords[w]
        for lit in (g.a, g.b):
            cw = lit_wire(lit)
            if cw in coords:
                x1, y1 = coords[cw]
                stroke = accent if g.op == "AND" else "#cbd5e1"
                op = "0.45" if g.op == "AND" else "0.35"
                edge_elems.append(
                    f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-opacity="{op}" stroke-width="1.1" />'
                )

    safe_title = html.escape(title)
    subtitle = f"AND_depth={m.and_depth} · AND_gates={m.and_count} · XOR_gates={m.xor_count}"
    return f"""<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" xmlns="http://www.w3.org/2000/svg" style="background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;">
  <text x="16" y="20" font-size="13" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" fill="#0f172a">{safe_title}</text>
  <text x="{width - 16}" y="20" text-anchor="end" font-size="11" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" fill="{accent}">{subtitle}</text>
  {''.join(edge_elems)}
  {''.join(node_elems)}
</svg>"""


def generate_html_report(
    reports: list[EpochReport],
    overlap_decay: dict[int, float],
    output_path: Path,
) -> Path:
    """Write a self-contained Swiss-editorial HTML dashboard visualizing all verified epochs."""
    epoch_cards: list[str] = []
    for rep in reports:
        ch = rep.challenge
        bm = ch.baseline_metrics
        best_ok = [ev for ev in rep.evaluations if ev.status == "OK" and ev.metrics is not None]
        best_ev = min(best_ok, key=lambda e: (e.metrics.and_depth, e.metrics.and_count)) if best_ok else None

        rows_html: list[str] = []
        for ev in rep.evaluations:
            m = ev.metrics
            badge_cls = "ok" if ev.status == "OK" else "rej"
            d_str = f"{m.and_depth} / {m.and_count}" if m else "-"
            cec_str = f"{ev.cec.status} ({ev.cec.elapsed_ms:.1f}ms)" if ev.cec else "-"
            rows_html.append(
                f"<tr>"
                f"<td><code>uid-{ev.uid}</code></td>"
                f"<td>{html.escape(ev.solver_name)}</td>"
                f"<td><span class='badge {badge_cls}'>{html.escape(ev.status)}</span></td>"
                f"<td><code>{d_str}</code></td>"
                f"<td><code>{cec_str}</code></td>"
                f"<td><code>{ev.raw_score:.4f}</code></td>"
                f"<td><strong>{ev.normalized_weight:.3f}</strong></td>"
                f"<td class='note'>{html.escape(ev.note)}</td>"
                f"</tr>"
            )

        svg_block = ""
        if best_ev is not None:
            svg_ref = render_xag_depth_svg(ch.baseline_circuit, "BEFORE: Validator Baseline XAG", accent="#dc2626")
            if best_ev.circuit is not None:
                svg_win = render_xag_depth_svg(
                    best_ev.circuit,
                    f"AFTER: Winning Miner uid-{best_ev.uid} ({best_ev.solver_name}) — CEC EQUIVALENT",
                    accent="#15803d",
                )
                svg_block = f"<div class='svg-grid'>{svg_ref}{svg_win}</div>"
            else:
                svg_block = f"<div class='svg-wrap'>{svg_ref}</div>"

        if best_ev and best_ev.metrics:
            d_delta = best_ev.metrics.and_depth - bm.and_depth
            a_delta = best_ev.metrics.and_count - bm.and_count
            best_summary = (
                f"Best verified: <strong>AND_depth {bm.and_depth} &rarr; {best_ev.metrics.and_depth}</strong> "
                f"({d_delta:+d}), "
                f"<strong>AND_gates {bm.and_count} &rarr; {best_ev.metrics.and_count}</strong> "
                f"({a_delta:+d})"
            )
        else:
            best_summary = "No submission beat baseline"

        epoch_cards.append(
            f"""<section class="card">
  <div class="card-head">
    <div>
      <span class="pill">Epoch {ch.epoch}</span>
      <span class="pill fam">{html.escape(ch.family)}</span>
      <h2>{html.escape(ch.challenge_id)}</h2>
      <p class="desc">{html.escape(ch.description)}</p>
    </div>
    <div class="stat-box">
      <div>Baseline: <code>depth={bm.and_depth}, AND={bm.and_count}</code></div>
      <div>{best_summary}</div>
    </div>
  </div>
  {svg_block}
  <table>
    <thead>
      <tr><th>UID</th><th>Miner</th><th>Verdict</th><th>Depth / AND</th><th>SAT-CEC</th><th>Raw Q</th><th>Weight</th><th>Proof / Reason</th></tr>
    </thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</section>"""
        )

    overlap_rows = "".join(
        f"<tr><td>Lag d = {d}</td><td><code>{val:.4f}</code></td></tr>"
        for d, val in sorted(overlap_decay.items())
    )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>GateZero — Verified FHE Multiplicative-Depth Subnet Dashboard</title>
<style>
  :root {{ --bg:#f8fafc; --fg:#0f172a; --muted:#475569; --card:#ffffff; --line:#e2e8f0; --ok:#15803d; --rej:#b91c1c; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }}
  header {{ background:#0f172a; color:#f8fafc; padding:28px 32px; border-bottom:3px solid #10b981; }}
  header h1 {{ margin:0 0 6px 0; font-size:24px; letter-spacing:-0.02em; }}
  header p {{ margin:0; color:#cbd5e1; font-size:14px; }}
  main {{ max-width:1180px; margin:24px auto; padding:0 20px 48px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:20px; margin-bottom:22px; }}
  .card-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; margin-bottom:14px; }}
  .card h2 {{ margin:6px 0 4px; font-size:17px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .desc {{ margin:0; color:var(--muted); font-size:13px; }}
  .stat-box {{ background:#f1f5f9; padding:10px 14px; border-radius:8px; font-size:13px; text-align:right; }}
  .pill {{ display:inline-block; font-size:11px; font-weight:700; text-transform:uppercase; padding:2px 8px; border-radius:999px; background:#0f172a; color:#fff; margin-right:6px; }}
  .pill.fam {{ background:#0ea5e9; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; margin-top:12px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ font-size:11px; text-transform:uppercase; letter-spacing:0.04em; color:var(--muted); background:#f8fafc; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:6px; font-size:11px; font-weight:700; font-family:monospace; }}
  .badge.ok {{ background:#dcfce7; color:var(--ok); }}
  .badge.rej {{ background:#fee2e2; color:var(--rej); }}
  .note {{ color:var(--muted); font-size:12px; max-width:340px; word-break:break-word; }}
  .svg-wrap {{ margin:10px 0 6px; }}
  .svg-grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(460px, 1fr)); gap:12px; margin:10px 0 8px; }}
</style>
</head>
<body>
<header>
  <h1>GateZero &mdash; FHE / MPC Multiplicative-Depth Synthesis Subnet (Bittensor v11)</h1>
  <p>Formal SAT-CEC (PySAT CaDiCaL 195 deterministic conflict budget) &middot; Zero untrusted code execution &middot; Canonical WL Sybil zeroing</p>
</header>
<main>
  <section class="card">
    <h2>Anti-Weight-Copying Empirical Audit (Overlap<sub>d</sub> = &Sigma; min(w<sub>e</sub>, w<sub>e&minus;d</sub>))</h2>
    <p class="desc">Measures how much stale copied weights from epoch e&minus;d overlap with honest fresh evaluation at epoch e across rotating FHE circuit families.</p>
    <table style="max-width:380px;">
      <thead><tr><th>Copy Delay</th><th>Mean Overlap</th></tr></thead>
      <tbody>{overlap_rows or '<tr><td colspan="2">Need >= 2 epochs</td></tr>'}</tbody>
    </table>
  </section>
  {''.join(epoch_cards)}
</main>
</body>
</html>"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(page, encoding="utf-8")
    return output_path
