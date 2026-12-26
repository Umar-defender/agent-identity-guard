"""Interactive identity-graph map (BloodHound-style), rendered in the browser.

Analogy: the building floor plan you can click. Workers, keys and the vault
are circles; permissions are arrows. Pick a worker and every dangerous route
to the vault lights up red. Zoom, drag, search any node by name.
"""

from __future__ import annotations

import json
from typing import Any

from agent_identity_guard.graph import DiGraph, find_paths

NODE_COLORS = {
    "agent": "#f59e0b",        # amber: AI agents
    "tool": "#38bdf8",         # sky: tools
    "cloud_principal": "#a78bfa",
    "policy": "#94a3b8",
    "service_account": "#34d399",
    "k8s_role": "#2dd4bf",
    "pod": "#4ade80",
    "secret": "#f87171",       # red: secret metadata
    "resource": "#ef4444",     # strong red: protected data
    "host": "#cbd5e1",
}


def graph_payload(graph: DiGraph, highlight_from: str | None = None,
                  target: str = "resource:prod-data") -> dict[str, Any]:
    """Nodes/edges as JSON-able dicts; dangerous-path edges flagged."""
    hot: set[tuple[str, str]] = set()
    if highlight_from:
        for path in find_paths(graph, highlight_from, target):
            hot.update(zip(path, path[1:], strict=False))
    nodes = []
    for node_id, attrs in graph.nodes(data=True):
        ntype = str(attrs.get("type", ""))
        crit = float(attrs.get("criticality", 0.0))
        nodes.append({
            "id": node_id,
            "label": node_id.split(":", 1)[-1],
            "title": f"{node_id}\ntype: {ntype}\ncriticality: {crit}",
            "color": NODE_COLORS.get(ntype, "#e2e8f0"),
            "shape": "box" if ntype == "resource" else "dot",
            "size": 30 if ntype in ("agent", "resource") else 20,
            "font": {"color": "#f8fafc", "size": 15, "strokeWidth": 3, "strokeColor": "#020617"},
            "borderWidth": 3 if node_id in (highlight_from, target) else 1,
        })
    edges = []
    for source, dest, attrs in graph.edges(data=True):
        is_hot = (source, dest) in hot
        edges.append({
            "from": source, "to": dest,
            "label": str(attrs.get("type", "")),
            "title": (f"{attrs.get('type', '')} via {attrs.get('source_system', '')}"
                      f"\n{attrs.get('evidence', '')}"),
            "arrows": "to",
            "color": {"color": "#ef4444" if is_hot else "#64748b",
                      "highlight": "#fca5a5"},
            "width": 4 if is_hot else 1,
            "font": {"color": "#cbd5e1", "size": 9, "strokeWidth": 0},
            "smooth": {"type": "curvedCW", "roundness": 0.15},
        })
    return {"nodes": nodes, "edges": edges, "hot_edges": len(hot)}


def graph_html(graph: DiGraph, highlight_from: str | None = None,
               target: str = "resource:prod-data", height: int = 640) -> str:
    """Self-contained HTML: vis-network map + search + click info panel."""
    payload = json.dumps(graph_payload(graph, highlight_from, target))
    return f"""
<div style="font-family:sans-serif;color:#f8fafc;background:#0f172a;
            border-radius:12px;padding:10px">
  <div style="display:flex;gap:8px;align-items:center;margin-bottom:8px">
    <input id="q" placeholder="Search node, e.g. agent:sales or secret"
      style="flex:1;padding:8px;border-radius:8px;border:1px solid #334155;
             background:#1e293b;color:#f8fafc"/>
    <button id="fit" style="padding:8px 14px;border-radius:8px;border:0;
      background:#2563eb;color:white;cursor:pointer">Fit map</button>
    <span style="font-size:13px;color:#94a3b8">
      Drag to move · scroll to zoom · click a node</span>
  </div>
  <div id="map" style="height:{height}px;background:#020617;border-radius:10px"></div>
  <div id="info" style="margin-top:8px;font-size:14px;color:#e2e8f0">
    Legend: <span style="color:#f59e0b">● agent</span>
    <span style="color:#38bdf8">● tool</span>
    <span style="color:#34d399">● service account</span>
    <span style="color:#2dd4bf">● k8s role</span>
    <span style="color:#a78bfa">● cloud role</span>
    <span style="color:#f87171">● secret</span>
    <span style="color:#ef4444">■ protected resource</span>
    · red arrows = dangerous routes to the vault
  </div>
</div>
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<script>
const data = {payload};
const nodes = new vis.DataSet(data.nodes);
const edges = new vis.DataSet(data.edges);
const net = new vis.Network(document.getElementById('map'),
  {{nodes, edges}},
  {{physics: {{barnesHut: {{gravitationalConstant: -14000, springLength: 190}},
               stabilization: {{iterations: 220}}}},
    interaction: {{hover: true, tooltipDelay: 120}}}});
net.on('click', p => {{
  const info = document.getElementById('info');
  if (p.nodes.length) {{
    const n = nodes.get(p.nodes[0]);
    const out = edges.get({{filter: e => e.from === n.id}})
      .map(e => e.label + ' -> ' + e.to).join('<br>');
    const into = edges.get({{filter: e => e.to === n.id}})
      .map(e => e.from + ' -' + e.label + '->').join('<br>');
    info.innerHTML = '<b>' + n.id + '</b><br>Can reach:<br>' + (out || 'nothing')
      + '<br>Reached from:<br>' + (into || 'nothing');
  }}
}});
document.getElementById('fit').onclick = () => net.fit({{animation: true}});
document.getElementById('q').addEventListener('input', e => {{
  const q = e.target.value.trim().toLowerCase();
  if (!q) return;
  const hit = data.nodes.find(n => n.id.toLowerCase().includes(q));
  if (hit) {{ net.selectNodes([hit.id]);
    net.focus(hit.id, {{scale: 1.4, animation: true}}); }}
}});
</script>
"""
