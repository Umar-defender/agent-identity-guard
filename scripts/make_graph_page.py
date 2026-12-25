"""Generate a simple static graph page (docs/graph.html) from the lab graph."""
import html
import math
from pathlib import Path

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.graph import build_graph, rank_agent_paths

root = Path(__file__).resolve().parents[1]
graph = build_graph(collect_all(root / "lab" / "config"))
nodes = sorted(graph.nodes)
pos = {}
for i, node in enumerate(nodes):
    angle = 2 * math.pi * i / len(nodes)
    pos[node] = (500 + 430 * math.cos(angle), 500 + 430 * math.sin(angle))
lines = []
for a, b in graph.edges:
    x1, y1 = pos[a]
    x2, y2 = pos[b]
    lines.append(f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="#bbb"/>')
circles = []
for node in nodes:
    x, y = pos[node]
    crit = float(graph.nodes[node].get("criticality", 0.0))
    colour = "#c0392b" if crit >= 0.8 else "#2e6da4" if node.startswith("agent:") else "#888"
    circles.append(
        f'<circle cx="{x:.0f}" cy="{y:.0f}" r="7" fill="{colour}">'
        f"<title>{html.escape(node)}</title></circle>"
    )
    circles.append(f'<text x="{x+9:.0f}" y="{y+3:.0f}" font-size="10">{html.escape(node)}</text>')
top = "".join(f"<li>{score:.3f} — {html.escape(' -> '.join(path))}</li>"
              for score, path in rank_agent_paths(graph, top_k=10))
page = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Agent Identity-Chain graph (lab)</title></head><body>
<h1>Lab identity graph</h1><p>{graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges.
Red = critical resource, blue = agent. Fake lab data only.</p>
<svg width="1000" height="1000">{''.join(lines)}{''.join(circles)}</svg>
<h2>Most dangerous paths (rule score)</h2><ol>{top}</ol></body></html>"""
(root / "docs" / "graph.html").write_text(page)
print("wrote docs/graph.html")
