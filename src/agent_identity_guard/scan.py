"""One-command scan: collect everything, one graph, ranked findings.

Analogy: one guard walks the building (Kubernetes) and the bank (AWS),
draws ONE map, and hands you the dangerous routes ranked worst-first,
plus a report file and a clickable HTML map. This is the BloodHound
moment: `agent-identity-guard scan`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_identity_guard.export import findings_json, findings_sarif
from agent_identity_guard.graph import DiGraph, build_graph, rank_agent_paths
from agent_identity_guard.graph_ui import graph_html
from agent_identity_guard.schema import GraphData


def merge_graphs(parts: list[GraphData]) -> GraphData:
    """Merge collector outputs; same node id = same identity, keep max risk."""
    nodes: dict[str, Any] = {}
    edges: dict[tuple[str, str, str], Any] = {}
    for part in parts:
        for node in part.nodes:
            existing = nodes.get(node.id)
            if existing is None or node.criticality > existing.criticality:
                nodes[node.id] = node
        for edge in part.edges:
            edges.setdefault((edge.source, edge.target, str(edge.type)), edge)
    return GraphData(nodes=list(nodes.values()), edges=list(edges.values()))


def scan_report(graph: DiGraph, sources: list[str]) -> dict[str, Any]:
    ranked = rank_agent_paths(graph, top_k=25)
    return {
        "tool": "agent-identity-guard",
        "sources": sources,
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "dangerous_paths": len(ranked),
        "findings": [{"score": round(score, 3), "path": path}
                     for score, path in ranked],
    }


def run_scan(parts: list[GraphData], sources: list[str],
             out_dir: Path | None = None) -> tuple[DiGraph, dict[str, Any]]:
    """Merge, rank, and optionally write findings.json/.sarif + map.html."""
    graph = build_graph(merge_graphs(parts))
    report = scan_report(graph, sources)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        fj = findings_json(graph)
        (out_dir / "findings.json").write_text(
            fj if isinstance(fj, str) else json.dumps(fj, indent=2))
        fs = findings_sarif(graph)
        (out_dir / "findings.sarif").write_text(
            fs if isinstance(fs, str) else json.dumps(fs, indent=2))
        agents = [n for n, a in graph.nodes(data=True)
                  if a.get("type") == "agent"]
        first = sorted(agents)[0] if agents else None
        (out_dir / "map.html").write_text(
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<title>Agent Identity Map</title></head><body>"
            + graph_html(graph, highlight_from=first, height=820)
            + "</body></html>")
        (out_dir / "scan.json").write_text(json.dumps(report, indent=2))
    return graph, report


def format_report(report: dict[str, Any]) -> str:
    lines = [
        f"Sources: {', '.join(report['sources'])}",
        f"Graph: {report['nodes']} nodes, {report['edges']} edges",
        f"Dangerous paths to prod-data: {report['dangerous_paths']}",
        "",
        "Worst routes first:",
    ]
    for finding in report["findings"][:10]:
        lines.append(f"  {finding['score']:.3f}  " + " -> ".join(finding["path"]))
    if not report["findings"]:
        lines.append("  none found. Agents cannot reach prod-data.")
    return "\n".join(lines)
