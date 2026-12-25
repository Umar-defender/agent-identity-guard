"""Export dangerous-path findings as JSON and SARIF for other tools."""

from __future__ import annotations

import json
from typing import Any

import networkx as nx

from agent_identity_guard.graph import rank_agent_paths


def findings_json(graph: nx.DiGraph[str], top_k: int = 20) -> str:
    findings = [{"score": round(score, 4), "path": path,
                 "target": path[-1], "length": len(path)}
                for score, path in rank_agent_paths(graph, top_k=top_k)]
    return json.dumps({"findings": findings}, indent=2)


def findings_sarif(graph: nx.DiGraph[str], top_k: int = 20) -> str:
    results: list[dict[str, Any]] = []
    for score, path in rank_agent_paths(graph, top_k=top_k):
        results.append({
            "ruleId": "dangerous-identity-chain",
            "level": "error" if score >= 0.5 else "warning",
            "message": {"text": f"Dangerous identity chain (score {score:.3f}): "
                                + " -> ".join(path)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "lab/config"},
                "region": {"startLine": 1}}}],
        })
    sarif = {"version": "2.1.0",
             "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "agent-identity-guard",
                                            "version": "0.9.0",
                                            "rules": [{"id": "dangerous-identity-chain",
                                                       "name": "DangerousIdentityChain"}]}},
                       "results": results}]}
    return json.dumps(sarif, indent=2)
