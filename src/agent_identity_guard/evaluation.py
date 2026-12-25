"""Extra evaluation: RQ1 ablation and edge-probability sensitivity."""

from __future__ import annotations

import copy

import networkx as nx

from agent_identity_guard.graph import find_paths, path_exists
from agent_identity_guard.hardening import dangerous_paths
from agent_identity_guard.simulator import run_attackers

AGENTS = [f"agent:{n}" for n in ["sales", "devops", "report", "support", "data"]]


def view_ablation(graph: nx.DiGraph[str],
                  ground_truth_paths: list[list[str]]) -> dict[str, dict[str, float]]:
    """How many planted chains does each single-system view see? (RQ1)

    Cloud-only keeps aws-collector edges, K8s-only keeps k8s-collector edges,
    agent-only keeps agent-collector edges; unified keeps everything.
    """
    views: dict[str, dict[str, float]] = {}
    for name, system in [("cloud-only", "aws-collector"),
                         ("k8s-only", "k8s-collector"),
                         ("agent-only", "agent-collector"),
                         ("unified", None)]:
        view: nx.DiGraph[str] = nx.DiGraph()
        view.add_nodes_from(graph.nodes(data=True))
        for a, b, data in graph.edges(data=True):
            if system is None or data.get("source_system") == system:
                view.add_edge(a, b, **data)
        found = sum(1 for path in ground_truth_paths if path_exists(view, path))
        views[name] = {"chains_found": float(found),
                       "chains_total": float(len(ground_truth_paths)),
                       "dangerous_paths": float(len(dangerous_paths(view)))}
    return views


def probability_sensitivity(graph: nx.DiGraph[str],
                            scales: tuple[float, ...] = (0.5, 0.8, 1.0)) -> dict[str, float]:
    """Cheapest-attacker success when every door probability is scaled."""
    out: dict[str, float] = {}
    for scale in scales:
        scaled = copy.deepcopy(graph)
        for _, _, data in scaled.edges(data=True):
            data["probability"] = min(1.0, float(data.get("probability", 1.0)) * scale)
        summary = run_attackers(scaled, AGENTS, "resource:prod-data", seeds=10)
        out[f"scale_{scale}"] = summary["cheapest"]["success_rate"]
    return out


def agent_reachability(graph: nx.DiGraph[str],
                       target: str = "resource:prod-data") -> dict[str, int]:
    return {agent: len(find_paths(graph, agent, target)) for agent in AGENTS}
