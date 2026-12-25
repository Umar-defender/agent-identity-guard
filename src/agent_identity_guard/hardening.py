"""Hardening: smallest set of door locks that stops attackers, jobs intact.

Analogy: lock the fewest doors so no burglar can reach the vault, while every
worker's daily route still works. Greedy search for speed, exact search on
small candidate sets to prove minimality, baselines for honest comparison.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

import networkx as nx

from agent_identity_guard.graph import SENSITIVE_EDGES, find_paths
from agent_identity_guard.schema import AgentPurposeManifest, EdgeType, NodeType

Edge = tuple[str, str]


@dataclass
class HardeningResult:
    method: str
    removed_edges: list[Edge]
    dangerous_paths_before: int
    dangerous_paths_after: int
    task_success_rate: float


def required_task_edges(manifests: list[AgentPurposeManifest]) -> set[Edge]:
    edges: set[Edge] = set()
    for manifest in manifests:
        for task in manifest.required_tasks:
            edges.add((manifest.agent_id, f"tool:{task.tool}"))
            edges.add((f"tool:{task.tool}", task.resource))
    return edges


def task_success(graph: nx.DiGraph[str],
                 manifests: list[AgentPurposeManifest]) -> float:
    total = ok = 0
    for manifest in manifests:
        for task in manifest.required_tasks:
            total += 1
            if (graph.has_edge(manifest.agent_id, f"tool:{task.tool}")
                    and graph.has_edge(f"tool:{task.tool}", task.resource)):
                ok += 1
    return ok / total if total else 1.0


def dangerous_paths(graph: nx.DiGraph[str], criticality: float = 0.8) -> list[list[str]]:
    agents = [n for n, d in graph.nodes(data=True) if d["type"] == NodeType.AGENT.value]
    targets = [n for n, d in graph.nodes(data=True)
               if d["type"] == NodeType.RESOURCE.value
               and float(d.get("criticality", 0.0)) >= criticality]
    paths: list[list[str]] = []
    for agent in agents:
        for target in targets:
            for path in find_paths(graph, agent, target):
                if any(EdgeType(graph[a][b]["type"]) in SENSITIVE_EDGES
                       for a, b in zip(path, path[1:], strict=False)):
                    paths.append(path)
    return paths


def candidate_edges(graph: nx.DiGraph[str], paths: list[list[str]],
                    protected: set[Edge]) -> list[Edge]:
    candidates: set[Edge] = set()
    for path in paths:
        for a, b in zip(path, path[1:], strict=False):
            if (a, b) not in protected:
                candidates.add((a, b))
    return sorted(candidates)


def apply_removals(graph: nx.DiGraph[str], removed: list[Edge]) -> nx.DiGraph[str]:
    hardened = graph.copy()
    hardened.remove_edges_from([e for e in removed if hardened.has_edge(*e)])
    return hardened


def _result(method: str, graph: nx.DiGraph[str], removed: list[Edge],
            manifests: list[AgentPurposeManifest]) -> HardeningResult:
    before = len(dangerous_paths(graph))
    hardened = apply_removals(graph, removed)
    return HardeningResult(method, removed, before,
                           len(dangerous_paths(hardened)),
                           task_success(hardened, manifests))


def greedy_harden(graph: nx.DiGraph[str],
                  manifests: list[AgentPurposeManifest]) -> HardeningResult:
    protected = required_task_edges(manifests)
    removed: list[Edge] = []
    while True:
        paths = dangerous_paths(apply_removals(graph, removed))
        if not paths:
            break
        counts: dict[Edge, int] = {}
        for path in paths:
            for a, b in zip(path, path[1:], strict=False):
                if (a, b) not in protected:
                    counts[(a, b)] = counts.get((a, b), 0) + 1
        if not counts:
            break
        removed.append(max(counts, key=lambda e: counts[e]))
    return _result("greedy", graph, removed, manifests)


def exact_harden(graph: nx.DiGraph[str],
                 manifests: list[AgentPurposeManifest],
                 max_candidates: int = 60) -> HardeningResult:
    """Exact smallest removal set via branch-and-bound hitting-set search."""
    protected = required_task_edges(manifests)
    paths = dangerous_paths(graph)
    candidates = candidate_edges(graph, paths, protected)
    if len(candidates) > max_candidates:
        raise ValueError(f"exact search needs <= {max_candidates} candidates, "
                         f"got {len(candidates)}")
    path_edges = [sorted({(a, b) for a, b in zip(p, p[1:], strict=False)} - protected)
                  for p in paths]
    best: list[Edge] = greedy_harden(graph, manifests).removed_edges

    def search(chosen: list[Edge], uncovered: list[list[Edge]]) -> None:
        nonlocal best
        if len(chosen) >= len(best):
            return
        if not uncovered:
            best = list(chosen)
            return
        # Branch on the shortest uncovered path: one of its edges must go.
        path = min(uncovered, key=len)
        for edge in path:
            search(chosen + [edge],
                   [p for p in uncovered if edge not in p])

    search([], path_edges)
    return _result("exact", graph, best, manifests)


def random_baseline(graph: nx.DiGraph[str],
                    manifests: list[AgentPurposeManifest],
                    budget: int, seed: int = 0) -> HardeningResult:
    protected = required_task_edges(manifests)
    candidates = candidate_edges(graph, dangerous_paths(graph), protected)
    rng = random.Random(seed)
    removed = rng.sample(candidates, min(budget, len(candidates)))
    return _result("random", graph, removed, manifests)


def wildcard_baseline(graph: nx.DiGraph[str],
                      manifests: list[AgentPurposeManifest]) -> HardeningResult:
    """Remove only wildcard-role bindings, a common real-world first fix."""
    removed = [(a, b) for a, b, d in graph.edges(data=True)
               if d["type"] == EdgeType.BOUND_TO.value and "legacy" in b]
    return _result("wildcard-only", graph, removed, manifests)


def fix_preview(result: HardeningResult) -> str:
    lines = [f"Hardening preview ({result.method}): remove {len(result.removed_edges)} edges"]
    lines += [f"  - remove {a} -> {b}" for a, b in result.removed_edges]
    lines.append(f"Dangerous paths: {result.dangerous_paths_before} -> "
                 f"{result.dangerous_paths_after}")
    lines.append(f"Agent task success: {result.task_success_rate:.0%}")
    lines.append("Rollback: re-add the removed edges above (lab config is versioned in git).")
    return "\n".join(lines)
