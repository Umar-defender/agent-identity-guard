"""G3 tests: hardening stops dangerous paths, keeps every agent job."""

from __future__ import annotations

from pathlib import Path

import networkx as nx

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.graph import build_graph
from agent_identity_guard.hardening import (
    apply_removals,
    exact_harden,
    fix_preview,
    greedy_harden,
    random_baseline,
    task_success,
    wildcard_baseline,
)
from agent_identity_guard.lab import load_manifests
from agent_identity_guard.schema import AgentPurposeManifest
from agent_identity_guard.simulator import run_attackers

LAB = Path(__file__).resolve().parents[1] / "lab"
AGENTS = [f"agent:{name}" for name in ["sales", "devops", "report", "support", "data"]]


def lab_graph_and_manifests() -> tuple[nx.DiGraph[str], list[AgentPurposeManifest]]:
    return build_graph(collect_all(LAB / "config")), load_manifests(LAB / "manifests")


def test_greedy_hardening_blocks_all_dangerous_paths_keeps_tasks() -> None:
    graph, manifests = lab_graph_and_manifests()
    result = greedy_harden(graph, manifests)
    assert result.dangerous_paths_before > 0
    assert result.dangerous_paths_after == 0
    assert result.task_success_rate == 1.0
    hardened = apply_removals(graph, result.removed_edges)
    summary = run_attackers(hardened, AGENTS, "resource:prod-data", seeds=10)
    assert summary["cheapest"]["success_rate"] == 0.0


def test_exact_is_no_larger_than_greedy() -> None:
    graph, manifests = lab_graph_and_manifests()
    greedy = greedy_harden(graph, manifests)
    exact = exact_harden(graph, manifests)
    assert len(exact.removed_edges) <= len(greedy.removed_edges)
    assert exact.dangerous_paths_after == 0
    assert exact.task_success_rate == 1.0


def test_baselines_are_worse_at_same_budget() -> None:
    graph, manifests = lab_graph_and_manifests()
    greedy = greedy_harden(graph, manifests)
    random_result = random_baseline(graph, manifests, budget=len(greedy.removed_edges))
    wildcard = wildcard_baseline(graph, manifests)
    assert random_result.dangerous_paths_after >= greedy.dangerous_paths_after
    assert wildcard.dangerous_paths_after > 0  # one fix is not enough


def test_task_checker_and_preview() -> None:
    graph, manifests = lab_graph_and_manifests()
    assert task_success(graph, manifests) == 1.0
    preview = fix_preview(greedy_harden(graph, manifests))
    assert "Rollback" in preview
