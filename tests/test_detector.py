"""G4 tests: detector allows normal work, flags hijacked-agent actions."""

from __future__ import annotations

from pathlib import Path

import networkx as nx

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.detector import (
    AgentAction,
    PurposeDetector,
    Response,
    evaluate,
)
from agent_identity_guard.graph import build_graph
from agent_identity_guard.hardening import apply_removals, greedy_harden
from agent_identity_guard.lab import load_manifests
from agent_identity_guard.schema import AgentPurposeManifest

LAB = Path(__file__).resolve().parents[1] / "lab"


def detector_and_manifests() -> tuple[PurposeDetector, list[AgentPurposeManifest], nx.DiGraph[str]]:
    graph = build_graph(collect_all(LAB / "config"))
    manifests = load_manifests(LAB / "manifests")
    return PurposeDetector(graph, manifests), manifests, graph


def test_normal_action_allowed() -> None:
    detector, _, _ = detector_and_manifests()
    decision = detector.decide(AgentAction("agent:sales", "catalogue_search",
                                           "resource:sales-catalogue", 10))
    assert decision.response is Response.ALLOW


def test_out_of_purpose_action_flagged_with_reasons() -> None:
    detector, _, _ = detector_and_manifests()
    decision = detector.decide(AgentAction("agent:sales", "deploy_staging",
                                           "resource:prod-data", 1000))
    assert decision.response in {Response.BLOCK, Response.ISOLATE}
    assert len(decision.reasons) >= 2


def test_detector_metrics_before_and_after_hardening() -> None:
    detector, manifests, graph = detector_and_manifests()
    before = evaluate(detector, manifests)
    assert before["attack_recall"] >= 0.8
    hardened = apply_removals(graph, greedy_harden(graph, manifests).removed_edges)
    after = evaluate(PurposeDetector(hardened, manifests), manifests)
    # After hardening, allowed tools no longer unlock critical data, so the
    # adaptive attacker hiding inside the job card gets flagged less often
    # because there is less left to unlock; normal work stays clean.
    assert after["false_positive_rate"] <= before["false_positive_rate"]
    assert after["adaptive_flagged_rate"] <= before["adaptive_flagged_rate"]
