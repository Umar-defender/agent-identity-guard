"""CLI, policy, export and evaluation-ablation tests."""

import json
from pathlib import Path
from typing import Any

import yaml

from agent_identity_guard.cli import main
from agent_identity_guard.collectors import collect_all
from agent_identity_guard.evaluation import probability_sensitivity, view_ablation
from agent_identity_guard.export import findings_json, findings_sarif
from agent_identity_guard.graph import build_graph
from agent_identity_guard.hardening import greedy_harden
from agent_identity_guard.lab import load_manifests
from agent_identity_guard.policy import network_policy, opa_policy, terraform_notes

LAB = Path(__file__).resolve().parents[1] / "lab"


def test_unified_view_finds_more_chains_than_single_views() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    truth: dict[str, Any] = yaml.safe_load((LAB / "ground_truth.yaml").read_text())
    paths = [chain["path"] for chain in truth["chains"]]
    views = view_ablation(graph, paths)
    assert views["unified"]["chains_found"] == 6
    for name in ["cloud-only", "k8s-only", "agent-only"]:
        assert views[name]["chains_found"] < 6


def test_sensitivity_and_exports_and_policy() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    manifests = load_manifests(LAB / "manifests")
    sensitivity = probability_sensitivity(graph)
    assert sensitivity["scale_0.5"] <= sensitivity["scale_1.0"]
    assert json.loads(findings_json(graph))["findings"]
    sarif = json.loads(findings_sarif(graph))
    assert sarif["runs"][0]["results"]
    result = greedy_harden(graph, manifests)
    assert "deny" in opa_policy(result)
    assert "NetworkPolicy" in network_policy(result)
    assert "Rollback" in terraform_notes(result)


def test_cli_commands_run(capsys: Any) -> None:
    for command in ["map", "attack", "harden", "detect", "export", "policy"]:
        assert main([command]) == 0
    assert "nodes" in capsys.readouterr().out
