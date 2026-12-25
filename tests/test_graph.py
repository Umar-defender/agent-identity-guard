"""Collector + graph tests: all six planted chains appear (steps 1.5-1.7)."""

from pathlib import Path
from typing import Any

import yaml

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.graph import build_graph, path_exists, rank_agent_paths

LAB = Path(__file__).resolve().parents[1] / "lab"


def load_truth() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((LAB / "ground_truth.yaml").read_text())
    return data


def test_collectors_build_graph_without_secret_values() -> None:
    data = collect_all(LAB / "config")
    assert len(data.nodes) >= 30
    assert len(data.edges) >= 40
    dumped = data.model_dump_json()
    assert "secret_value" not in dumped
    assert "password123" not in dumped


def test_all_six_chains_found() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    for chain in load_truth()["chains"]:
        assert path_exists(graph, chain["path"]), f"chain {chain['id']} missing"


def test_safe_controls_exist_as_paths() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    for control in load_truth()["safe_controls"]:
        assert path_exists(graph, control["path"]), control["name"]


def test_rule_ranking_puts_prod_data_paths_on_top() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    ranked = rank_agent_paths(graph, top_k=10)
    assert ranked
    top_targets = [path[-1] for _, path in ranked[:5]]
    assert "resource:prod-data" in top_targets
    scores = [score for score, _ in ranked]
    assert scores == sorted(scores, reverse=True)
