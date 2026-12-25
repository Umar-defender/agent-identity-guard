"""G2 tests: attackers, generator and ML ranker versus rules."""

import random
from pathlib import Path

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.generator import generate_environment
from agent_identity_guard.graph import build_graph
from agent_identity_guard.ranker import evaluate_rankers
from agent_identity_guard.simulator import ATTACKERS, run_attackers

LAB = Path(__file__).resolve().parents[1] / "lab"
AGENTS = [f"agent:{name}" for name in ["sales", "devops", "report", "support", "data"]]


def test_smart_attackers_beat_random_on_lab() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    summary = run_attackers(graph, AGENTS, "resource:prod-data", seeds=10)
    assert summary["cheapest"]["success_rate"] >= summary["random"]["success_rate"]
    assert summary["greedy"]["success_rate"] >= summary["random"]["success_rate"]
    assert summary["cheapest"]["success_rate"] > 0.5


def test_each_attacker_runs() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    for fn in ATTACKERS.values():
        result = fn(graph, "agent:sales", "resource:prod-data", random.Random(0))
        assert result.path[0] == "agent:sales"


def test_generator_is_deterministic_and_varied() -> None:
    assert generate_environment(7) == generate_environment(7)
    assert generate_environment(7) != generate_environment(8)


def test_ml_ranker_evaluated_on_unseen_environments() -> None:
    result = evaluate_rankers(train_envs=20, test_envs=10, k=10)
    assert 0.0 <= result["rule_precision_at_k"] <= 1.0
    assert 0.0 <= result["ml_precision_at_k"] <= 1.0
