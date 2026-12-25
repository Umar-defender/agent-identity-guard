"""Regenerate all headline results from a clean clone: make reproduce."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import yaml  # noqa: E402

from agent_identity_guard.collectors import collect_all  # noqa: E402
from agent_identity_guard.detector import PurposeDetector, evaluate  # noqa: E402
from agent_identity_guard.evaluation import (  # noqa: E402
    probability_sensitivity,
    view_ablation,
)
from agent_identity_guard.graph import build_graph  # noqa: E402
from agent_identity_guard.hardening import (  # noqa: E402
    apply_removals,
    exact_harden,
    greedy_harden,
    random_baseline,
    wildcard_baseline,
)
from agent_identity_guard.lab import load_manifests  # noqa: E402
from agent_identity_guard.ranker import evaluate_rankers  # noqa: E402
from agent_identity_guard.simulator import run_attackers  # noqa: E402

AGENTS = [f"agent:{n}" for n in ["sales", "devops", "report", "support", "data"]]


def main() -> None:
    graph = build_graph(collect_all(ROOT / "lab" / "config"))
    manifests = load_manifests(ROOT / "lab" / "manifests")
    greedy = greedy_harden(graph, manifests)
    hardened = apply_removals(graph, greedy.removed_edges)
    results = {
        "graph": {"nodes": graph.number_of_nodes(), "edges": graph.number_of_edges()},
        "attackers_before": run_attackers(graph, AGENTS, "resource:prod-data", seeds=10),
        "attackers_after_hardening": run_attackers(
            hardened, AGENTS, "resource:prod-data", seeds=10),
        "hardening": {
            "greedy_removals": greedy.removed_edges,
            "exact_removals": exact_harden(graph, manifests).removed_edges,
            "dangerous_paths_before": greedy.dangerous_paths_before,
            "dangerous_paths_after": greedy.dangerous_paths_after,
            "task_success_rate": greedy.task_success_rate,
            "random_baseline_paths_left": random_baseline(
                graph, manifests, budget=len(greedy.removed_edges)
            ).dangerous_paths_after,
            "wildcard_baseline_paths_left": wildcard_baseline(
                graph, manifests).dangerous_paths_after,
        },
        "detector_before": evaluate(PurposeDetector(graph, manifests), manifests),
        "detector_after": evaluate(PurposeDetector(hardened, manifests), manifests),
        "ranker": evaluate_rankers(train_envs=40, test_envs=20, k=10),
        "view_ablation": view_ablation(graph, [c["path"] for c in yaml.safe_load(
            (ROOT / "lab" / "ground_truth.yaml").read_text())["chains"]]),
        "probability_sensitivity": probability_sensitivity(graph),
    }
    out = ROOT / "experiments"
    out.mkdir(exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2, default=list))
    print(json.dumps(results, indent=2, default=list))
    print(f"\nWrote {out / 'results.json'}")


if __name__ == "__main__":
    main()
