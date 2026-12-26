"""Step 5 real-tool tests: hardening plan, dry-run safety, apply, re-scan."""

from pathlib import Path

from agent_identity_guard.apply import apply_fixes, format_plan, plan_fixes
from agent_identity_guard.collectors import collect_all
from agent_identity_guard.graph import build_graph, rank_agent_paths
from agent_identity_guard.hardening import apply_removals, greedy_harden
from agent_identity_guard.lab import load_manifests

LAB = Path(__file__).resolve().parents[1] / "lab"


def test_plan_covers_the_three_minimal_fixes() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    result = greedy_harden(graph, load_manifests(LAB / "manifests"))
    fixes = plan_fixes(result.removed_edges)
    assert len(fixes) == 3
    text = format_plan(fixes)
    assert "dry-run" in text and "Nothing was changed" in text
    assert all(f.command for f in fixes)


def test_apply_runs_commands_and_stops_on_failure() -> None:
    calls: list[list[str]] = []

    class Done:
        def __init__(self, rc: int) -> None:
            self.returncode = rc
            self.stderr = "boom" if rc else ""

    def fake_runner(cmd: list[str], **_kw: object) -> Done:
        calls.append(cmd)
        return Done(1 if len(calls) == 2 else 0)

    fixes = plan_fixes([("secret:a", "role:b"), ("secret:c", "role:d"),
                        ("secret:e", "role:f")])
    results = apply_fixes(fixes, runner=fake_runner)
    assert len(calls) == 2
    assert results[0].startswith("ok") and results[1].startswith("FAILED")


def test_rescan_after_apply_shows_zero_paths() -> None:
    graph = build_graph(collect_all(LAB / "config"))
    manifests = load_manifests(LAB / "manifests")
    result = greedy_harden(graph, manifests)
    hardened = apply_removals(graph, result.removed_edges)
    assert [p for _, p in rank_agent_paths(hardened, top_k=100)
            if p[-1] == "resource:prod-data"] == []
    assert result.task_success_rate == 1.0
