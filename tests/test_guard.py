"""Step 6 real-tool tests: live guard on audit-log events."""

import json
from pathlib import Path

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.detector import PurposeDetector
from agent_identity_guard.graph import build_graph
from agent_identity_guard.guard import format_decisions, guard_stream, parse_event
from agent_identity_guard.lab import load_manifests

LAB = Path(__file__).resolve().parents[1] / "lab"


def _detector() -> PurposeDetector:
    graph = build_graph(collect_all(LAB / "config"))
    return PurposeDetector(graph, load_manifests(LAB / "manifests"))


def test_parses_k8s_and_cloudtrail_ignores_humans() -> None:
    lines = (LAB / "audit" / "sample-events.jsonl").read_text().splitlines()
    parsed = [parse_event(json.loads(line)) for line in lines]
    assert sum(p is not None for p in parsed) == 4  # human admin ignored


def test_guard_flags_vault_unlocking_events() -> None:
    lines = (LAB / "audit" / "sample-events.jsonl").read_text().splitlines()
    results = guard_stream(lines, _detector())
    assert len(results) == 4
    flagged = [e for e, d in results if d.response.value != "allow"]
    assert flagged, "sales reading platform-key must be flagged"
    assert any("sales" in e.agent_id for e in flagged)
    assert "flagged" in format_decisions(results)
