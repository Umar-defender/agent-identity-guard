"""Step 1 real-tool tests: interactive graph map payload and HTML."""

from pathlib import Path

from agent_identity_guard.collectors import collect_all
from agent_identity_guard.graph import DiGraph, build_graph
from agent_identity_guard.graph_ui import graph_html, graph_payload
from agent_identity_guard.hardening import apply_removals, greedy_harden
from agent_identity_guard.lab import load_manifests

LAB = Path(__file__).resolve().parents[1] / "lab"


def _graph() -> DiGraph:
    return build_graph(collect_all(LAB / "config"))


def test_payload_has_all_nodes_edges_and_hot_routes() -> None:
    payload = graph_payload(_graph(), highlight_from="agent:sales")
    assert len(payload["nodes"]) == 50
    assert len(payload["edges"]) == 61
    assert payload["hot_edges"] > 0
    hot = [e for e in payload["edges"] if e["width"] == 4]
    assert hot and all(e["color"]["color"] == "#ef4444" for e in hot)


def test_hardened_graph_has_no_hot_routes() -> None:
    graph = _graph()
    manifests = load_manifests(LAB / "manifests")
    hardened = apply_removals(graph, greedy_harden(graph, manifests).removed_edges)
    for agent in ["agent:sales", "agent:devops", "agent:report",
                  "agent:support", "agent:data"]:
        assert graph_payload(hardened, highlight_from=agent)["hot_edges"] == 0


def test_html_is_interactive_map() -> None:
    html = graph_html(_graph(), highlight_from="agent:devops")
    assert "vis-network" in html
    assert "agent:devops" in html and "resource:prod-data" in html
    assert "Search node" in html
