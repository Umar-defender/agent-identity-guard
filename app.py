"""Live demo dashboard (Streamlit Community Cloud, fake lab data only).

Visitors can explore the identity graph, run simulated attackers, apply the
smallest hardening set, and watch attack success vs agent task success.
No real accounts, secrets, or attack capability: simulation on a graph only.
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from agent_identity_guard.collectors import collect_all  # noqa: E402
from agent_identity_guard.detector import PurposeDetector, evaluate  # noqa: E402
from agent_identity_guard.graph import build_graph, rank_agent_paths  # noqa: E402
from agent_identity_guard.graph_ui import graph_html  # noqa: E402
from agent_identity_guard.hardening import (  # noqa: E402
    apply_removals,
    exact_harden,
    fix_preview,
    greedy_harden,
)
from agent_identity_guard.lab import load_manifests  # noqa: E402
from agent_identity_guard.simulator import run_attackers  # noqa: E402

AGENTS = [f"agent:{n}" for n in ["sales", "devops", "report", "support", "data"]]

st.set_page_config(page_title="Agent Identity-Chain System", layout="wide")
st.title("Agent Identity-Chain System")
st.caption("Final-year project demo. Fake lab data only. Simulation on a graph, "
           "no real systems are touched. Map -> Rank -> Attack -> Harden -> "
           "Enforce -> Re-test.")

graph = build_graph(collect_all(ROOT / "lab" / "config"))
manifests = load_manifests(ROOT / "lab" / "manifests")
hardening = greedy_harden(graph, manifests)
exact = exact_harden(graph, manifests)
hardened = apply_removals(graph, hardening.removed_edges)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Graph nodes", graph.number_of_nodes())
col2.metric("Graph edges", graph.number_of_edges())
col3.metric("Dangerous paths", f"{hardening.dangerous_paths_before} -> "
            f"{hardening.dangerous_paths_after}")
col4.metric("Agent task success", f"{hardening.task_success_rate:.0%}")

st.header("Identity map — click, zoom, search (like BloodHound)")
pick_col, view_col = st.columns(2)
picked = pick_col.selectbox("Highlight dangerous routes from agent", AGENTS)
view = view_col.radio("Graph view", ["Before hardening", "After hardening"],
                      horizontal=True)
shown = graph if view == "Before hardening" else hardened
st.iframe(graph_html(shown, highlight_from=picked), height=760)
st.caption("Red arrows are every route from the picked agent to "
           "resource:prod-data. Switch to After hardening: the red routes "
           "are gone, agent jobs still work.")

st.header("Most dangerous paths (rule score)")
for score, path in rank_agent_paths(graph, top_k=8):
    st.write(f"**{score:.3f}** — " + " -> ".join(path))

st.header("Simulated attackers: before vs after hardening")
before = run_attackers(graph, AGENTS, "resource:prod-data", seeds=10)
after = run_attackers(hardened, AGENTS, "resource:prod-data", seeds=10)
st.table([{"attacker": name,
           "success before": f"{before[name]['success_rate']:.0%}",
           "success after": f"{after[name]['success_rate']:.0%}",
           "mean steps": round(before[name]["mean_steps"], 1)}
          for name in before])

st.header("Smallest hardening set (exact search proves minimality)")
st.code(fix_preview(hardening))
st.write(f"Exact optimum: {len(exact.removed_edges)} removals "
         f"(greedy found {len(hardening.removed_edges)}).")

st.header("Purpose-aware detector")
detector_before = evaluate(PurposeDetector(graph, manifests), manifests)
detector_after = evaluate(PurposeDetector(hardened, manifests), manifests)
st.table([{"metric": "attack recall",
           "before": f"{detector_before['attack_recall']:.0%}",
           "after": f"{detector_after['attack_recall']:.0%}"},
          {"metric": "false positive rate",
           "before": f"{detector_before['false_positive_rate']:.0%}",
           "after": f"{detector_after['false_positive_rate']:.0%}"}])

st.header("The five fake agents and their job cards")
for manifest in manifests:
    st.write(f"**{manifest.agent_id}** — {manifest.purpose} "
             f"(tools: {', '.join(manifest.allowed_tools)})")

st.caption("Research prototype, not a certified product. Results are from a "
           "simulated lab and do not prove real-world effectiveness.")
