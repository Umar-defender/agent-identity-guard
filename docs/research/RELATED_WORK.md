# Related work (step 0.6, 2026-12-25)

Read level is honest: papers abstract-only, tools docs/README/vendor pages as noted
in the stream files. Full-text reads still needed before final report wording:
Progent, Aethelgard, CloudLens, Goel et al., KuTIE.

## What already exists
- Identity graphs: BloodHound/OpenGraph, KubeHound, PMapper, Cartography; agent
  mapping arrived in 2026 (BloodHound Enterprise Entra Agents, Zscaler AI Access
  Graph, Agent-Hound). Mapping alone is not novel.
- Agent privilege control: Progent (tool policies, attack vs utility), Aethelgard
  (learned capability scoping), Agentic IAM (probabilistic least privilege).
- Simulation: CyberBattleSim, CybORG, RL on AD graphs (Goel et al.), graph attack
  simulation defenders.
- Ranking: PIGNN GNN attack-path prediction; GNN IAM-log detection.
- Runtime: Cilium/Tetragon block, Falco detects, OPA Gatekeeper admission.
- Guidance: OWASP Agentic Top 10 2026, CSA MAESTRO, CSA Agents in the Wire,
  MITRE ATLAS.

## Sources
See STREAM1_TOOLS.md, STREAM2_PAPERS.md, STREAM3_SIMULATION.md in this folder,
and the Literature and Tools tabs of the Project Tracker.
