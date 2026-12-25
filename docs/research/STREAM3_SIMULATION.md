# Stream 3 — simulation, hardening, runtime (verified 2026-12-25)

- CyberBattleSim (Microsoft, MIT): RL lateral movement on abstract network, not identity graph. https://github.com/microsoft/CyberBattleSim
- CybORG (MIT): red/blue gym, host networks, no agent purpose. https://github.com/cage-challenge/CybORG
- Cilium (Apache-2.0): eBPF identity-aware network policy, blocks traffic, no path graph/purpose. https://docs.cilium.io/en/v1.19/overview/intro/
- Tetragon (Apache-2.0): eBPF runtime observability + in-kernel block, no purpose. https://Tetragon.io/docs/overview/
- Falco (Apache-2.0): runtime detection alerts, no native block. https://falco.org/docs/
- OPA Gatekeeper (Apache-2.0): admission policy + audit, no remediation search. https://www.openpolicyagent.org/docs/kubernetes
- PIGNN (2025): GNN attack-path prediction, 1,033 graphs, ranking only. https://www.mdpi.com/2624-800X/5/2/15
- Toward Agentic IAM (ACM Dec 2025): probabilistic least-privilege for AI workflows, no graph/simulator/detector. https://dl.acm.org/doi/10.1145/3773276.3776564

Gap: simulators lack identity graph; runtime tools split detect/block and lack purpose; ML fragmented. None does smallest task-preserving hardening + adaptive re-test closed loop.
