# Report outline (G5)

1. Introduction: AI agents hold keys; identity chains are the attack surface.
2. Related work: BloodHound Entra Agents, Zscaler, KubeHound, PMapper,
   Cartography, Progent, Aethelgard, CloudLens (full reads before citing).
   Honest gap: no open unified AWS+K8s+agent-purpose graph with closed loop.
3. Design: schema, purpose manifests, collectors, graph, rule + ML ranking,
   attacker ladder, task-preserving hardening, purpose detector.
4. Implementation: gates G0-G4, lab with planted chains A-F and ground truth.
5. Evaluation: experiments E1-E4 (experiments/results.json via make reproduce).
   Attack success AND task success always together. ML tie reported honestly.
6. Limitations: simulated lab, assumed edge probabilities, config-first
   collectors, abstract-only paper reads to finish, no real-cloud validation.
7. Conclusion and future work: GNN, RL attacker, Cilium/Tetragon, real
   collectors (boto3, Kubernetes API), policy generation (OPA/Terraform).
