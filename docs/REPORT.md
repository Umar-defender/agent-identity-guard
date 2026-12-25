# Agent Identity-Chain System — Report Draft

Author: M Umar Abbas (Umar-defender). Research prototype, not a certified
product. All experiments use a fake lab; simulated results do not prove
real-world effectiveness.

## Abstract
AI agents hold cloud and Kubernetes identities. A hijacked agent can walk a
chain of permissions — tool, secret metadata, role, data — that no single
system view shows. We build one identity graph from AWS IAM, Kubernetes
RBAC/service accounts and agent purpose manifests, rank dangerous paths with
rules and ML, simulate attackers, search for the smallest permission changes
that stop them while every agent task still works, enforce with a
purpose-aware detector, and re-test. In the lab, 3 removals (proven minimal)
take dangerous paths 17 to 0 and cheapest-attacker success 100% to 0%, with
agent task success staying 100%.

## 1. Introduction
Agents are workers with keys. Least privilege per system is not enough when
the chain crosses systems. Research questions: RQ1 unified vs single views,
RQ2 ML vs rule ranking, RQ3 smallest task-preserving hardening vs baselines,
RQ4 purpose-aware detection vs adaptive attackers.

## 2. Related work
Agent identity graphs already exist commercially (BloodHound Enterprise
Entra Agents, Zscaler AI Access Graph); KubeHound, PMapper and Cartography
cover parts. Papers include Progent, Aethelgard and CloudLens (abstract-level
reads so far; full reads required before final citations). Gap: no open,
reproducible system unifying cloud IAM + Kubernetes + agent purpose with the
closed Map-Rank-Attack-Harden-Enforce-Re-test loop. See docs/research/.

## 3. Design and implementation
Schema (10 node types, 12 edge types, secret-value rejection), Agent Purpose
Manifests, three collectors, NetworkX graph (50 nodes, 61 edges in lab),
explainable rule score, RandomForest ranker with interaction features,
attacker ladder (random, greedy, cheapest-path, explorer), greedy + exact
branch-and-bound hardening with task checker, purpose-aware detector
(allow/alert/approval/block/isolate with reasons), Streamlit demo, CLI,
JSON/SARIF export, OPA/NetworkPolicy/Terraform policy previews.

## 4. Evaluation (make reproduce)
- RQ1: cloud-only, K8s-only and agent-only views each find 0 of 6 planted
  chains; unified graph finds 6 of 6 and 17 dangerous paths.
- Attackers to prod-data: random 50%, greedy 80%, cheapest 100%, explorer 36%.
- RQ2: ML vs rule precision@10 on unseen environments: 0.64 vs 0.64 (tie,
  reported honestly; feature/label improvement is future work).
- RQ3: greedy = exact = 3 removals, paths 17 to 0, tasks 100%, cheapest
  attacker 100% to 0%. Random 3 removals leave 10 paths; wildcard-only
  leaves 13.
- RQ4: detector recall 100%; false positives 10% before hardening (deploy
  tool genuinely unlocked the vault) to 0% after; adaptive in-purpose
  attacker flagged 10% before, 0% after because nothing critical remains
  unlockable.
- Sensitivity: scaling edge probabilities 0.5/0.8/1.0 gives cheapest-attacker
  success 10%/30%/100%, so conclusions depend on assumed probabilities.

## 5. Limitations
Simulated lab and assumed probabilities; config-first collectors (real
boto3/Kubernetes API collectors are future work); containers could not run in
the build VM so kind/LocalStack were not exercised here; paper reads are
abstract-level; ML ranker only ties rules; no real-cloud validation.

## 6. Conclusion and future work
The closed loop works end to end and measures security and usability
together. Future: real collectors, GNN ranker, RL/adaptive attacker depth,
Cilium/Tetragon enforcement, policy application with approval and rollback.
