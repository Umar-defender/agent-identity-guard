# Agent Identity-Chain System — Report Draft (v1.0 tool)

Author: M Umar Abbas (Umar-defender). Open-source security tool and research
system, not a certified product. Lab experiments use fake data; simulated
results do not prove real-world effectiveness. Live demo:
https://agent-identity-guard-9gbxma57mhrwzzcvckuwvv.streamlit.app/

## Abstract
AI agents hold cloud and Kubernetes identities. A hijacked agent can walk a
chain of permissions — tool, secret metadata, role, data — that no single
system view shows. Agent Identity Guard is a BloodHound-style tool that
collects AWS IAM roles/trust policies, Kubernetes roles/service accounts,
secret metadata and each agent's tools into one identity graph, ranks
dangerous paths with rules and ML, simulates attackers, searches for the
smallest permission changes that stop them while every agent task still
works, applies fixes with dry-run and rollback, guards runtime actions
against each agent's declared purpose using real audit-log formats, and
re-tests. In the lab, 3 removals (proven minimal) take dangerous paths 17
to 0 and cheapest-attacker success 100% to 0%, with agent task success
staying 100%.

## 1. Introduction
Agents are workers with keys. Least privilege per system is not enough when
the chain crosses systems: a Kubernetes service account becomes an AWS role
(IRSA), a tool holds a stored key, a secret unlocks a database role.
Research questions: RQ1 unified vs single views, RQ2 ML vs rule ranking,
RQ3 smallest task-preserving hardening vs baselines, RQ4 purpose-aware
detection vs adaptive attackers.

## 2. Related work
Agent identity graphs already exist commercially (BloodHound Enterprise
Entra Agents, Zscaler AI Access Graph); BloodHound-Kube, KubeHound, KuTIE,
PMapper and Cartography cover parts of the space. Papers include Progent,
Aethelgard and CloudLens (abstract-level reads so far; full reads required
before final citations). Gap: no open, reproducible system unifying cloud
IAM + Kubernetes + agent purpose manifests with the closed
Map → Rank → Attack → Harden → Enforce → Re-test loop, smallest
task-preserving fix search, and purpose-aware runtime guard. We do not claim
to be the first agent identity graph. See docs/research/.

## 3. Design and implementation
### 3.1 Graph and purpose manifests
Schema with 10 node types and 12 edge types; secret values are rejected by
validation (metadata only). Each agent has an Agent Purpose Manifest:
purpose, allowed tools/resources, normal volume, required tasks. Hardening
and detection both use it.

### 3.2 Collectors (live, read-only)
- Kubernetes (`k8s_live.py`): `kubectl get -o json` for service accounts,
  roles, cluster roles, bindings, secrets (metadata only, values stripped),
  pods. Detects wildcard roles, secret-reading roles, IRSA annotations,
  agent pods, hostNetwork pods reaching the cloud metadata service.
- AWS (`aws_live.py`): boto3 read-only IAM and Secrets Manager metadata
  calls against AWS or LocalStack. Detects open trust policies
  (Principal *), role-to-role assume chains, IRSA/OIDC trust, wildcard
  policies, access keys older than 90 days (age only). `get_secret_value`
  is never called.
- Lab config collectors remain for reproducible experiments.

### 3.3 Brain: ranking, attackers, hardening
Own lightweight directed graph (no heavy dependencies; 50 nodes, 61 edges
in lab). Explainable rule score and RandomForest ranker with interaction
features. Attacker ladder: random, greedy, cheapest-path, explorer.
Hardening: greedy + exact branch-and-bound hitting-set search with a task
checker, proving minimality; baselines random and wildcard-only.

### 3.4 Tool interface
- Interactive map: clickable/zoomable/searchable graph, dangerous routes
  highlighted per agent, before/after hardening toggle (Streamlit + HTML).
- `scan --k8s --aws`: one-command unified scan, ranked findings,
  findings.json, findings.sarif (GitHub code scanning), map.html, CI exit
  code 1 when dangerous paths exist.
- `harden-apply`: exact kubectl/AWS fix commands with rollback, dry-run by
  default, apply only with `--apply`, then automatic re-scan proof.
- `guard --audit-log`: purpose-aware detector on Kubernetes audit-log and
  AWS CloudTrail events; allow/alert/require-approval/block/isolate with
  reasons; human users ignored, agent identities guarded.
- JSON/SARIF export and OPA/NetworkPolicy/Terraform policy previews.

## 4. Evaluation (make reproduce; 46 tests)
- RQ1: cloud-only, K8s-only and agent-only views each find 0 of 6 planted
  chains; unified graph finds 6 of 6 and 17 dangerous paths.
- Attackers to prod-data: random 50%, greedy 80%, cheapest 100%, explorer 36%.
- RQ2: ML vs rule precision@10 on unseen environments: 0.64 vs 0.64 (tie,
  reported honestly; feature/label improvement is future work).
- RQ3: greedy = exact = 3 removals, paths 17 to 0, tasks 100%, cheapest
  attacker 100% to 0%. Random 3 removals leave 10 paths; wildcard-only
  leaves 13.
- RQ4: detector recall 100%; false positives 10% before hardening to 0%
  after; adaptive in-purpose attacker flagged 10% before, 0% after because
  nothing critical remains unlockable. Guard verified on recorded
  audit/CloudTrail events (sales reading platform-key → isolate, risk 1.00).
- Sensitivity: scaling edge probabilities 0.5/0.8/1.0 gives cheapest-attacker
  success 10%/30%/100%, so conclusions depend on assumed probabilities.
- Collectors verified on recorded real-shaped kubectl/boto3 payloads,
  including proof secret values never enter the graph.

## 5. Limitations
Simulated lab and assumed probabilities; containers could not run in the
build VM, so live kind/LocalStack runs are performed on the author's laptop
or CI rather than in the build environment; paper reads are abstract-level
until full-text review; ML ranker only ties rules; no production-cloud
validation; not a certified product.

## 6. Conclusion and future work
The closed loop works end to end as a usable tool and measures security and
usability together: Map → Rank → Attack → Harden → Enforce → Re-test.
Future: live kind/LocalStack evaluation runs, GNN ranker, deeper RL/adaptive
attacker, Cilium/Tetragon enforcement, broader cloud coverage (GCP/Azure),
and full-text literature review before final submission.
