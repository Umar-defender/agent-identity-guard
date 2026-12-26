# Agent Identity-Chain System — Complete Guide (Zero to End)

For: M Umar Abbas. Read this slowly. Every hard word is explained in easy
words first. After this guide you can explain the project to your supervisor
and in viva.

One-line idea: **AI agents hold keys to cloud and Kubernetes. A hijacked
agent can walk a chain of keys to reach secret data. Our tool draws the full
map of keys, finds dangerous chains, removes the smallest number of keys to
block them without breaking agent jobs, and guards agents live.**

Analogy used in whole guide: building. Workers = AI agents. ID cards =
service accounts. Key rings = roles. Keys = permissions. Secret boxes =
secrets. Vault = production data (prod-data).

---

## 1. Basic definitions (zero level)

- **AI agent**: software worker that does tasks by itself, e.g. sales agent
  answers customers, devops agent deploys code. It uses tools and holds
  identities, like a human employee.
- **Identity**: who you are in a system. Agent, user, service account, role.
- **Permission**: what identity is allowed to do. Read secret, deploy, delete.
- **Cloud (AWS)**: rented computers and services on internet. IAM is AWS
  identity system: users, roles, policies, trust policies.
- **IAM role**: key ring in AWS. Whoever holds role gets its permissions.
- **Trust policy**: rule saying who can take (assume) a role. If trust says
  Principal *, anyone can take it. Very dangerous.
- **Kubernetes (K8s)**: system that runs containers (pods) in a cluster.
- **Pod**: running container, like one worker's desk/computer.
- **Service account (SA)**: ID card for a pod/agent inside Kubernetes.
- **Role / ClusterRole**: key ring in Kubernetes. Role = one namespace
  (room), ClusterRole = whole building.
- **Binding**: giving key ring to ID card. RoleBinding / ClusterRoleBinding.
- **Secret**: stored password/key. We collect only name/type (metadata),
  never value. Metadata = information about thing, not thing itself.
- **Tool**: action agent can use, e.g. deploy_staging, db_query.
- **Graph**: map of circles (nodes) and arrows (edges). Node = thing,
  edge = permission/connection. Example: agent -> ID card -> key ring.
- **Path / chain**: route following arrows. Dangerous path ends at vault.
- **Least privilege**: give only keys needed for job, nothing extra.
- **Hijacked agent**: attacker controls agent, e.g. by prompt injection
  (tricking AI with bad instructions). Then attacker uses agent's keys.
- **Hardening**: removing extra keys to make system safer.
- **Detector / guard**: watchman checking live actions.
- **Audit log**: diary of actions. Kubernetes audit log and AWS CloudTrail.
- **Collector**: part that collects identities/permissions from real system.
- **Simulation**: fake test inside our lab map. No real attack.
- **ML (machine learning)**: model learns patterns from examples.
- **SARIF**: standard report format GitHub understands for security findings.
- **CI**: automatic tests on GitHub when code changes.

## 2. The problem

Companies now give AI agents real identities in AWS and Kubernetes.
Each system alone looks safe:
- Kubernetes admin sees sales ID card bound to old admin role. Maybe okay?
- AWS admin sees platform role can read prod-data. Needed by platform?
- Agent team sees sales agent only talks to customers. Safe?

But together chain is: sales -> ID card -> legacy-admin -> platform-key
secret -> platform-shared role -> prod-data.
Sales worker reached vault. No single screen showed full chain.
This is identity-chain attack. Our tool exists to show full chain.

## 3. What we decided to build

A real system/software/tool like BloodHound/KubeHound family, open source,
for environments where AI agents operate. Name: Agent Identity Guard.
Flow: **Map -> Rank -> Attack -> Harden -> Enforce -> Re-test**
1. Map: collect AWS + Kubernetes + agent tools into one graph.
2. Rank: score dangerous paths worst first (rules + ML).
3. Attack: simulated burglars try routes.
4. Harden: smallest key removals blocking all routes, jobs still work.
5. Enforce: live guard checks agent actions against job card.
6. Re-test: burglars try again after fix; measure results.

Safety laws: own lab only, no real exploit code, secret metadata only,
approval before changing real account, never invent results.

## 4. Is it already in industry? Yes, partly. Honest answer.

- **BloodHound / BloodHound Enterprise (SpecterOps)**: famous identity graph
  for Active Directory; Enterprise added Entra AI agents. Commercial.
- **BloodHound-Kube (IBM X-Force)**: Kubernetes identity graph ideas.
- **KubeHound (Datadog)**: open source, finds Kubernetes attack paths.
- **KuTIE (2026)**: recent Kubernetes identity research/tool direction.
- **PMapper**: AWS IAM privilege escalation graph.
- **Cartography**: cloud asset graph.
- **Zscaler AI Access Graph**: commercial AI agent access graph.
- Papers: Progent, Aethelgard, CloudLens and others on agent privilege,
  runtime control, cloud graphs. We read abstracts so far; full reads needed
  before final citations.

So we must NEVER say "first agent identity graph". It already exists.

## 5. How ours is different (novelty)

Others mostly map one world: AD, Kubernetes only, or AWS only, or control
agent tools only. Ours joins four things in one open reproducible tool:
1. **Unified graph**: AWS IAM + Kubernetes RBAC/SA + secrets metadata +
   agent tools in ONE map. Proof: single views found 0/6 chains, unified 6/6.
2. **Agent Purpose Manifest (job card)**: each agent declares purpose,
   allowed tools/resources, normal volume, required tasks.
3. **Smallest task-preserving hardening**: search proves minimum removals
   (3) while agent tasks stay 100%. Not just "remove wildcard".
4. **Closed loop**: rank -> simulated attackers -> harden -> live guard ->
   re-test, measuring attack success AND task success together.
5. **Purpose-aware guard**: live action checked against job card AND what
   it unlocks in graph. Sales reading secret = isolate, with reason.

## 6. What we actually made (v1.0)

Backend parts, in data-flow order:
1. **Schema** (`schema.py`): rules for nodes/edges; secret values rejected.
2. **Lab** (`lab/`): 5 fake agents (sales, devops, report, support, data),
   job cards, 6 planted risky chains A-F, safe controls, ground truth.
   A deploy tool stored key, B secret to prod data, C pod to metadata
   service, D open trust policy, E wildcard admin role, F shared platform key.
3. **Collectors**: lab config; live Kubernetes via kubectl (`k8s_live.py`,
   read-only, IRSA + hostNetwork detection); live AWS via boto3
   (`aws_live.py`, trust/wildcard/old keys, never reads secret values).
4. **Graph** (`graph.py`): own small directed graph, path finding, rule score.
   Lab graph: 50 nodes, 61 edges.
5. **Ranker** (`ranker.py`): RandomForest ML vs rules.
6. **Attackers** (`simulator.py`): random, greedy, cheapest, explorer.
7. **Hardening** (`hardening.py`, `apply.py`): greedy + exact search,
   dry-run fix commands with rollback, re-scan proof.
8. **Guard** (`detector.py`, `guard.py`): purpose detector on simulated and
   real-format audit/CloudTrail events.
9. **Scan** (`scan.py`, `cli.py`): one command `scan --k8s --aws`, reports
   JSON/SARIF/map.html, CI exit code.
10. **Screen** (`app.py`, `graph_ui.py`): interactive map, search, zoom,
    click, red routes, before/after hardening. Live Streamlit link.
11. **Docs/tests**: report, slides, viva, Project Book, Tracker, 46 tests,
    GitHub Actions CI, make reproduce.

## 7. Results (proved numbers)

- Unified graph 6/6 chains; cloud-only/K8s-only/agent-only 0/6 each.
- Attackers before fix: random 50%, greedy 80%, cheapest 100%, explorer 36%.
- ML vs rule precision@10: 0.64 vs 0.64 tie. Honest: ML not better yet.
- Hardening: 3 removals proven minimal; paths 17 -> 0; tasks 100%;
  cheapest attacker 100% -> 0%. Random 3 removals leave 10 paths.
- Detector: recall 100%; false positives 10% -> 0% after hardening.
- Guard sample: sales reads platform-key -> isolate risk 1.00.
- Sensitivity: if edge probabilities lower, attacker success drops
  100% -> 30% -> 10%. Results depend on assumptions. Say this in viva.

## 8. How graphical interface connects to backend

Screen has no brain. Backend computes graph + paths + hardening first.
Screen only draws circles/arrows and colors dangerous routes red.
Pick agent = ask backend "routes from this agent to vault?"
After hardening = draw graph with 3 edges removed; red routes gone.
If backend wrong, screen wrong. So understand backend first. Correct order.

## 9. Limitations (say honestly, viva strength)

- Lab is fake; simulation does not prove real-world effectiveness.
- Edge probabilities are assumed, not measured from real incidents.
- Live kind/LocalStack runs need laptop/CI; build VM cannot run containers.
  Collectors tested on recorded real-shaped kubectl/boto3 data.
- ML only ties rules; needs better features/labels.
- Papers abstract-level until full-text reads.
- Not certified product; BloodHound Enterprise is years of company work.
- Report must adapt to university guide format.

## 10. Questions supervisor/viva may ask

Q: Why graph? A: Permissions are connections; chains only visible as routes.
Q: Why agents special? A: Agents act alone, use tools, can be prompt-injected,
  and hold cloud+K8s identities together.
Q: Why metadata only? A: Collector reading secret values becomes best target.
Q: Why smallest fix? A: Removing all keys breaks jobs; minimum change is
  safest to approve and easiest to review.
Q: How prove minimal? A: Exact branch-and-bound search checks smaller sets;
  none works, 3 works. Greedy found same 3.
Q: ML failed? A: Tie is result. Rules already strong; ML needs interaction
  features and more diverse training environments.
Q: Real attack? A: No. Simulation on graph in own lab only, by design/law.
Q: Different from BloodHound? A: See section 5. Never claim first.
Q: What if agent job changes? A: Update purpose manifest; guard and hardening
  use new job card; re-scan.
Q: Future work? A: Live kind/LocalStack evaluation, GNN ranker, RL attacker,
  Cilium/Tetragon enforcement, GCP/Azure collectors.

## 11. Your learning order

1. This guide. 2. Backend flow section 6 with sales example.
3. Open live map, pick each agent, before/after hardening.
4. Run on laptop Part 1 (docs/RUN_ON_LAPTOP.md).
5. Read REPORT.md. 6. Upload university guide for format.
7. Viva practice from section 10.

## 12. Glossary quick revision

Node=circle/thing. Edge=arrow/permission. Path=route. Collector=walker.
Ranker=danger scorer. Hardening=key removal. Guard=watchman.
Manifest=job card. Metadata=about, not value. Dry-run=show, do not change.
Rollback=undo command. Re-scan=check again after fix.
