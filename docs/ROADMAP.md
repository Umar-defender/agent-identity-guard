# Roadmap — Agent Identity-Chain System

Written before building, so Umar can track the whole path. One small step at a time:
plan, build the smallest working piece, test it, document it, commit it, report, stop for "go".
A step is finished only when code, tests, Project Book, Project Tracker and GitHub agree.

## The idea in simple words

Analogy: a building with doors and keys. AI agents, cloud roles, Kubernetes service
accounts, tools and secrets are people and keys. A permission is a door a key can open.
One key alone may be harmless, but a chain of doors can lead an attacker, or a hijacked
agent, to the vault (critical data). This system draws the full map of doors, ranks the
most dangerous routes, sends simulated attackers through the map, removes the smallest
set of doors that stops them without breaking each agent's real job, watches agents at
runtime against their declared job, then re-tests everything, including against an
attacker that adapts.

Flow: **Map → Rank → Attack → Harden → Enforce → Re-test**

Quality bar: industry-grade, open-source, reproducible research prototype (v1.0.0).
Never described as a certified product. Simulated results do not prove real-world safety.

## Laws that never break

1. Attacks are simulations on a graph, or configuration checks inside our own lab.
   No real exploit code. Never touch or scan systems we do not own.
2. Secrets: metadata only (name, owner, age, who can read it), **never secret values**.
   Never commit keys or tokens. A real secret found means stop and rotate it.
3. Before paid resources, deleting data, force-pushing or changing a real account:
   state cost/risk and wait for Umar's approval. Tag cloud resources `project=fyp`,
   destroy them after each session. Start free: LocalStack + kind.
4. Honesty: never invent results, citations or passing tests. Record whether a source
   was read fully or only its abstract. A failed hypothesis is a result.

## How we track everything

- **GitHub** (`Umar-defender/agent-identity-guard`, private first): code, one issue per
  task, short branches, a pull request per feature, small commits, CI (lint, types,
  tests, secret scan, dependency scan, docs build), a release tag at each gate.
- **Project Book** (Google Docs, in Drive): one chapter per phase. Every step explains
  what we built, the concept with an analogy, how it works inside with a small example,
  why this design, how to run it, what broke and the fix, and the commit link. This is
  what Umar reads to learn and to explain to his supervisor.
- **Project Tracker** (Google Sheets): Roadmap, Tasks, Concepts, Steps, Experiments,
  Literature, Tools, Decisions, Risks, Costs.
- **PROJECT_STATE.md** in the repo: current phase, last step, open tasks, decisions, links.
- Report after each step, at most 8 lines: Done / Proved / Learned / Next / Needs you.

## Research first (before building features)

Verify every lead; identifiers may be wrong. Record full-read vs abstract-only.

- Papers to check: arXiv 2402.10985, 2512.10280, 2604.11839, 2504.11703, 2603.22928,
  2211.15557, 2304.11084, 2406.19596, 2502.16054, 2607.25995, 2607.22611; CSA notes on
  agent lateral movement (2026). Search arXiv/Scholar for newer work, last 6 months first.
- Tools to compare: BloodHound/OpenGraph, AWSHound, KubeHound, Bloodhound-Kube, PMapper,
  Cartography, Cloudsplaining, IAM Access Analyzer, CyberBattleSim, CybORG, Cilium,
  Tetragon, Falco, OPA Gatekeeper.
- Standards: MITRE ATT&CK and ATLAS, OWASP agentic guidance, CSA MAESTRO.
- Deliverables: related-work table, gap table, one-page novelty statement. If the whole
  idea already exists, narrow the claim honestly.

## Technology (pin versions in step 0.5)

Python, AWS (LocalStack first), kind, Terraform, Docker, NetworkX, Neo4j, pydantic,
scikit-learn, XGBoost, PyTorch Geometric, Gymnasium, Stable-Baselines3, an ILP solver,
FastAPI, Cilium, Tetragon or Falco, OPA Gatekeeper, pytest, ruff, mypy, gitleaks, Trivy.
Check LocalStack's current free offering first; its IAM behaviour may differ from AWS.

## Design sketch

- Nodes: agent, tool, cloud principal, policy, service account, Kubernetes role, pod,
  secret (metadata), resource, host.
- Edges: runs as, bound to, can read secret, holds credential, authenticates as,
  can assume, service-account-to-cloud-role, can use tool, can access, can reach
  network, can escalate, can exec. Each edge stores its source and an assumed
  success probability.
- Agent Purpose Manifest: one YAML per agent — purpose, allowed tools and resources,
  normal volume, required tasks. Hardening and detection both use it.
- Lab: five fake agents (sales, devops, report, support, data), fake data, six planted
  risky chains plus safe controls, and a ground-truth file:
  A deploy tool stores a long-lived powerful key; B service account reads a secret that
  leads to production data; C pod reaches the node metadata service; D over-broad trust
  policy leads to policy changes; E wildcard cluster role left bound; F agents share
  one platform key.
- Attacker ladder: random, greedy, cheapest path, partial-knowledge explorer,
  reinforcement learning, adaptive.
- Detector responses: log, alert, require approval or throttle, revoke or isolate.
  Every decision explained and reversible, with a kill switch.

## Phases, gates and steps (24 weeks)

### G0 Setup and research (weeks 1–2) — accept: clean clone passes CI
- 0.1 Check tools and access. Check: missing items listed. **(done 2026-12-25)**
- 0.2 Create repository, folders, licence. Check: first commit on GitHub.
- 0.3 Create Project Book, Project Tracker, PROJECT_STATE.md. Check: links open.
  (Book done in Umar's chosen Google account; Tracker pending Sheets connection.)
- 0.4 CI, pre-commit, secret scanning. Check: an empty test passes.
- 0.5 Install and pin tools. Check: every version command works.
- 0.6 Read sources, fill Literature tab. Check: each entry shows how much was read.
- 0.7 Gap table, research questions, novelty statement. Check: Umar approves.

### G1 Map (weeks 3–6) — accept: edge accuracy measured, chains A–F found
- 1.1 Node/edge schema. Check: invalid data rejected.
- 1.2 Local lab with kind + LocalStack. Check: one command creates and destroys it.
- 1.3 Five agents, mock tools, purpose manifests. Check: every required task works.
- 1.4 Plant chains A–F + safe controls. Check: confirmed by config, in ground truth.
- 1.5 AWS, Kubernetes, agent collectors (one per step). Check: no secret values out.
- 1.6 Build graph, load Neo4j. Check: edges match ground truth.
- 1.7 Path finding + rule score. Check: all six chains appear.
- 1.8 Compare with existing tools, simple graph page. Check: results in Experiments.

### G2 Attack and rank (weeks 7–12) — accept: ranker vs rules on unseen graphs
- 2.1 Simulator environment. Check: fixed seeds repeat results.
- 2.2 Random, greedy, cheapest-path, explorer attackers. Check: success/steps recorded.
- 2.3 Generate many varied lab graphs. Check: samples look realistic.
- 2.4 Labels and features. Check: train/test split by environment; include path
  interactions the rule score cannot see, justified, or ML only relearns the rules.
- 2.5 Gradient boosting vs rules (precision at k). Check: unseen-graph results.
- 2.6 Time-boxed learning attacker (and GNN if possible). Check: result recorded.

### G3 Harden (weeks 13–17) — accept: attack success falls, tasks still work
- 3.1 Task checker. Check: breaking a needed permission is detected.
- 3.2 Candidate permission changes + cost. Check: each can be undone.
- 3.3 Greedy hardening. Check: attacks fall, tasks still work.
- 3.4 Exact solver + baselines (usage-based least privilege, wildcard removal, random
  removal). Check: same change budget for all.
- 3.5 Terraform/Kubernetes changes as pull requests. Check: preview before applying.
- 3.6 Apply in lab, test rollback. Check: lab returns to its earlier state.

### G4 Enforce and detect (weeks 18–20) — accept: staged misuse tested, FP reported
- 4.1 Runtime events. Check: each agent action visible.
- 4.2 Score actions vs purpose + graph impact. Check: normal and misuse both tested.
- 4.3 Alert/approval/block + kill switch. Check: logged and reversible.
- 4.4 Adaptive attacker. Check: before/after recall, false positives, time to detect.

### G5 Evaluate and release (weeks 21–24) — accept: v1.0.0 from a clean clone
- 5.1 Freeze features, run all experiments (10+ seeds scripted, 5+ learned; sensitivity
  to edge probabilities). Check: seeds/settings saved.
- 5.2 `make reproduce` regenerates all tables and plots. Check: clean clone works.
- 5.3 README, docs, limitations. Check: every claim has evidence.
- 5.4 Report outline, slides, live demo + backup video. Check: Umar rehearses.
- 5.5 Viva quiz. Check: Umar can explain each part.
- 5.6 Tag v1.0.0. Check: CI green; Book, Tracker and repo agree.

Weeks 21–24 are protected for evaluation and writing. The report grows at every gate.

## Industry features (only after the current gate passes, in this order)

1. Explainable findings: path, evidence, fix, ATT&CK mapping.
2. CI check failing a Terraform/Kubernetes change that adds a critical path.
3. Drift detection alerts for new risky paths.
4. Fixes as pull requests with approval, preview, rollback.
5. Non-human identity inventory: owner, last used, key age.
6. Accepted-risk exceptions with expiry dates.
7. Exports (JSON, SARIF), REST API, dashboard polish.
8. Audit log, metrics, health checks, SBOM, signed releases.
9. Scale tests and a regression attack suite in CI.

## When things get hard

- RL not learning by week 12: freeze it, keep scripted attackers.
- ML no better than rules: keep the simpler method, report both.
- Cilium/Tetragon blocked 3 days: audit logs, NetworkPolicy and a script.
- Behind schedule: drop industry features first, never tests or honesty.
  Each passed gate is submittable on its own.

## Evaluation promises

Unified graph vs cloud-only and Kubernetes-only views; ML ranker vs rule score;
hardening vs baselines at equal budget; always report attack success **and** agent task
success; detector recall, false positive rate, time to detect, before and after the
attacker adapts. One command reproduces everything.

## Revised schedule — deadline 2 to 3 months (confirmed 2026-12-25)

The 24-week plan above is compressed to a 12-week plan with buffer. Target: core
finished by week 10, weeks 11–12 for buffer, polish and viva practice. If the deadline
lands near 2 months (about 2027-02-25), weeks 11–12 are cut, not the evaluation.

- Week 1 — G0: repo, CI, Book, Tracker, literature sprint, gap/novelty, schema, lab design.
- Weeks 2–3 — G1 Map: five agents, manifests, chains A–F, collectors, unified graph, rule score, graph page.
- Weeks 4–5 — G2 Attack and rank: simulator, scripted attackers, generated graphs, ML ranker vs rules.
- Weeks 6–7 — G3 Harden: task checker, greedy + exact-on-small hardening vs baselines, fix preview/rollback in lab.
- Week 8 — G4 Enforce: purpose-aware detector, alert/approval/block, adaptive attacker re-test.
- Week 9 — Live demo: Streamlit dashboard (graph, dangerous paths, attack replay, hardening diff, detector log) deployed free.
- Week 10 — G5: full evaluation, `make reproduce`, report, slides, backup video.
- Weeks 11–12 — Buffer: fixes, extra experiments only if core is green, viva practice.

Deferred unless core is ahead: GNN, reinforcement-learning attacker (time-boxed),
Cilium/Tetragon runtime enforcement (OPA/NetworkPolicy/audit-log route first),
Neo4j as a required service (NetworkX first, Neo4j export optional), and industry
features beyond explainable findings and JSON/SARIF export.

### Live demo on a free platform

"Live" means a public link anyone can open. Plan: Streamlit dashboard deployed on
Streamlit Community Cloud from the GitHub repo (free public app; it may sleep when
idle and wake on visit — verify current limits at deployment time), with a static
GitHub Pages fallback and a backup demo video. The live demo uses fake lab data only:
no real secrets, no real cloud accounts, no attack capability against real systems.
Visitors can explore the graph, run simulated attackers, apply hardening and see
attack success vs agent task success change.
