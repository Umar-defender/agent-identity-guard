# Gap and novelty statement (draft for Umar approval, step 0.7)

Analogy: neighbours built a map, a lock, a guard dog and a training ground —
each separately, each for one street. Nobody built one open system that maps the
whole building (cloud + Kubernetes + agent job), sends test burglars of growing
skill, finds the smallest lock changes that stop them while every worker can
still do their job, watches the doors with the job description in hand, and
sends the burglars again to prove it.

## Gap table
| Capability | Best existing | Missing |
|---|---|---|
| Agent identity graph | BloodHound Entra Agents, Zscaler (commercial, one estate) | Open AWS+K8s+agent-purpose graph |
| Path ranking | PIGNN GNN, rule scores | ML vs rules on same unseen graphs, agent context |
| Attacker simulation | CyberBattleSim, CybORG, AD RL | Ladder random to adaptive on identity chains |
| Hardening | Access Analyzer, Agentic IAM | Smallest set, required tasks proven, re-test |
| Runtime detector | Tetragon/Cilium block, Falco alert, Progent tool policy | Purpose + graph-unlock aware, graded response |
| Evaluation | Security-utility in Progent | Attack + task success + detection + robustness, reproducible |

## Novelty claim (honest, narrow)
An open, reproducible research system that unifies cloud IAM, Kubernetes RBAC /
service accounts and AI-agent purpose manifests in one identity-chain graph, and
closes the loop Map, Rank, Attack, Harden, Enforce, Re-test: rule and ML ranking
compared on unseen graphs, a simulated attacker ladder, smallest task-preserving
hardening, a purpose-aware runtime detector, and adaptive re-test — measuring
attack success and agent task success together.

Not claimed: first agent identity graph, first least-privilege agent system,
certified product, real-world effectiveness. Lab and simulation only.

## Research questions
RQ1 Does a unified graph find dangerous chains that cloud-only or K8s-only views miss?
RQ2 Does ML ranking beat rule scoring on unseen graphs (precision at k)?
RQ3 Does smallest task-preserving hardening beat baselines at equal change budget?
RQ4 Does purpose-aware detection catch adaptive attackers at acceptable false positives?
