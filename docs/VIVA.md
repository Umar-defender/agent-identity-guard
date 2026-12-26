# Viva questions and honest answers
- Is this the first agent identity graph? No. BloodHound Entra Agents and
  Zscaler exist commercially. Ours is open, unified AWS+K8s+purpose, closed loop.
- Why graph? Chains cross systems; single views found 0 of 6 planted chains.
- How do you know hardening is smallest? Exact branch-and-bound proves 3 minimal.
- Did ML beat rules? No, tie at precision@10 0.64 on unseen environments.
- Are results real-world? No, simulated lab with assumed probabilities;
  sensitivity analysis shows dependence. Prototype, not certified product.
- Secret safety? Metadata only; schema rejects secret values; gitleaks in CI.
- What breaks first at scale? Path enumeration and exact search; greedy and
  sampling are the scaling path.
- Why purpose manifests? Hardening and detection need to know the job, or
  security breaks usability. Task success is always reported with attack success.
- Adaptive attacker? In-purpose mimicry flagged less after hardening because
  critical unlocks are gone; detector plus hardening together, not alone.
- Next step? Real collectors (boto3, K8s API), full paper reads, GNN/RL stretch.

## v1.0 viva additions (2026-12-26)
Q: Is this just a demo page? A: No. The map is one screen; behind it are live
kubectl/boto3 collectors, one-command scan with SARIF/CI exit code, dry-run
hardening apply with rollback and re-scan, and a guard reading real
audit-log/CloudTrail formats. 46 tests.
Q: Why metadata only for secrets? A: A collector that reads secret values
becomes the best target in the building. Names, labels and permissions are
enough to draw the chain; values are stripped before entering the graph.
Q: How is this different from BloodHound/KubeHound? A: They map identities;
we add agent purpose manifests, smallest task-preserving fix search proven
minimal, simulated attacker re-test, and purpose-aware runtime guard, in one
open reproducible loop. We do not claim to be first.
Q: What is not proven yet? A: Live kind/LocalStack runs (laptop/CI), ML only
ties rules, probabilities are assumed, papers need full-text reads.
