# Slides outline (10 minutes)
1. Title: Agent Identity-Chain System. One line: agents hold keys; chains cross systems.
2. Problem picture: building, doors, vault; sales agent reaches prod-data in 5 hops.
3. Related work honestly: agent graphs exist commercially; our open closed loop is the gap.
4. Design: Map Rank Attack Harden Enforce Re-test diagram.
5. Lab: 5 agents, job cards, 6 planted chains, ground truth.
6. Map result: 50 nodes, 61 edges, all 6 chains found; single views find 0.
7. Attack result: random 50, greedy 80, cheapest 100.
8. Harden result: 3 locks, proven minimal, attack 0%, tasks 100%. Baselines worse.
9. Detector: recall 100%, false positives 10 to 0 after hardening; adaptive re-test.
10. ML honesty slide: tie 0.64 vs 0.64, what we would improve.
11. Live demo link + backup graph page.
12. Limitations and future work. Questions.

## v1.0 tool slides (added 2026-12-26)
- Not a static page: interactive map — pick agent, red routes to vault, before/after hardening.
- Live collectors: kubectl (K8s) + boto3 (AWS), read-only, secret metadata only.
- One command: `scan --k8s --aws` → ranked findings, SARIF, map.html, CI gate.
- `harden-apply`: exact fix commands, dry-run, rollback, re-scan 17 → 0, tasks 100%.
- `guard`: audit-log + CloudTrail events, isolate out-of-purpose agent actions.
- Honest limits: kind/LocalStack live run on laptop/CI; ML ties rules 0.64; not certified.
