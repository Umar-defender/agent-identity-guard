# Changelog

## v1.0.0 — real tool (2026-12-26)
- Interactive BloodHound-style identity map (search, zoom, click, route highlighting, before/after hardening).
- Live Kubernetes collector via kubectl (read-only, secret metadata only, IRSA + hostNetwork detection).
- Live AWS collector via boto3 (trust policies, wildcard policies, old access keys, secret metadata).
- One-command `scan` merging Kubernetes + AWS into one ranked graph with JSON/SARIF/map.html reports and CI exit code.
- `harden-apply`: exact fix commands with rollback, dry-run by default, re-scan proof.
- `guard`: purpose-aware detector on Kubernetes audit-log and CloudTrail events.
- 46 tests passing.

## 0.9.0 - 2026-12-25
- G1 Map: schema, purpose manifests, lab with planted chains A-F, collectors,
  unified graph (50 nodes, 61 edges), rule ranking; all six chains found.
- G2 Attack/rank: simulated attackers, synthetic environments, ML ranker
  (precision@10 tie with rules on unseen environments, reported honestly).
- G3 Harden: greedy and exact task-preserving hardening; 3 removals proven
  minimal, dangerous paths 17 to 0, tasks 100%, cheapest attacker 100% to 0%.
- G4 Enforce: purpose-aware detector, recall 100%, false positives 0% after
  hardening, adaptive re-test.
- G5 Ship: Streamlit live demo, CLI, JSON/SARIF export, policy previews,
  make reproduce, report/slides/viva drafts. Deploy pending account signup.
- G0: roadmap, research, Project Book and Tracker, CI and secret scanning.
