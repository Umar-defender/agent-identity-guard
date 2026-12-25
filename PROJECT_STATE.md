# Project State — Agent Identity-Chain System

- **Repository:** `agent-identity-guard` (private) — https://github.com/Umar-defender/agent-identity-guard
- **Current phase:** v0.9.0 prototype complete (2026-12-25); deployment and final checks remain
- **Last step:** CLI, JSON/SARIF export, OPA/NetworkPolicy/Terraform previews, RQ1 ablation, sensitivity analysis, report/slides/viva drafts (commit 21c315e, 30 tests pass)
- **Status:** Map → Rank → Attack → Harden → Enforce → Re-test loop built and tested in a simulated lab with fake data only. Unified graph finds 6/6 planted chains (single views 0/6); 3 minimal removals take dangerous paths 17 → 0, cheapest attacker 100% → 0%, agent task success stays 100%, detector recall 100%.

- **Deadline:** 2 to 3 months from 2026-12-25 (12-week compressed plan, core by week 10)
- **Live demo:** Streamlit dashboard built and tested locally (AppTest clean); public deploy on share.streamlit.io pending Umar's sign-in (fake lab data only)

## Mission in one line
Map → Rank → Attack → Harden → Enforce → Re-test: a research prototype that graphs cloud, Kubernetes and AI-agent identities/permissions, ranks dangerous paths, simulates attackers, hardens with the smallest safe changes, and detects purpose-violating agent actions.

## Access checked 2026-12-25
| Service | Status | Next action |
|---|---|---|
| GitHub | Connected as Umar-defender, All repositories | Umar confirms Actions tab is green |
| Google Docs | Connected (Umar's chosen account) | Project Book kept in sync |
| Google Drive | Connected, FYP folder created | Holds Project Book, ROADMAP.md, PROJECT_STATE.md |
| Google Sheets | Connected 2026-12-25 | Project Tracker (10 tabs) created in Drive FYP folder |

## Local tools
Pinned in step 0.5 (kubectl v1.31.0, kind v0.24.0, Terraform v1.9.8, Helm v3.16.2, OPA v0.68.0, gitleaks v8.21.2, Trivy v0.76.2; see `docs/TOOLS.md`). Containers cannot run in Muse's VM, so kind/LocalStack run on Umar's laptop or CI; the lab works from config files + simulator here.

## Roadmap
`docs/ROADMAP.md` written 2026-12-25 before building; gates G0–G5 toward v1.0.0 reproducible research prototype (not a certified product).

## Open tasks (only Umar can do these)
- [ ] Deploy live demo: share.streamlit.io → sign in with GitHub → deploy `app.py` (make repo public or grant Streamlit access); send Muse the live link
- [ ] Confirm GitHub Actions tab is green
- [ ] Answer: is there a university project guide / report format?
- [ ] Read `docs/REPORT.md` before submission
- [ ] Full-text paper reads before final citations

## Done
- [x] G0 setup, research and novelty (open unified AWS+K8s+agent-purpose graph, closed loop, task-preserving hardening)
- [x] G1 schema, lab (5 fake agents, chains A–F), collectors, graph (50 nodes / 61 edges), rule ranking
- [x] G2 attackers, generator, ML ranker (ties rules at precision@10 0.64 on unseen environments — reported honestly)
- [x] G3 hardening (greedy = exact = 3 removals, proven minimal)
- [x] G4 detector (recall 100%, false positives 10% → 0% after hardening)
- [x] Live-demo dashboard, `make reproduce`, CLI, exports, policy previews, report/slides/viva drafts, v0.9.0

## Decisions
- Follow Master Build Prompt v2 (December 2026): one small step at a time, stop at gates, simple English with analogy first.
- Safety laws: simulation/config checks in own lab only; secret metadata only, never values; approval before paid resources/deletions/force-push/real-account changes; no invented results or citations.
- Quality bar: industry-grade, open-source, reproducible research prototype — never described as a certified product.

## Links
- GitHub repo: https://github.com/Umar-defender/agent-identity-guard (private)
- Project Book: https://docs.google.com/document/d/1NYtZ8W6PMMKtqt3-uajO41ZzC_UqaEveZbb_yFs6Db4/edit (local mirror: `docs/PROJECT_BOOK.md`)
- Drive folder: https://drive.google.com/drive/folders/1u62VFs_ZuPz2bQCHc1hzqUcvANlxul0W
- Project Tracker: https://docs.google.com/spreadsheets/d/1zFmXClkjUwBjbT9Q8MAGNP2CZRSMnFcNDLmR99C9mBg/edit
