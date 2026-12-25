# Project State — Agent Identity-Chain System

- **Repository name (planned):** `agent-identity-guard` (private)
- **Current phase:** G0 — Setup and research (weeks 1–2)
- **Last step:** Step 0.5 — Tools installed and pinned (2026-12-25); containers cannot run in this VM (tested); ci.yml and step 0.3 tracker sheet still pending Umar/Sheets
- **Status:** Google Docs reconnected on Umar's chosen account and Project Book recreated there; GitHub connected as Umar-defender (private repo created by Umar, first skeleton commit pushed and verified); roadmap written before building; Google Drive connected (same account as Docs), FYP folder created; Google Sheets still pending. No feature code written. No feature code written.

- **Deadline:** 2 to 3 months from 2026-12-25 (12-week compressed plan, core by week 10)
- **Live demo:** public link on a free platform (Streamlit Community Cloud plan, fake lab data only)

## Mission in one line
Map → Rank → Attack → Harden → Enforce → Re-test: a research prototype that graphs cloud, Kubernetes and AI-agent identities/permissions, ranks dangerous paths, simulates attackers, hardens with the smallest safe changes, and detects purpose-violating agent actions.

## Access checked 2026-12-25
| Service | Status | Next action |
|---|---|---|
| GitHub | Connected as Umar-defender | Private repo created; push and verify first commit |
| Google Docs | Connected (new account) 2026-12-25 | Project Book recreated with G0 / Step 0.1 chapter |
| Google Sheets | Not connected | User connects; then create "Project Tracker" |

Local fallback until then: `docs/PROJECT_BOOK.md` and `docs/tracker/*.csv`
(import each CSV as a tab in Google Sheets; import the Markdown into Google Docs).

## Local tools checked 2026-12-25
- Present: git 2.43.0, Python 3.12.3, pip 24.0, GNU Make 4.3, Node v24.22.1
- Not installed yet: Docker, kubectl, kind, Terraform, Helm, OPA, Cilium, Trivy, gitleaks
  (install/pin in step 0.5; do not assume Docker/kind can run in this VM until tested)

## Roadmap
- `docs/ROADMAP.md` written 2026-12-25 before building; summary added to Project Book. Custom project skill saved at `~/workspace/custom-skills/agent_identity_guard/` (no ready-made domain skill found; not downloading untrusted skills).

## Open tasks
- [ ] User selects GitHub repositories and connects Google Sheets (Google Docs connected 2026-12-25)
- [ ] Ask for / receive project guide (if any)
- [x] 0.2 Private repo `agent-identity-guard` created by Umar (GitHub App cannot create repos); skeleton pushed as first commit
- [ ] 0.3 Project Book (Doc) created; create Project Tracker (Sheet) and record link here
- [ ] Save full master prompt as `docs/MASTER_PROMPT.md`
- [ ] 0.4 CI, pre-commit, secret scanning
- [ ] 0.5 Install and pin tools
- [ ] 0.6 Literature review (verify every identifier; record abstract vs full read)
- [ ] 0.7 Gap table, research questions, novelty statement — needs Umar's approval

## Decisions
- Follow Master Build Prompt v2 (December 2026): one small step at a time, stop at gates, simple English with analogy first.
- Safety laws: simulation/config checks in own lab only; secret metadata only, never values; approval before paid resources/deletions/force-push/real-account changes; no invented results or citations.
- Quality bar: industry-grade, open-source, reproducible research prototype — never described as a certified product.

## Links
- GitHub repo: https://github.com/Umar-defender/agent-identity-guard (private)
- Project Book: https://docs.google.com/document/d/1NYtZ8W6PMMKtqt3-uajO41ZzC_UqaEveZbb_yFs6Db4/edit (local mirror: `docs/PROJECT_BOOK.md`; earlier copy in previous account is superseded)
- Drive folder: https://drive.google.com/drive/folders/1u62VFs_ZuPz2bQCHc1hzqUcvANlxul0W (contains Project Book, ROADMAP.md, PROJECT_STATE.md)
- Project Tracker: _pending connection_ (local: `docs/tracker/`)
