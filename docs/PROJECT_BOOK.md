# Project Book — Agent Identity-Chain System

> Local fallback for the Google Doc "Project Book". Import into Google Docs once connected.
> One chapter per phase. Each step records: what we built, the concept with an analogy,
> how it works inside with a small example, why this design, how to run it,
> what broke and how we fixed it, and the commit link.

## G0 — Setup and research (weeks 1–2)

### Step 0.1 — Check tools and access (2026-12-25)

**What we built:** Nothing yet — this was a check, not code. We verified access to
GitHub, Google Docs and Google Sheets, and listed local tool versions.
Result: none of the three accounts is connected yet, so we created this local
fallback (Markdown + CSV) so work is not blocked.

**Concept, with an analogy:** Think of the project as a building with doors and keys.
Before drawing the map of who holds which key, we first check we can open our own
workshop: the repository (where code lives), the Project Book (where we explain),
and the Project Tracker (where we plan). No workshop keys, no building.

**How it works inside:** Each connector has a status check. GitHub, Docs and Sheets
all returned `not_connected`. Locally, git, Python, Make and Node are present;
Docker, kubectl, kind, Terraform, Helm, OPA, Cilium, Trivy and gitleaks are not
installed yet (step 0.5).

**Why this design:** The brief's laws say never claim access or results we have not
verified. Checking first avoids building on a connection that does not exist.

**How to run it:** Re-run the three status checks after connecting the accounts.

**What broke / fix:** Nothing broke; the missing connections are the blocker.
Fix: Umar connects the three accounts, then we create the private repo
`agent-identity-guard`, the Project Book doc and the Project Tracker sheet.

**Commit:** _pending GitHub connection_
