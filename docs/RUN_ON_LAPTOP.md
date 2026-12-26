# Run Agent Identity Guard on your laptop (easy steps)

You need: Python 3.11+, Git. For the live cluster part also Docker Desktop.

## Part 1 — tool + lab scan (5 minutes, no Docker)
1. Open terminal (Windows: PowerShell; Linux/Mac: Terminal).
2. `git clone https://github.com/Umar-defender/agent-identity-guard.git`
3. `cd agent-identity-guard`
4. `python -m venv .venv`
5. Activate: Windows `.venv\Scripts\activate` · Linux/Mac `source .venv/bin/activate`
6. `pip install -e ".[aws]"`
7. `agent-identity-guard scan`
   You should see ranked dangerous paths and `scan-output/` with
   findings.json, findings.sarif, map.html. Open map.html in your browser.
8. `agent-identity-guard harden-apply`  (dry-run fix plan, changes nothing)
9. `agent-identity-guard guard --audit-log lab/audit/sample-events.jsonl`

## Part 2 — live Kubernetes cluster (kind, free)
1. Install Docker Desktop and start it. Wait until it says running.
2. Install kind: https://kind.sigs.k8s.io/docs/user/quick-start/#installation
3. Install kubectl: https://kubernetes.io/docs/tasks/tools/
4. `kind create cluster --name agent-guard-lab`
5. `kubectl apply -f k8s/lab.yaml`
6. `agent-identity-guard scan-k8s --namespace agents`
   This reads the REAL cluster and should find sales -> legacy-admin ->
   db-password -> prod-data.
7. `agent-identity-guard scan --k8s`
8. Cleanup when done: `kind delete cluster --name agent-guard-lab`

## Part 3 — live AWS (LocalStack, free fake AWS)
1. `docker run -d -p 4566:4566 localstack/localstack`
2. `agent-identity-guard scan-aws --endpoint-url http://localhost:4566`

## If stuck
Send a screenshot of the error. Do not paste passwords or keys anywhere.
