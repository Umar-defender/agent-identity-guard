# Agent Identity-Chain System

A research prototype that protects cloud and Kubernetes environments in which AI
agents operate. It combines cloud permissions, Kubernetes roles and service accounts,
secret metadata and each agent's tools into one identity graph, ranks dangerous paths,
simulates attackers, hardens permissions with the smallest safe changes, detects
purpose-violating agent actions, and re-tests the result.

Flow: **Map → Rank → Attack → Harden → Enforce → Re-test**

 > Status: G0-G5 core built (map, rank, attack, harden, enforce, re-test). This is a reproducible research prototype, not a
> certified product. Attacks are simulations in our own lab. Secret metadata only,
> never secret values.

## Quick start

```bash
pip install -r requirements-dev.txt
make check       # ruff, mypy strict, pytest (27 tests)
make reproduce   # regenerate experiments/results.json
streamlit run app.py   # live demo dashboard, fake lab data only
```

Headline lab result: 3 permission removals (proven minimal by exact search)
take dangerous paths 17 -> 0 and cheapest-attacker success 100% -> 0%, while
agent task success stays 100%. See [docs/ROADMAP.md](docs/ROADMAP.md) and
[PROJECT_STATE.md](PROJECT_STATE.md).

## Live demo

Streamlit dashboard in `app.py`, fake lab data only. Deploy free on Streamlit
Community Cloud following [docs/DEPLOY.md](docs/DEPLOY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
