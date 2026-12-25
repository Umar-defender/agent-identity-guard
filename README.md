# Agent Identity-Chain System

A research prototype that protects cloud and Kubernetes environments in which AI
agents operate. It combines cloud permissions, Kubernetes roles and service accounts,
secret metadata and each agent's tools into one identity graph, ranks dangerous paths,
simulates attackers, hardens permissions with the smallest safe changes, detects
purpose-violating agent actions, and re-tests the result.

Flow: **Map → Rank → Attack → Harden → Enforce → Re-test**

> Status: G0 setup and research. This is a reproducible research prototype, not a
> certified product. Attacks are simulations in our own lab. Secret metadata only,
> never secret values.

## Quick start

Coming in G1. See [docs/ROADMAP.md](docs/ROADMAP.md) for the full step-by-step plan
and [PROJECT_STATE.md](PROJECT_STATE.md) for current status.

## Live demo

Planned: a public Streamlit dashboard on a free platform, using fake lab data only,
so anyone with the link can explore the graph and run simulated attackers safely.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
