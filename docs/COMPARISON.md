# Comparison with existing tools (step 1.8, honest version)

We did not run commercial tools on the lab (no licences); this is a capability
comparison from vendor/docs pages read in step 0.6, not a benchmark.

| Capability | BloodHound (+Entra Agents) | KubeHound | PMapper | Cartography | This project |
|---|---|---|---|---|---|
| Identity graph | Yes, AD/Entra (+agents, commercial) | Kubernetes attack paths | AWS IAM | Asset graph | AWS + K8s + agent tools in one graph |
| Agent purpose manifest | No | No | No | No | Yes |
| Simulated attacker ladder | No | No | No | No | Yes (random to adaptive) |
| Smallest task-preserving hardening | No | No | No | No | Yes (G3) |
| Purpose-aware runtime detector | No | No | No | No | Yes (G4) |
| Open and reproducible | CE yes, agents extension commercial | Yes | Yes (AGPL) | Yes | Yes |

Honest claim: agent identity graphs already exist commercially. Our contribution
is the open unified graph plus the closed Map-Rank-Attack-Harden-Enforce-Re-test
loop with purpose manifests, measured on both attack and task success.
