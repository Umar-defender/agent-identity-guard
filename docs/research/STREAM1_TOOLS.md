# Stream 1 — identity-graph tools (verified 2026-12-25)

Key finding: mapping AI agents into an identity graph already exists in 2026
(BloodHound Enterprise Entra Agents, Zscaler AI Access Graph, Agent-Hound).
Novelty must be narrower than "first agent identity graph".

- BloodHound CE + OpenGraph (Apache-2.0): AD/Entra attack-path graph, custom JSON
  ingestion, pathfinding only, no simulation/hardening/detection.
  https://bloodhound.specterops.io/analyze-data/explore/search
- BloodHound Enterprise Entra Agents (commercial, 2026): Entra Agent ID, Copilot
  Studio, MCP, agent-to-Azure paths; guidance only.
  https://www.specterops.io/blog/introducing-attack-path-management-for-entra-agents-in-bloodhound-enterprise
- AWSHound (2026): AWS effective permissions to OpenGraph, read-only collector,
  licence not verified. https://specterops.io/blog/2026/08/19/awshound-opensource-aws-opengraph-collector/
- KubeHound (Datadog, Apache-2.0): Kubernetes RBAC attack paths, point-in-time.
  https://github.com/DataDog/KubeHound
- Bloodhound-Kube (2026): K8s objects/RBAC/secrets to OpenGraph, licence not verified.
  https://www.ibm.com/think/x-force/bloodhound-kube
- PMapper (NCC, AGPL-3.0): AWS IAM pivot graph, authorization simulation, no hardening.
  https://pypi.org/project/principalmapper/
- Cartography (CNCF, Apache-2.0): 30+ platforms to Neo4j incl AWS/K8s, no agent purpose.
  https://github.com/cartography-cncf/cartography/tree/0.116.1
- Cloudsplaining (BSD-3): IAM least-privilege report, no graph. https://github.com/salesforce/cloudsplaining
- AWS IAM Access Analyzer: reasoning findings + policy generation, human applies.
  https://aws.amazon.com/iam/access-analyzer/features
- Agent-Hound / LLMHound / AIHound (community 2026): coding-agent and LLM/MCP paths to
  OpenGraph, static, licences not verified. https://bloodhound.specterops.io/opengraph/library
- Zscaler AI Access Graph (commercial, GA Sep 2026): live agent-to-data graph,
  vendor-claimed remediation with human approval. https://www.zscaler.com/products-and-solutions/ai-access-graph

Gap: each tool covers one estate; none runs a simulated attacker ladder, none finds
the smallest task-preserving hardening set with re-test, none has a purpose-aware
runtime detector judging actions against declared job + graph unlock.
