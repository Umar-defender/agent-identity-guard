"""Collectors: read configuration, output schema-validated nodes and edges.

Analogy: three surveyors walk the building — one checks cloud doors, one
Kubernetes doors, one agent tools — and all draw on the same floor plan.
Metadata only; secret values never enter the graph.
"""

from pathlib import Path
from typing import Any

import yaml

from agent_identity_guard.schema import Edge, EdgeType, GraphData, Node, NodeType


class _Builder:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []

    def node(
        self,
        node_id: str,
        node_type: NodeType,
        name: str,
        criticality: float = 0.0,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = Node(
                id=node_id,
                type=node_type,
                name=name,
                criticality=criticality,
                attributes=attributes or {},
            )

    def edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType,
        system: str,
        probability: float = 1.0,
        evidence: str = "",
    ) -> None:
        self.edges.append(
            Edge(
                source=source,
                target=target,
                type=edge_type,
                source_system=system,
                probability=probability,
                evidence=evidence,
            )
        )


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text())
    return data


def collect_aws(config: dict[str, Any], b: _Builder) -> None:
    for role in config.get("roles", []):
        rid = f"role:{role['name']}"
        b.node(rid, NodeType.CLOUD_PRINCIPAL, role["name"],
               attributes={"policies": role.get("policies", [])})
        for principal in role.get("trust", {}).get("principals", []):
            if principal == "*":
                b.node("principal:anyone", NodeType.CLOUD_PRINCIPAL, "anyone (wildcard trust)")
                b.edge("principal:anyone", rid, EdgeType.CAN_ASSUME, "aws-collector",
                       evidence="trust principals contains *")
    for secret in config.get("secrets_metadata", []):
        sid = f"secret:{secret['name']}"
        b.node(sid, NodeType.SECRET_METADATA, secret["name"],
               attributes={"owner": secret.get("owner"), "age_days": secret.get("age_days")})
        target = secret.get("authenticates_as")
        if target:
            b.edge(sid, target, EdgeType.AUTHENTICATES_AS, "aws-collector",
                   evidence="secret metadata authenticates_as")
    for resource in config.get("resources", []):
        b.node(f"resource:{resource['name']}", NodeType.RESOURCE, resource["name"],
               criticality=float(resource.get("criticality", 0.0)))
    for access in config.get("role_access", []):
        b.edge(f"role:{access['role']}", f"resource:{access['resource']}",
               EdgeType.CAN_ACCESS, "aws-collector",
               evidence=f"actions {access.get('actions')}")


def collect_kubernetes(config: dict[str, Any], b: _Builder) -> None:
    for sa in config.get("service_accounts", []):
        b.node(f"sa:{sa['name']}", NodeType.SERVICE_ACCOUNT, sa["name"])
        if sa.get("cloud_role"):
            b.edge(f"sa:{sa['name']}", f"role:{sa['cloud_role']}",
                   EdgeType.SA_TO_CLOUD_ROLE, "k8s-collector",
                   evidence="service account cloud role annotation")
    wildcard_roles: list[str] = []
    for role in config.get("roles", []):
        rid = f"k8srole:{role['name']}"
        b.node(rid, NodeType.K8S_ROLE, role["name"], attributes={"rules": role.get("rules", [])})
        for rule in role.get("rules", []):
            if "*" in rule.get("verbs", []) and "*" in rule.get("resources", []):
                wildcard_roles.append(rid)
    for binding in config.get("role_bindings", []):
        b.edge(binding["subject"], f"k8srole:{binding['role']}",
               EdgeType.BOUND_TO, "k8s-collector", evidence="role binding")
    for pod in config.get("pods", []):
        pid = f"pod:{pod['name']}"
        b.node(pid, NodeType.POD, pod["name"])
        b.edge(pid, f"sa:{pod['service_account']}", EdgeType.RUNS_AS, "k8s-collector")
        if pod.get("agent"):
            b.edge(pod["agent"], f"sa:{pod['service_account']}", EdgeType.RUNS_AS,
                   "k8s-collector", evidence="agent pod service account")
            b.edge(pod["agent"], pid, EdgeType.RUNS_AS, "k8s-collector",
                   evidence="agent runs in pod")
    for secret in config.get("secrets_metadata", []):
        sid = f"secret:{secret['name']}"
        b.node(sid, NodeType.SECRET_METADATA, secret["name"])
        for reader in secret.get("readable_by", []):
            b.edge(reader, sid, EdgeType.CAN_READ_SECRET, "k8s-collector",
                   evidence="secret readable_by")
        for rid in wildcard_roles:
            b.edge(rid, sid, EdgeType.CAN_READ_SECRET, "k8s-collector",
                   evidence="wildcard role can read all secrets")
    for host in config.get("hosts", []):
        hid = f"host:{host['name']}"
        b.node(hid, NodeType.HOST, host["name"], attributes={"address": host.get("address")})
        if host.get("holds_role"):
            b.edge(hid, f"role:{host['holds_role']}", EdgeType.AUTHENTICATES_AS,
                   "k8s-collector", evidence="metadata service holds node role")
    for link in config.get("network", []):
        b.edge(link["from"], link["to"], EdgeType.CAN_REACH_NETWORK, "k8s-collector",
               evidence=f"network reachable port {link.get('port')}")


def collect_agents(config: dict[str, Any], b: _Builder) -> None:
    for agent in config.get("agents", []):
        b.node(agent["id"], NodeType.AGENT, agent["id"].removeprefix("agent:"))
        for tool in agent.get("tools", []):
            b.edge(agent["id"], f"tool:{tool}", EdgeType.CAN_USE_TOOL, "agent-collector")
    for tool in config.get("tools", []):
        tid = f"tool:{tool['name']}"
        b.node(tid, NodeType.TOOL, tool["name"])
        for access in tool.get("accesses", []):
            b.edge(tid, access["resource"], EdgeType.CAN_ACCESS, "agent-collector",
                   evidence=f"tool action {access.get('action')}")
        stored = tool.get("stored_credential_metadata")
        if stored:
            sid = f"secret:{stored['name']}"
            b.node(sid, NodeType.SECRET_METADATA, stored["name"],
                   attributes={"age_days": stored.get("age_days")})
            b.edge(tid, sid, EdgeType.HOLDS_CREDENTIAL, "agent-collector",
                   evidence="tool stores long-lived credential (metadata only)")
            if stored.get("authenticates_as"):
                b.edge(sid, stored["authenticates_as"], EdgeType.AUTHENTICATES_AS,
                       "agent-collector", evidence="stored credential authenticates_as")


def collect_all(config_dir: Path) -> GraphData:
    """Run all three collectors over a lab config directory and merge."""
    builder = _Builder()
    collect_aws(_load(config_dir / "aws.yaml"), builder)
    collect_kubernetes(_load(config_dir / "kubernetes.yaml"), builder)
    collect_agents(_load(config_dir / "agents.yaml"), builder)
    # Any edge endpoint not yet created becomes a placeholder resource node,
    # so validation catches typos in tests rather than silently dropping edges.
    known = set(builder.nodes)
    for edge in builder.edges:
        for endpoint in (edge.source, edge.target):
            if endpoint not in known:
                builder.node(endpoint, NodeType.RESOURCE, endpoint)
                known.add(endpoint)
    return GraphData(nodes=list(builder.nodes.values()), edges=builder.edges)
