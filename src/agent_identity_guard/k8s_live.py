"""Live Kubernetes collector: walks the real building.

Analogy: instead of reading a paper map, this collector asks the building
itself. It runs `kubectl get ... -o json` against a real cluster (kind,
minikube, or any kubeconfig) and turns service accounts, roles, bindings,
pods and secret *metadata* into graph nodes and permission arrows.

Law: secret values are never read. We list secret names/types only and
strip any `data` field kubectl returns before it can enter the graph.
Read-only: this collector never changes the cluster.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

from agent_identity_guard.schema import Edge, EdgeType, GraphData, Node, NodeType

RESOURCES = ["serviceaccounts", "roles", "clusterroles", "rolebindings",
             "clusterrolebindings", "secrets", "pods"]


def kubectl_json(resource: str, namespace: str | None = None,
                 kubeconfig: str | None = None,
                 context: str | None = None) -> dict[str, Any]:
    """Run kubectl get <resource> -o json (read-only) and parse it."""
    cmd = ["kubectl", "get", resource, "-o", "json"]
    cmd += ["-n", namespace] if namespace else ["--all-namespaces"]
    if kubeconfig:
        cmd += ["--kubeconfig", kubeconfig]
    if context:
        cmd += ["--context", context]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60,
                         check=False)
    if out.returncode != 0:
        raise RuntimeError(f"kubectl get {resource} failed: {out.stderr.strip()}")
    parsed: dict[str, Any] = json.loads(out.stdout)
    return parsed


def _items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    items = payload.get("items", [])
    return [i for i in items if isinstance(i, dict)]


def _meta(item: dict[str, Any]) -> tuple[str, str, dict[str, str]]:
    meta = item.get("metadata", {})
    return (str(meta.get("namespace", "default")), str(meta.get("name", "")),
            dict(meta.get("labels", {}) or {}))


def _rules_allow(rules: list[dict[str, Any]], resource: str,
                 verbs: set[str]) -> bool:
    for rule in rules:
        resources = rule.get("resources", [])
        rule_verbs = set(rule.get("verbs", []))
        if ("*" in resources or resource in resources) and (
                "*" in rule_verbs or rule_verbs & verbs):
            return True
    return False


def _is_wildcard(rules: list[dict[str, Any]]) -> bool:
    return any("*" in r.get("resources", []) and "*" in r.get("verbs", [])
               for r in rules)


def collect_kubernetes(payloads: dict[str, dict[str, Any]]) -> GraphData:
    """Turn kubectl JSON payloads into the identity graph.

    Pure function of the payloads, so tests feed recorded cluster output
    and the live path feeds real kubectl output. Same brain either way.
    """
    nodes: dict[str, Node] = {}
    edges: list[Edge] = []

    def node(node_id: str, ntype: NodeType, name: str,
             criticality: float = 0.0) -> None:
        nodes.setdefault(node_id, Node(id=node_id, type=ntype, name=name,
                                       criticality=criticality))

    def edge(source: str, target: str, etype: EdgeType, evidence: str,
             probability: float = 0.9) -> None:
        edges.append(Edge(source=source, target=target, type=etype,
                          source_system="k8s-live-collector",
                          evidence=evidence, probability=probability))

    # Secrets: metadata only. Strip data before anything else.
    secret_ids: dict[tuple[str, str], str] = {}
    for item in _items(payloads.get("secrets", {})):
        item.pop("data", None)
        item.pop("stringData", None)
        ns, name, labels = _meta(item)
        sid = f"secret:{ns}/{name}"
        secret_ids[(ns, name)] = sid
        crit = 0.9 if labels.get("agent-identity-guard/critical") == "true" else 0.5
        node(sid, NodeType.SECRET_METADATA, name, crit)

    # Roles and what they can do.
    role_rules: dict[str, list[dict[str, Any]]] = {}
    for kind in ("roles", "clusterroles"):
        for item in _items(payloads.get(kind, {})):
            ns, name, _ = _meta(item)
            rid = f"k8srole:{ns}/{name}" if kind == "roles" else f"k8srole:{name}"
            rules = [r for r in item.get("rules", []) if isinstance(r, dict)]
            role_rules[rid] = rules
            node(rid, NodeType.K8S_ROLE, name, 0.8 if _is_wildcard(rules) else 0.3)
            if _rules_allow(rules, "secrets", {"get", "list", "watch"}):
                for (sns, _sname), sid in secret_ids.items():
                    if kind == "clusterroles" or sns == ns:
                        edge(rid, sid, EdgeType.CAN_READ_SECRET,
                             f"{kind[:-1]} {name} can read secrets")
            if _rules_allow(rules, "pods/exec", {"create", "get"}):
                node("host:cluster-pods", NodeType.HOST, "cluster pods", 0.7)
                edge(rid, "host:cluster-pods", EdgeType.CAN_EXEC,
                     f"{name} can exec into pods")

    # Service accounts + bindings (who holds which key ring).
    for item in _items(payloads.get("serviceaccounts", {})):
        ns, name, labels = _meta(item)
        said = f"sa:{ns}/{name}"
        node(said, NodeType.SERVICE_ACCOUNT, name)
        agent = labels.get("agent-identity-guard/agent")
        if agent:
            aid = f"agent:{agent}"
            node(aid, NodeType.AGENT, agent)
            edge(aid, said, EdgeType.RUNS_AS, f"agent {agent} runs as {said}")
        cloud_role = (item.get("metadata", {}).get("annotations", {}) or {}).get(
            "eks.amazonaws.com/role-arn")
        if cloud_role:
            rid = f"role:{str(cloud_role).rsplit('/', 1)[-1]}"
            node(rid, NodeType.CLOUD_PRINCIPAL, rid, 0.7)
            edge(said, rid, EdgeType.SA_TO_CLOUD_ROLE,
                 "IRSA annotation eks.amazonaws.com/role-arn")

    for kind in ("rolebindings", "clusterrolebindings"):
        for item in _items(payloads.get(kind, {})):
            ns, name, _ = _meta(item)
            ref = item.get("roleRef", {})
            ref_kind, ref_name = ref.get("kind", ""), ref.get("name", "")
            rid = (f"k8srole:{ns}/{ref_name}" if ref_kind == "Role"
                   else f"k8srole:{ref_name}")
            node(rid, NodeType.K8S_ROLE, ref_name)
            for subject in item.get("subjects", []) or []:
                if subject.get("kind") == "ServiceAccount":
                    sns = subject.get("namespace", ns)
                    said = f"sa:{sns}/{subject.get('name', '')}"
                    node(said, NodeType.SERVICE_ACCOUNT, subject.get("name", ""))
                    edge(said, rid, EdgeType.BOUND_TO,
                         f"{kind[:-1]} {name} binds {said} to {rid}")

    # Pods: which identity they run with; hostNetwork reaches node metadata.
    for item in _items(payloads.get("pods", {})):
        ns, name, labels = _meta(item)
        pid = f"pod:{ns}/{name}"
        node(pid, NodeType.POD, name)
        spec = item.get("spec", {})
        sa_name = spec.get("serviceAccountName", "default")
        said = f"sa:{ns}/{sa_name}"
        node(said, NodeType.SERVICE_ACCOUNT, sa_name)
        edge(pid, said, EdgeType.RUNS_AS, f"pod {name} uses {said}")
        agent = labels.get("agent-identity-guard/agent")
        if agent:
            aid = f"agent:{agent}"
            node(aid, NodeType.AGENT, agent)
            edge(aid, pid, EdgeType.RUNS_AS, f"agent {agent} pod {name}")
        if spec.get("hostNetwork"):
            node("host:node-metadata", NodeType.HOST, "node metadata", 0.9)
            edge(pid, "host:node-metadata", EdgeType.CAN_REACH_NETWORK,
                 "hostNetwork pod can reach cloud metadata service")

    # Critical secrets unlock the protected resource (lab convention label).
    node("resource:prod-data", NodeType.RESOURCE, "prod-data", 1.0)
    for item in _items(payloads.get("secrets", {})):
        ns, name, labels = _meta(item)
        unlocks = labels.get("agent-identity-guard/unlocks")
        if unlocks:
            sid = secret_ids[(ns, name)]
            edge(sid, f"resource:{unlocks}", EdgeType.HOLDS_CREDENTIAL,
                 f"secret {name} holds credential for {unlocks}", 0.95)

    return GraphData(nodes=list(nodes.values()), edges=edges)


def collect_live(namespace: str | None = None, kubeconfig: str | None = None,
                 context: str | None = None) -> GraphData:
    """Collect from a real cluster via kubectl (read-only)."""
    payloads = {r: kubectl_json(r, namespace, kubeconfig, context)
                for r in RESOURCES}
    return collect_kubernetes(payloads)
