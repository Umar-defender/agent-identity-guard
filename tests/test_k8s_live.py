"""Step 2 real-tool tests: live Kubernetes collector on recorded kubectl JSON.

The payloads below are shaped exactly like `kubectl get -o json` output from
the lab cluster (k8s/lab.yaml). The collector must find the planted chains
from cluster data alone, and must never keep secret values.
"""

from typing import Any

from agent_identity_guard.graph import build_graph, find_paths
from agent_identity_guard.k8s_live import collect_kubernetes

PAYLOADS: dict[str, dict[str, Any]] = {
    "serviceaccounts": {"items": [
        {"metadata": {"name": "sales", "namespace": "agents",
                      "labels": {"agent-identity-guard/agent": "sales"}}},
        {"metadata": {"name": "report", "namespace": "agents",
                      "labels": {"agent-identity-guard/agent": "report"}}},
        {"metadata": {"name": "data", "namespace": "agents",
                      "labels": {"agent-identity-guard/agent": "data"},
                      "annotations": {
                          "eks.amazonaws.com/role-arn":
                              "arn:aws:iam::123456789012:role/data-reader"}}},
    ]},
    "clusterroles": {"items": [
        {"metadata": {"name": "legacy-admin"},
         "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
    ]},
    "roles": {"items": [
        {"metadata": {"name": "secret-reader", "namespace": "agents"},
         "rules": [{"apiGroups": [""], "resources": ["secrets"],
                    "verbs": ["get", "list"]}]},
    ]},
    "clusterrolebindings": {"items": [
        {"metadata": {"name": "sales-legacy-admin"},
         "roleRef": {"kind": "ClusterRole", "name": "legacy-admin"},
         "subjects": [{"kind": "ServiceAccount", "name": "sales",
                       "namespace": "agents"}]},
    ]},
    "rolebindings": {"items": [
        {"metadata": {"name": "report-secret-reader", "namespace": "agents"},
         "roleRef": {"kind": "Role", "name": "secret-reader"},
         "subjects": [{"kind": "ServiceAccount", "name": "report",
                       "namespace": "agents"}]},
    ]},
    "secrets": {"items": [
        {"metadata": {"name": "db-password", "namespace": "agents",
                      "labels": {"agent-identity-guard/critical": "true",
                                 "agent-identity-guard/unlocks": "prod-data"}},
         "type": "Opaque", "data": {"password": "RkFLRS1sYWI="}},
    ]},
    "pods": {"items": [
        {"metadata": {"name": "support-abc", "namespace": "agents",
                      "labels": {"agent-identity-guard/agent": "support"}},
         "spec": {"serviceAccountName": "default", "hostNetwork": True}},
    ]},
}


def test_live_collector_finds_planted_chains() -> None:
    graph = build_graph(collect_kubernetes(PAYLOADS))
    sales = find_paths(graph, "agent:sales", "resource:prod-data")
    report = find_paths(graph, "agent:report", "resource:prod-data")
    assert sales, "wildcard cluster role chain must be found"
    assert any("k8srole:legacy-admin" in p for p in sales)
    assert report, "secret-reader chain must be found"
    assert any("secret:agents/db-password" in p for p in report)


def test_live_collector_irsa_and_hostnetwork() -> None:
    data = collect_kubernetes(PAYLOADS)
    pairs = {(e.source, e.target) for e in data.edges}
    assert ("sa:agents/data", "role:data-reader") in pairs
    assert ("pod:agents/support-abc", "host:node-metadata") in pairs


def test_secret_values_never_enter_graph() -> None:
    import copy
    payloads = copy.deepcopy(PAYLOADS)
    data = collect_kubernetes(payloads)
    assert "data" not in payloads["secrets"]["items"][0]
    dumped = data.model_dump_json()
    assert "RkFLRS1sYWI=" not in dumped
