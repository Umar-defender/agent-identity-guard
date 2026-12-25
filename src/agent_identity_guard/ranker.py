"""ML path ranker versus the rule score, judged on unseen environments.

Features include interactions the rule score cannot see (for example,
sensitive edges multiplied by target criticality, and the weakest door on
the path), so the model is not merely relearning the rules.
"""

from __future__ import annotations

import math

import networkx as nx
from sklearn.ensemble import RandomForestClassifier  # type: ignore[import-untyped]

from agent_identity_guard.generator import generate_environment
from agent_identity_guard.graph import SENSITIVE_EDGES, build_graph, find_paths, rule_score
from agent_identity_guard.schema import EdgeType, NodeType

FEATURE_NAMES = [
    "path_length", "target_criticality", "min_probability", "mean_probability",
    "prob_product", "sensitive_count", "sensitive_x_criticality",
    "weakest_x_criticality", "secret_edges", "credential_edges",
    "role_edges", "cross_system_edges",
]


def path_features(graph: nx.DiGraph[str], path: list[str]) -> list[float]:
    probs, sensitive, secret, credential, role, systems = [], 0, 0, 0, 0, set()
    for a, b in zip(path, path[1:], strict=False):
        data = graph[a][b]
        probs.append(float(data.get("probability", 1.0)))
        edge_type = EdgeType(data["type"])
        systems.add(data.get("source_system", ""))
        if edge_type in SENSITIVE_EDGES:
            sensitive += 1
        if edge_type is EdgeType.CAN_READ_SECRET:
            secret += 1
        if edge_type is EdgeType.HOLDS_CREDENTIAL:
            credential += 1
        if edge_type in (EdgeType.CAN_ASSUME, EdgeType.SA_TO_CLOUD_ROLE,
                         EdgeType.AUTHENTICATES_AS):
            role += 1
    criticality = float(graph.nodes[path[-1]].get("criticality", 0.0))
    return [
        float(len(path)), criticality, min(probs), sum(probs) / len(probs),
        math.prod(probs), float(sensitive), sensitive * criticality,
        min(probs) * criticality, float(secret), float(credential),
        float(role), float(len(systems)),
    ]


def is_dangerous(graph: nx.DiGraph[str], path: list[str]) -> bool:
    """Ground-truth label: reaches critical data through a sensitive door."""
    criticality = float(graph.nodes[path[-1]].get("criticality", 0.0))
    sensitive = any(EdgeType(graph[a][b]["type"]) in SENSITIVE_EDGES
                    for a, b in zip(path, path[1:], strict=False))
    return criticality >= 0.8 and sensitive


def _paths_and_labels(graph: nx.DiGraph[str]) -> list[tuple[list[str], bool]]:
    agents = [n for n, d in graph.nodes(data=True) if d["type"] == NodeType.AGENT.value]
    resources = [n for n, d in graph.nodes(data=True) if d["type"] == NodeType.RESOURCE.value]
    return [(path, is_dangerous(graph, path))
            for agent in agents for resource in resources
            for path in find_paths(graph, agent, resource)]


def precision_at_k(ranked_labels: list[bool], k: int) -> float:
    top = ranked_labels[:k]
    return sum(top) / len(top) if top else 0.0


def evaluate_rankers(train_envs: int = 40, test_envs: int = 20,
                     k: int = 10, seed_offset: int = 0) -> dict[str, float]:
    """Train on some environments, judge rule vs ML precision@k on unseen ones."""
    x_train: list[list[float]] = []
    y_train: list[int] = []
    for seed in range(seed_offset, seed_offset + train_envs):
        graph = build_graph(generate_environment(seed))
        for path, label in _paths_and_labels(graph):
            x_train.append(path_features(graph, path))
            y_train.append(int(label))
    model = RandomForestClassifier(n_estimators=200, random_state=0)
    model.fit(x_train, y_train)

    rule_scores, ml_scores = [], []
    for seed in range(seed_offset + 1000, seed_offset + 1000 + test_envs):
        graph = build_graph(generate_environment(seed))
        labelled = _paths_and_labels(graph)
        rule_ranked = sorted(labelled, key=lambda item: rule_score(graph, item[0]),
                             reverse=True)
        features = [path_features(graph, path) for path, _ in labelled]
        probabilities = model.predict_proba(features)[:, 1]
        ml_ranked = [item for _, item in sorted(
            zip(probabilities, labelled, strict=False),
            key=lambda pair: pair[0], reverse=True)]
        rule_scores.append(precision_at_k([label for _, label in rule_ranked], k))
        ml_scores.append(precision_at_k([label for _, label in ml_ranked], k))
    return {
        "rule_precision_at_k": sum(rule_scores) / len(rule_scores),
        "ml_precision_at_k": sum(ml_scores) / len(ml_scores),
        "k": float(k),
        "train_envs": float(train_envs),
        "test_envs": float(test_envs),
    }
