"""Identity graph: paths through the building, and rule-based danger scores."""

from __future__ import annotations

import networkx as nx

from agent_identity_guard.schema import EdgeType, GraphData, NodeType

SENSITIVE_EDGES = {
    EdgeType.CAN_READ_SECRET: 2.0,
    EdgeType.HOLDS_CREDENTIAL: 2.0,
    EdgeType.AUTHENTICATES_AS: 1.8,
    EdgeType.CAN_ASSUME: 1.8,
    EdgeType.CAN_ESCALATE: 2.0,
    EdgeType.CAN_EXEC: 1.8,
    EdgeType.SA_TO_CLOUD_ROLE: 1.5,
    EdgeType.BOUND_TO: 1.3,
    EdgeType.CAN_REACH_NETWORK: 1.3,
}


def build_graph(data: GraphData) -> nx.DiGraph[str]:
    graph: nx.DiGraph[str] = nx.DiGraph()
    for node in data.nodes:
        graph.add_node(node.id, type=node.type.value, name=node.name,
                       criticality=node.criticality)
    for edge in data.edges:
        graph.add_edge(edge.source, edge.target, type=edge.type.value,
                       probability=edge.probability, source_system=edge.source_system,
                       evidence=edge.evidence)
    return graph


def find_paths(graph: nx.DiGraph[str], source: str, target: str,
               max_length: int = 7) -> list[list[str]]:
    if source not in graph or target not in graph:
        return []
    return [list(p) for p in nx.all_simple_paths(graph, source, target, cutoff=max_length)]


def path_exists(graph: nx.DiGraph[str], path: list[str]) -> bool:
    return all(graph.has_edge(a, b) for a, b in zip(path, path[1:], strict=False))


def rule_score(graph: nx.DiGraph[str], path: list[str]) -> float:
    """Explainable danger score for one path.

    Score grows with target criticality, edge success probability and sensitive
    edge types (reading secrets, holding credentials, assuming roles); it
    shrinks with path length, because longer chains are harder to walk.
    """
    if len(path) < 2:
        return 0.0
    criticality = float(graph.nodes[path[-1]].get("criticality", 0.0)) or 0.1
    score = criticality
    for a, b in zip(path, path[1:], strict=False):
        data = graph[a][b]
        score *= float(data.get("probability", 1.0))
        score *= SENSITIVE_EDGES.get(EdgeType(data["type"]), 1.0)
    return score / len(path)


def rank_agent_paths(graph: nx.DiGraph[str], top_k: int = 20) -> list[tuple[float, list[str]]]:
    """Rank every agent-to-resource path by rule score, most dangerous first."""
    agents = [n for n, d in graph.nodes(data=True) if d["type"] == NodeType.AGENT.value]
    resources = [n for n, d in graph.nodes(data=True) if d["type"] == NodeType.RESOURCE.value]
    ranked: list[tuple[float, list[str]]] = []
    for agent in agents:
        for resource in resources:
            for path in find_paths(graph, agent, resource):
                ranked.append((rule_score(graph, path), path))
    ranked.sort(key=lambda item: item[0], reverse=True)
    return ranked[:top_k]
