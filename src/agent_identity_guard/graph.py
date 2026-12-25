"""Identity graph: paths through the building, and rule-based danger scores."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from agent_identity_guard.schema import EdgeType, GraphData, NodeType


class _NodeView:
    """graph.nodes(data=True) and graph.nodes[node] like the small subset we used."""

    def __init__(self, data: dict[str, dict[str, Any]]) -> None:
        self._data = data

    def __call__(self, data: bool = False) -> list[Any]:
        if data:
            return list(self._data.items())
        return list(self._data)

    def __getitem__(self, node: str) -> dict[str, Any]:
        return self._data[node]


class DiGraph:
    """Tiny directed graph (adjacency dict). No external dependency, so the
    live demo installs anywhere. Only the operations this project needs."""

    def __init__(self) -> None:
        self._nodes: dict[str, dict[str, Any]] = {}
        self._adj: dict[str, dict[str, dict[str, Any]]] = {}

    @property
    def nodes(self) -> _NodeView:
        return _NodeView(self._nodes)

    def __contains__(self, node: str) -> bool:
        return node in self._nodes

    def __getitem__(self, node: str) -> dict[str, dict[str, Any]]:
        return self._adj[node]

    def add_node(self, node: str, **attrs: Any) -> None:
        self._nodes.setdefault(node, {}).update(attrs)
        self._adj.setdefault(node, {})

    def add_nodes_from(self, nodes: Iterable[tuple[str, dict[str, Any]]]) -> None:
        for node, attrs in nodes:
            self.add_node(node, **attrs)

    def add_edge(self, source: str, target: str, **attrs: Any) -> None:
        self.add_node(source)
        self.add_node(target)
        self._adj[source][target] = dict(attrs)

    def has_edge(self, source: str, target: str) -> bool:
        return target in self._adj.get(source, {})

    def successors(self, node: str) -> Iterator[str]:
        return iter(list(self._adj.get(node, {})))

    def edges(self, data: bool = False) -> list[Any]:
        out: list[Any] = []
        for source, targets in self._adj.items():
            for target, attrs in targets.items():
                out.append((source, target, attrs) if data else (source, target))
        return out

    def remove_edges_from(self, edges: Iterable[tuple[str, str]]) -> None:
        for source, target in edges:
            self._adj.get(source, {}).pop(target, None)

    def copy(self) -> DiGraph:
        clone = DiGraph()
        for node, attrs in self._nodes.items():
            clone.add_node(node, **attrs)
        for source, target, attrs in self.edges(data=True):
            clone.add_edge(source, target, **attrs)
        return clone

    def number_of_nodes(self) -> int:
        return len(self._nodes)

    def number_of_edges(self) -> int:
        return sum(len(t) for t in self._adj.values())


def all_simple_paths(graph: DiGraph, source: str, target: str,
                     cutoff: int = 7) -> Iterator[list[str]]:
    """Depth-first search for simple paths (no repeated nodes), length <= cutoff edges."""
    stack: list[tuple[str, list[str]]] = [(source, [source])]
    while stack:
        node, path = stack.pop()
        if node == target and len(path) > 1:
            yield path
            continue
        if len(path) - 1 >= cutoff:
            continue
        for nxt in graph.successors(node):
            if nxt not in path:
                stack.append((nxt, path + [nxt]))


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


def build_graph(data: GraphData) -> DiGraph:
    graph: DiGraph = DiGraph()
    for node in data.nodes:
        graph.add_node(node.id, type=node.type.value, name=node.name,
                       criticality=node.criticality)
    for edge in data.edges:
        graph.add_edge(edge.source, edge.target, type=edge.type.value,
                       probability=edge.probability, source_system=edge.source_system,
                       evidence=edge.evidence)
    return graph


def find_paths(graph: DiGraph, source: str, target: str,
               max_length: int = 7) -> list[list[str]]:
    if source not in graph or target not in graph:
        return []
    return [list(p) for p in all_simple_paths(graph, source, target, cutoff=max_length)]


def path_exists(graph: DiGraph, path: list[str]) -> bool:
    return all(graph.has_edge(a, b) for a, b in zip(path, path[1:], strict=False))


def rule_score(graph: DiGraph, path: list[str]) -> float:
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


def rank_agent_paths(graph: DiGraph, top_k: int = 20) -> list[tuple[float, list[str]]]:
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


class NoPathError(Exception):
    """Raised when no path exists between two nodes."""


def shortest_path(graph: DiGraph, source: str, target: str,
                  weight: Any = None) -> list[str]:
    """Dijkstra. weight(a, b, edge_attrs) -> cost; default cost 1 per edge."""
    import heapq

    if source not in graph or target not in graph:
        raise NoPathError(f"{source} -> {target}")
    dist: dict[str, float] = {source: 0.0}
    prev: dict[str, str] = {}
    heap: list[tuple[float, str]] = [(0.0, source)]
    while heap:
        d, node = heapq.heappop(heap)
        if node == target:
            path = [node]
            while path[-1] != source:
                path.append(prev[path[-1]])
            return list(reversed(path))
        if d > dist.get(node, float("inf")):
            continue
        for nxt, attrs in graph[node].items():
            step = float(weight(node, nxt, attrs)) if weight else 1.0
            nd = d + step
            if nd < dist.get(nxt, float("inf")):
                dist[nxt] = nd
                prev[nxt] = node
                heapq.heappush(heap, (nd, nxt))
    raise NoPathError(f"{source} -> {target}")
