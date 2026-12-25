"""Simulated attackers walking the identity graph (graph only, no exploits).

Analogy: burglars of increasing intelligence try doors in our floor plan.
Random tries any door; greedy tries the most promising; cheapest-path knows
the map; explorer learns as it goes. Every door opens with some probability.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable
from dataclasses import dataclass

import networkx as nx

from agent_identity_guard.graph import SENSITIVE_EDGES
from agent_identity_guard.schema import EdgeType


@dataclass
class AttackResult:
    attacker: str
    start: str
    target: str
    success: bool
    steps: int
    path: list[str]


def _try_edge(graph: nx.DiGraph[str], a: str, b: str, rng: random.Random) -> bool:
    return rng.random() <= float(graph[a][b].get("probability", 1.0))


def _walk(graph: nx.DiGraph[str], start: str, target: str,
          choose: Callable[[str, list[str]], str], rng: random.Random,
          max_steps: int = 30) -> tuple[bool, list[str]]:
    current, path, visited = start, [start], {start}
    for _ in range(max_steps):
        if current == target:
            return True, path
        neighbours = [n for n in graph.successors(current) if n not in visited]
        if not neighbours:
            return False, path
        nxt = choose(current, neighbours)
        if not _try_edge(graph, current, nxt, rng):
            visited.add(nxt)
            continue
        current, visited = nxt, visited | {nxt}
        path.append(current)
    return current == target, path


def random_attacker(graph: nx.DiGraph[str], start: str, target: str,
                    rng: random.Random) -> AttackResult:
    ok, path = _walk(graph, start, target, lambda _c, ns: rng.choice(ns), rng)
    return AttackResult("random", start, target, ok, len(path) - 1, path)


def greedy_attacker(graph: nx.DiGraph[str], start: str, target: str,
                    rng: random.Random) -> AttackResult:
    def choose(current: str, neighbours: list[str]) -> str:
        def promise(node: str) -> float:
            crit = float(graph.nodes[node].get("criticality", 0.0))
            edge_type = EdgeType(graph[current][node]["type"])
            bonus = SENSITIVE_EDGES.get(edge_type, 1.0)
            target_bonus = 10 if node == target else 0
            return crit * 3 + bonus + 0.1 * len(list(graph.successors(node))) + target_bonus
        return max(neighbours, key=promise)
    ok, path = _walk(graph, start, target, choose, rng)
    return AttackResult("greedy", start, target, ok, len(path) - 1, path)


def cheapest_path_attacker(graph: nx.DiGraph[str], start: str, target: str,
                           rng: random.Random) -> AttackResult:
    def cost(a: str, b: str, data: dict) -> float:  # type: ignore[type-arg]
        return -math.log(max(float(data.get("probability", 1.0)), 1e-9)) + 0.05
    try:
        planned = nx.shortest_path(graph, start, target, weight=cost)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return AttackResult("cheapest", start, target, False, 0, [start])
    path = [planned[0]]
    for a, b in zip(planned, planned[1:], strict=False):
        if not _try_edge(graph, a, b, rng):
            return AttackResult("cheapest", start, target, False, len(path) - 1, path)
        path.append(b)
    return AttackResult("cheapest", start, target, True, len(path) - 1, path)


def explorer_attacker(graph: nx.DiGraph[str], start: str, target: str,
                      rng: random.Random, epsilon: float = 0.3) -> AttackResult:
    """Partial knowledge: explores, remembers which doors looked promising."""
    memory: dict[str, float] = {}

    def choose(current: str, neighbours: list[str]) -> str:
        if rng.random() < epsilon:
            return rng.choice(neighbours)
        return max(neighbours, key=lambda n: memory.get(n, float(
            graph.nodes[n].get("criticality", 0.0))) + (10 if n == target else 0))
    ok, path = _walk(graph, start, target, choose, rng)
    for node in path:
        memory[node] = memory.get(node, 0.0) + (1.0 if ok else 0.1)
    return AttackResult("explorer", start, target, ok, len(path) - 1, path)


ATTACKERS = {
    "random": random_attacker,
    "greedy": greedy_attacker,
    "cheapest": cheapest_path_attacker,
    "explorer": explorer_attacker,
}


def run_attackers(graph: nx.DiGraph[str], starts: list[str], target: str,
                  seeds: int = 10) -> dict[str, dict[str, float]]:
    """Success rate and mean steps per attacker, averaged over starts x seeds."""
    summary: dict[str, dict[str, float]] = {}
    for name, fn in ATTACKERS.items():
        results = [fn(graph, start, target, random.Random(seed))
                   for start in starts for seed in range(seeds)]
        summary[name] = {
            "success_rate": sum(r.success for r in results) / len(results),
            "mean_steps": sum(r.steps for r in results) / len(results),
            "runs": float(len(results)),
        }
    return summary
