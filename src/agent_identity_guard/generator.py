"""Generate synthetic identity-graph environments for training and evaluation.

Each environment is a small fake company: agents, tools, service accounts,
secrets (metadata), cloud roles and resources, with some planted dangerous
chains and many safe paths. Split train/test by environment, never by path,
so the ML ranker is judged on buildings it has never seen.
"""

from __future__ import annotations

import random

from agent_identity_guard.schema import Edge, EdgeType, GraphData, Node, NodeType


def generate_environment(seed: int) -> GraphData:
    rng = random.Random(seed)
    nodes: dict[str, Node] = {}
    edges: list[Edge] = []

    def node(node_id: str, node_type: NodeType, criticality: float = 0.0) -> None:
        nodes.setdefault(node_id, Node(id=node_id, type=node_type,
                                       name=node_id.split(":", 1)[-1],
                                       criticality=criticality))

    def edge(a: str, b: str, edge_type: EdgeType, probability: float = 0.9) -> None:
        edges.append(Edge(source=a, target=b, type=edge_type,
                          source_system="generator", probability=probability))

    node("resource:prod-data", NodeType.RESOURCE, criticality=1.0)
    node("resource:analytics", NodeType.RESOURCE, criticality=0.7)
    for i in range(4):
        node(f"resource:safe-{i}", NodeType.RESOURCE, criticality=rng.uniform(0.1, 0.4))
    for i in range(3):
        node(f"role:role-{i}", NodeType.CLOUD_PRINCIPAL)
        edge(f"role:role-{i}", "resource:prod-data", EdgeType.CAN_ACCESS,
             probability=rng.uniform(0.7, 1.0))
    node("role:reader", NodeType.CLOUD_PRINCIPAL)
    edge("role:reader", "resource:safe-0", EdgeType.CAN_ACCESS)
    for i in range(3):
        node(f"secret:secret-{i}", NodeType.SECRET_METADATA)
        edge(f"secret:secret-{i}", f"role:role-{i}", EdgeType.AUTHENTICATES_AS,
             probability=rng.uniform(0.6, 1.0))

    for i in range(5):
        agent, tool, sa = f"agent:a{i}", f"tool:t{i}", f"sa:s{i}"
        node(agent, NodeType.AGENT)
        node(tool, NodeType.TOOL)
        node(sa, NodeType.SERVICE_ACCOUNT)
        edge(agent, tool, EdgeType.CAN_USE_TOOL, probability=0.95)
        edge(agent, sa, EdgeType.RUNS_AS, probability=0.95)
        edge(tool, f"resource:safe-{i % 4}", EdgeType.CAN_ACCESS, probability=0.95)
        # Some agents get a dangerous door, some only safe ones.
        if rng.random() < 0.6:
            edge(sa, f"secret:secret-{rng.randrange(3)}", EdgeType.CAN_READ_SECRET,
                 probability=rng.uniform(0.5, 1.0))
        if rng.random() < 0.4:
            edge(tool, f"secret:secret-{rng.randrange(3)}", EdgeType.HOLDS_CREDENTIAL,
                 probability=rng.uniform(0.5, 1.0))
        if rng.random() < 0.3:
            edge(sa, "role:reader", EdgeType.SA_TO_CLOUD_ROLE, probability=0.9)
        if rng.random() < 0.25:
            edge(sa, f"role:role-{rng.randrange(3)}", EdgeType.SA_TO_CLOUD_ROLE,
                 probability=rng.uniform(0.5, 0.9))
    return GraphData(nodes=list(nodes.values()), edges=edges)
