"""Schema tests: valid data passes, invalid data is rejected (step 1.1 check)."""

import pytest
from pydantic import ValidationError

from agent_identity_guard.schema import (
    AgentPurposeManifest,
    Edge,
    EdgeType,
    GraphData,
    Node,
    NodeType,
    RequiredTask,
)


def make_graph() -> GraphData:
    return GraphData(
        nodes=[
            Node(id="agent:sales", type=NodeType.AGENT, name="Sales agent"),
            Node(id="sa:sales", type=NodeType.SERVICE_ACCOUNT, name="sales-sa"),
            Node(
                id="secret:db-password",
                type=NodeType.SECRET_METADATA,
                name="db-password",
                attributes={"owner": "platform", "age_days": 400},
                criticality=0.9,
            ),
        ],
        edges=[
            Edge(
                source="agent:sales",
                target="sa:sales",
                type=EdgeType.RUNS_AS,
                source_system="k8s-collector",
            ),
            Edge(
                source="sa:sales",
                target="secret:db-password",
                type=EdgeType.CAN_READ_SECRET,
                source_system="k8s-collector",
                probability=0.8,
            ),
        ],
    )


def test_valid_graph_passes() -> None:
    graph = make_graph()
    assert len(graph.nodes) == 3
    assert len(graph.edges) == 2


def test_edge_to_unknown_node_rejected() -> None:
    with pytest.raises(ValidationError):
        GraphData(
            nodes=[Node(id="agent:a", type=NodeType.AGENT, name="A")],
            edges=[
                Edge(
                    source="agent:a",
                    target="agent:ghost",
                    type=EdgeType.CAN_ACCESS,
                    source_system="test",
                )
            ],
        )


def test_secret_value_rejected() -> None:
    with pytest.raises(ValidationError):
        Node(
            id="secret:x",
            type=NodeType.SECRET_METADATA,
            name="x",
            attributes={"secret_value": "should-never-be-here"},
        )


def test_bad_probability_rejected() -> None:
    with pytest.raises(ValidationError):
        Edge(
            source="a",
            target="b",
            type=EdgeType.CAN_ACCESS,
            source_system="test",
            probability=1.5,
        )


def test_unknown_node_type_rejected() -> None:
    with pytest.raises(ValidationError):
        Node(id="x", type="spaceship", name="X")  # type: ignore[arg-type]


def test_purpose_manifest() -> None:
    manifest = AgentPurposeManifest(
        agent_id="agent:sales",
        purpose="Answer customer questions from the sales catalogue",
        allowed_tools=["catalogue_search"],
        allowed_resources=["resource:sales-catalogue"],
        normal_volume_per_hour=50,
        required_tasks=[
            RequiredTask(
                name="search catalogue",
                tool="catalogue_search",
                resource="resource:sales-catalogue",
                action="read",
            )
        ],
    )
    assert manifest.required_tasks[0].action == "read"
