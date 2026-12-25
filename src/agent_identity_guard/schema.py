"""Graph schema: the contract every collector must obey.

Analogy: this is the building's floor-plan legend. Every room (node) and every
door (edge) must be drawn with the same symbols, or the map cannot be trusted.
Invalid data is rejected here, before it can poison ranking or hardening.

Law: secret metadata only, never secret values. Attribute keys that look like
secret values are rejected.
"""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

FORBIDDEN_ATTRIBUTE_KEYS = {
    "secret_value",
    "secret",
    "password",
    "token",
    "access_key",
    "private_key",
    "credential_value",
}


class NodeType(StrEnum):
    AGENT = "agent"
    TOOL = "tool"
    CLOUD_PRINCIPAL = "cloud_principal"
    POLICY = "policy"
    SERVICE_ACCOUNT = "service_account"
    K8S_ROLE = "k8s_role"
    POD = "pod"
    SECRET_METADATA = "secret_metadata"
    RESOURCE = "resource"
    HOST = "host"


class EdgeType(StrEnum):
    RUNS_AS = "runs_as"
    BOUND_TO = "bound_to"
    CAN_READ_SECRET = "can_read_secret"
    HOLDS_CREDENTIAL = "holds_credential"
    AUTHENTICATES_AS = "authenticates_as"
    CAN_ASSUME = "can_assume"
    SA_TO_CLOUD_ROLE = "sa_to_cloud_role"
    CAN_USE_TOOL = "can_use_tool"
    CAN_ACCESS = "can_access"
    CAN_REACH_NETWORK = "can_reach_network"
    CAN_ESCALATE = "can_escalate"
    CAN_EXEC = "can_exec"


def _reject_secret_values(attributes: dict[str, Any]) -> dict[str, Any]:
    bad = FORBIDDEN_ATTRIBUTE_KEYS.intersection(k.lower() for k in attributes)
    if bad:
        raise ValueError(
            f"secret values are forbidden in the graph; found attribute keys: {sorted(bad)}"
        )
    return attributes


class Node(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    type: NodeType
    name: str = Field(min_length=1)
    attributes: dict[str, Any] = Field(default_factory=dict)
    criticality: float = Field(default=0.0, ge=0.0, le=1.0)

    @field_validator("attributes")
    @classmethod
    def no_secret_values(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _reject_secret_values(value)


class Edge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1)
    target: str = Field(min_length=1)
    type: EdgeType
    source_system: str = Field(min_length=1, description="Collector that produced this edge")
    probability: float = Field(default=1.0, gt=0.0, le=1.0)
    evidence: str = Field(default="", description="Where in config this edge was seen")
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("attributes")
    @classmethod
    def no_secret_values(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _reject_secret_values(value)

    @model_validator(mode="after")
    def no_self_loop(self) -> "Edge":
        if self.source == self.target:
            raise ValueError("edge source and target must differ")
        return self


class RequiredTask(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    action: str = Field(min_length=1)


class AgentPurposeManifest(BaseModel):
    """An agent's declared job. Hardening and detection both judge against this."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1)
    purpose: str = Field(min_length=1)
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_resources: list[str] = Field(default_factory=list)
    normal_volume_per_hour: int = Field(default=100, gt=0)
    required_tasks: list[RequiredTask] = Field(default_factory=list)


class GraphData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nodes: list[Node]
    edges: list[Edge]

    @model_validator(mode="after")
    def edges_point_at_real_nodes(self) -> "GraphData":
        ids = [n.id for n in self.nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate node ids")
        known = set(ids)
        for edge in self.edges:
            if edge.source not in known or edge.target not in known:
                raise ValueError(
                    f"edge {edge.source}->{edge.target} points at an unknown node"
                )
        return self
