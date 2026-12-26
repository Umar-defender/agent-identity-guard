"""Live AWS collector: asks the real cloud who holds which keys.

Analogy: the Kubernetes collector walks the building; this one asks the
bank. It uses boto3 (read-only IAM + Secrets Manager metadata calls)
against a real AWS account or LocalStack (free fake AWS) and builds the
same identity graph: roles, users, trust policies, wildcard policies,
long-lived access keys (metadata only), and secret names.

Law: never read secret values. We call list_secrets (names only), never
get_secret_value. Access key IDs are not stored, only age and status.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from agent_identity_guard.schema import Edge, EdgeType, GraphData, Node, NodeType


def _statements(policy_doc: Any) -> list[dict[str, Any]]:
    if isinstance(policy_doc, str):
        try:
            policy_doc = json.loads(unquote(policy_doc))
        except (ValueError, TypeError):
            return []
    if not isinstance(policy_doc, dict):
        return []
    stmt = policy_doc.get("Statement", [])
    if isinstance(stmt, dict):
        stmt = [stmt]
    return [s for s in stmt if isinstance(s, dict)]


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)] if value is not None else []


def _is_wildcard_policy(policy_doc: Any) -> bool:
    for stmt in _statements(policy_doc):
        if stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if "*" in actions and ("*" in resources or not resources):
            return True
    return False


def _trust_principals(policy_doc: Any) -> list[str]:
    principals: list[str] = []
    for stmt in _statements(policy_doc):
        principal = stmt.get("Principal", {})
        if isinstance(principal, str):
            principals.append(principal)
        elif isinstance(principal, dict):
            for value in principal.values():
                principals.extend(_as_list(value))
    return principals


def collect_aws(payloads: dict[str, Any]) -> GraphData:
    """Turn boto3-shaped IAM/Secrets payloads into the identity graph."""
    nodes: dict[str, Node] = {}
    edges: list[Edge] = []

    def node(node_id: str, ntype: NodeType, name: str,
             criticality: float = 0.0) -> None:
        nodes.setdefault(node_id, Node(id=node_id, type=ntype, name=name,
                                       criticality=criticality))

    def edge(source: str, target: str, etype: EdgeType, evidence: str,
             probability: float = 0.9) -> None:
        if source != target:
            edges.append(Edge(source=source, target=target, type=etype,
                              source_system="aws-live-collector",
                              evidence=evidence, probability=probability))

    node("resource:prod-data", NodeType.RESOURCE, "prod-data", 1.0)

    for role in payloads.get("roles", []):
        name = str(role.get("RoleName", ""))
        rid = f"role:{name}"
        node(rid, NodeType.CLOUD_PRINCIPAL, name, 0.6)
        for principal in _trust_principals(role.get("AssumeRolePolicyDocument")):
            if principal == "*":
                node("host:anyone", NodeType.HOST, "anyone on the internet", 0.9)
                edge("host:anyone", rid, EdgeType.CAN_ASSUME,
                     f"role {name} trust policy allows principal *", 0.95)
            elif ":role/" in principal:
                src = f"role:{principal.rsplit('/', 1)[-1]}"
                node(src, NodeType.CLOUD_PRINCIPAL, src)
                edge(src, rid, EdgeType.CAN_ASSUME,
                     f"trust policy of {name} allows {principal}")
            elif "oidc-provider" in principal or ":sub" in principal:
                edge("host:k8s-oidc", rid, EdgeType.SA_TO_CLOUD_ROLE,
                     "IRSA/OIDC trust from Kubernetes service account")
                node("host:k8s-oidc", NodeType.HOST, "k8s OIDC provider", 0.5)
        for policy in role.get("AttachedPolicies", []) + role.get("InlinePolicies", []):
            pname = str(policy.get("PolicyName", "policy"))
            pid = f"policy:{pname}"
            wild = _is_wildcard_policy(policy.get("PolicyDocument"))
            node(pid, NodeType.POLICY, pname, 0.9 if wild else 0.3)
            edge(rid, pid, EdgeType.BOUND_TO, f"policy {pname} attached to {name}")
            if wild:
                edge(pid, "resource:prod-data", EdgeType.CAN_ACCESS,
                     f"wildcard policy {pname} allows * on *", 0.95)
        for tag in role.get("Tags", []) or []:
            if tag.get("Key") == "agent-identity-guard/agent":
                aid = f"agent:{tag.get('Value')}"
                node(aid, NodeType.AGENT, str(tag.get("Value")))
                edge(aid, rid, EdgeType.AUTHENTICATES_AS,
                     f"agent tagged on role {name}")

    for user in payloads.get("users", []):
        name = str(user.get("UserName", ""))
        uid = f"role:user-{name}"
        node(uid, NodeType.CLOUD_PRINCIPAL, name, 0.5)
        for key in user.get("AccessKeys", []) or []:
            created = key.get("CreateDate")
            age_days = 0
            if isinstance(created, datetime):
                age_days = (datetime.now(UTC) - created).days
            elif isinstance(created, str):
                try:
                    age_days = (datetime.now(UTC)
                                - datetime.fromisoformat(created)).days
                except ValueError:
                    age_days = 0
            if key.get("Status") == "Active" and age_days > 90:
                sid = f"secret:access-key-{name}"
                node(sid, NodeType.SECRET_METADATA, sid, 0.85)
                edge(uid, sid, EdgeType.HOLDS_CREDENTIAL,
                     f"active access key {age_days} days old (metadata only)")

    for secret in payloads.get("secrets", []):
        name = str(secret.get("Name", ""))
        sid = f"secret:{name}"
        tags = {t.get("Key"): t.get("Value") for t in secret.get("Tags", []) or []}
        crit = 0.9 if tags.get("agent-identity-guard/critical") == "true" else 0.5
        node(sid, NodeType.SECRET_METADATA, name, crit)
        unlocks = tags.get("agent-identity-guard/unlocks")
        if unlocks:
            edge(sid, f"resource:{unlocks}", EdgeType.HOLDS_CREDENTIAL,
                 f"secret {name} holds credential for {unlocks}", 0.95)

    return GraphData(nodes=list(nodes.values()), edges=edges)


def collect_live(endpoint_url: str | None = None,
                 region: str = "us-east-1") -> GraphData:
    """Collect from AWS or LocalStack via boto3 (read-only calls only)."""
    import boto3  # type: ignore[import-not-found]  # optional dependency, only needed for live AWS scans

    iam = boto3.client("iam", endpoint_url=endpoint_url, region_name=region)
    roles = []
    for role in iam.list_roles()["Roles"]:
        detail = iam.get_role(RoleName=role["RoleName"])["Role"]
        attached = []
        for pol in iam.list_attached_role_policies(
                RoleName=role["RoleName"])["AttachedPolicies"]:
            version = iam.get_policy(PolicyArn=pol["PolicyArn"])["Policy"][
                "DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=pol["PolicyArn"],
                                         VersionId=version)["PolicyVersion"][
                                             "Document"]
            attached.append({"PolicyName": pol["PolicyName"],
                             "PolicyDocument": doc})
        roles.append({**detail, "AttachedPolicies": attached})
    users = []
    for user in iam.list_users()["Users"]:
        keys = iam.list_access_keys(UserName=user["UserName"])[
            "AccessKeyMetadata"]
        users.append({**user, "AccessKeys": [
            {"Status": k["Status"], "CreateDate": k["CreateDate"]}
            for k in keys]})
    sm = boto3.client("secretsmanager", endpoint_url=endpoint_url,
                      region_name=region)
    secrets = sm.list_secrets().get("SecretList", [])
    return collect_aws({"roles": roles, "users": users, "secrets": secrets})
