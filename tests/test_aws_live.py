"""Step 3 real-tool tests: live AWS collector on recorded boto3 payloads."""

from datetime import UTC, datetime, timedelta
from typing import Any

from agent_identity_guard.aws_live import collect_aws
from agent_identity_guard.graph import build_graph, find_paths

PAYLOADS: dict[str, Any] = {
    "roles": [
        {"RoleName": "data-admin",
         "AssumeRolePolicyDocument": {"Statement": [
             {"Effect": "Allow", "Principal": {"AWS": "*"},
              "Action": "sts:AssumeRole"}]},
         "AttachedPolicies": [{"PolicyName": "admin-all",
                               "PolicyDocument": {"Statement": [
                                   {"Effect": "Allow", "Action": "*",
                                    "Resource": "*"}]}}],
         "Tags": [{"Key": "agent-identity-guard/agent", "Value": "data"}]},
        {"RoleName": "report-reader",
         "AssumeRolePolicyDocument": {"Statement": [
             {"Effect": "Allow",
              "Principal": {"AWS": "arn:aws:iam::123456789012:role/data-admin"},
              "Action": "sts:AssumeRole"}]},
         "AttachedPolicies": []},
    ],
    "users": [
        {"UserName": "deploy-bot",
         "AccessKeys": [{"Status": "Active",
                         "CreateDate": datetime.now(UTC) - timedelta(days=400)}]},
    ],
    "secrets": [
        {"Name": "db-password",
         "Tags": [{"Key": "agent-identity-guard/critical", "Value": "true"},
                  {"Key": "agent-identity-guard/unlocks", "Value": "prod-data"}]},
    ],
}


def test_open_trust_and_wildcard_chain_found() -> None:
    graph = build_graph(collect_aws(PAYLOADS))
    assert find_paths(graph, "host:anyone", "resource:prod-data")
    assert find_paths(graph, "agent:data", "resource:prod-data")


def test_old_access_key_flagged_metadata_only() -> None:
    data = collect_aws(PAYLOADS)
    ids = {n.id for n in data.nodes}
    assert "secret:access-key-deploy-bot" in ids
    assert "AKIA" not in data.model_dump_json()


def test_secret_metadata_unlock_edge() -> None:
    data = collect_aws(PAYLOADS)
    pairs = {(e.source, e.target) for e in data.edges}
    assert ("secret:db-password", "resource:prod-data") in pairs
    assert ("role:data-admin", "role:report-reader") in pairs
