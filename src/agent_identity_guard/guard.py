"""Live guard: purpose detector on real audit-log events.

Analogy: the guard now watches the real security cameras. Kubernetes audit
logs and AWS CloudTrail events stream in; each event is translated into an
agent action and checked against the agent's job card and the identity
graph. Out-of-purpose or vault-unlocking actions alert/block in real time.

Input: JSON lines (one audit event per line), from a file or stdin, e.g.
  kubectl ... audit log file, or: agent-identity-guard guard --audit-log -
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass

from agent_identity_guard.detector import AgentAction, Decision, PurposeDetector


@dataclass
class GuardEvent:
    source: str          # "k8s-audit" | "cloudtrail"
    agent_id: str
    action: AgentAction
    raw_summary: str


def parse_k8s_audit(event: dict[str, object]) -> GuardEvent | None:
    """Kubernetes audit Event -> agent action (service-account users)."""
    user = event.get("user", {})
    username = str(user.get("username", "")) if isinstance(user, dict) else ""
    if not username.startswith("system:serviceaccount:"):
        return None
    parts = username.split(":")
    sa_name = parts[-1] if parts else ""
    verb = str(event.get("verb", ""))
    obj = event.get("objectRef", {})
    resource = str(obj.get("resource", "")) if isinstance(obj, dict) else ""
    name = str(obj.get("name", "")) if isinstance(obj, dict) else ""
    namespace = str(obj.get("namespace", "")) if isinstance(obj, dict) else ""
    if resource == "secrets":
        target = f"secret:{name}"
    elif resource in ("pods",) and verb == "create":
        target = "host:cluster-pods"
    else:
        target = f"resource:{resource}/{name}" if name else f"resource:{resource}"
    action = AgentAction(agent_id=f"agent:{sa_name}",
                         tool=f"k8s:{verb}-{resource}", resource=target)
    return GuardEvent("k8s-audit", action.agent_id, action,
                      f"{username} {verb} {resource}/{name} ns={namespace}")


def parse_cloudtrail(event: dict[str, object]) -> GuardEvent | None:
    """AWS CloudTrail event -> agent action (assumed-role identities)."""
    identity = event.get("userIdentity", {})
    if not isinstance(identity, dict):
        return None
    arn = str(identity.get("arn", ""))
    if ":assumed-role/" not in arn and ":role/" not in arn:
        return None
    role = arn.split("/")[-2] if ":assumed-role/" in arn else arn.rsplit("/", 1)[-1]
    name = str(event.get("eventName", ""))
    tool_map = {"AssumeRole": "aws:assume-role",
                "GetSecretValue": "aws:get-secret",
                "AttachRolePolicy": "aws:attach-policy",
                "CreateAccessKey": "aws:create-access-key"}
    tool = tool_map.get(name, f"aws:{name}")
    params = event.get("requestParameters", {})
    secret_id = ""
    if isinstance(params, dict):
        secret_id = str(params.get("secretId", "") or params.get("roleArn", ""))
    target = f"secret:{secret_id}" if "Secret" in name and secret_id else \
        "resource:prod-data" if name in ("AttachRolePolicy", "CreateAccessKey") \
        else f"role:{secret_id.rsplit('/', 1)[-1]}" if secret_id else "resource:prod-data"
    agent = role.replace("-role", "").replace("_role", "")
    action = AgentAction(agent_id=f"agent:{agent}", tool=tool, resource=target)
    return GuardEvent("cloudtrail", action.agent_id, action,
                      f"{arn} {name} {secret_id}")


def parse_event(event: dict[str, object]) -> GuardEvent | None:
    if event.get("kind") == "Event" and "objectRef" in event:
        return parse_k8s_audit(event)
    if "eventName" in event and "userIdentity" in event:
        return parse_cloudtrail(event)
    return None


def guard_stream(lines: Iterable[str],
                 detector: PurposeDetector) -> list[tuple[GuardEvent, Decision]]:
    """Check every audit event; returns decisions for agent events only."""
    results: list[tuple[GuardEvent, Decision]] = []
    volume: dict[str, int] = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        parsed = parse_event(event)
        if parsed is None:
            continue
        volume[parsed.agent_id] = volume.get(parsed.agent_id, 0) + 1
        parsed.action.volume_per_hour = volume[parsed.agent_id]
        results.append((parsed, detector.decide(parsed.action)))
    return results


def format_decisions(results: list[tuple[GuardEvent, Decision]]) -> str:
    lines = []
    for event, decision in results:
        mark = "OK " if decision.response.value == "allow" else "!! "
        lines.append(f"{mark}[{event.source}] {event.raw_summary}")
        lines.append(f"    -> {decision.response.value} "
                     f"(risk {decision.risk_score:.2f}): "
                     + "; ".join(decision.reasons))
    alerts = sum(1 for _, d in results if d.response.value != "allow")
    lines.append(f"\n{len(results)} agent events checked, {alerts} flagged.")
    return "\n".join(lines)
