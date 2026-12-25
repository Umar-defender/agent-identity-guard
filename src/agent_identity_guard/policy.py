"""Generate enforcement artefacts from a hardening result (preview only).

Nothing here touches a real account: it writes text a human reviews and
applies in their own lab (OPA Rego, Kubernetes NetworkPolicy, Terraform
notes), with rollback instructions.
"""

from __future__ import annotations

from agent_identity_guard.hardening import HardeningResult


def opa_policy(result: HardeningResult) -> str:
    lines = ["package agent_identity_guard", "",
             "# Deny the identity-chain edges removed by hardening.",
             "default allow := false", ""]
    for a, b in result.removed_edges:
        lines.append(f'deny if {{ input.source == "{a}"; input.target == "{b}" }}')
    lines.append("")
    lines.append("allow if { not deny }")
    return "\n".join(lines) + "\n"


def network_policy(result: HardeningResult) -> str:
    lines = ["apiVersion: networking.k8s.io/v1", "kind: NetworkPolicy",
             "metadata:", "  name: agent-identity-guard",
             "spec:", "  podSelector:", "    matchLabels: {app: agents}",
             "  policyTypes: [Egress]", "  egress:",
             "    # Default-deny egress except DNS; removed chains stay blocked."]
    for a, b in result.removed_edges:
        lines.append(f"    # blocked: {a} -> {b}")
    lines += ["    - to: []", "      ports: [{protocol: UDP, port: 53}]"]
    return "\n".join(lines) + "\n"


def terraform_notes(result: HardeningResult) -> str:
    lines = ["# Terraform hardening notes (review before applying anywhere)",
             "# Tag every resource project=fyp and destroy after the session."]
    for a, b in result.removed_edges:
        lines.append(f'# Remove permission edge: {a} -> {b}')
        lines.append('#   e.g. narrow the IAM trust/policy or rotate and '
                     'scope the credential metadata named above.')
    lines.append("# Rollback: git revert the change; lab config is versioned.")
    return "\n".join(lines) + "\n"
