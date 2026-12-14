"""IAM policy detection rules for offline JSON configurations."""

import re
from pathlib import Path
from typing import Any

from scanner.models import (
    IMPACT_IAM_WILDCARD,
    REMEDIATION_IAM_WILDCARD,
    Finding,
    load_json_file,
    resolve_resource_name,
)

# Matches full wildcard '*' or service-wide wildcard like 's3:*' or 'ec2:*'
WILDCARD_ACTION_PATTERN = re.compile(r"^(\*|[a-zA-Z0-9-]+:\*)$")

# Matches wildcard '*' as a standalone resource pattern
WILDCARD_RESOURCE_PATTERN = re.compile(r"^\*$")


def _normalize_str_list(value: Any) -> list[str]:
    """Normalize a string or list of strings into a clean list of non-empty strings."""
    if isinstance(value, str):
        stripped = value.strip()
        return [stripped] if stripped else []
    if isinstance(value, list):
        items: list[str] = []
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                items.append(entry.strip())
        return items
    return []


def _normalize_statements(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize IAM 'Statement' field into a list of statement dictionaries."""
    raw_statements = data.get("Statement", [])
    if isinstance(raw_statements, dict):
        return [raw_statements]
    if isinstance(raw_statements, list):
        return [stmt for stmt in raw_statements if isinstance(stmt, dict)]
    return []


def _is_wildcard_action(action: str) -> bool:
    """Return True if an IAM action is '*' or a broad service wildcard."""
    return action == "*" or bool(WILDCARD_ACTION_PATTERN.match(action))


def _is_wildcard_resource(resource: str) -> bool:
    """Return True if an IAM resource is unrestricted '*'."""
    return resource == "*" or bool(WILDCARD_RESOURCE_PATTERN.match(resource))


def scan_iam(data: Any, file_path: str | Path = "<memory>") -> list[Finding]:
    """Evaluate a parsed IAM policy dictionary and return any security findings."""
    path_obj = Path(file_path)
    file_label = str(path_obj)

    if not isinstance(data, dict):
        return []

    policy_label = resolve_resource_name(data, path_obj)
    statements = _normalize_statements(data)
    findings: list[Finding] = []

    for index, statement in enumerate(statements):
        effect = str(statement.get("Effect", "")).strip()
        if effect != "Allow":
            continue

        actions = _normalize_str_list(statement.get("Action"))
        resources = _normalize_str_list(statement.get("Resource"))

        wildcard_actions = [act for act in actions if _is_wildcard_action(act)]
        wildcard_resources = [res for res in resources if _is_wildcard_resource(res)]

        if not wildcard_actions and not wildcard_resources:
            continue

        sid = statement.get("Sid")
        statement_label = (
            f"{policy_label} (Statement: {sid.strip()})"
            if isinstance(sid, str) and sid.strip()
            else f"{policy_label} (Statement #{index + 1})"
        )

        if "*" in wildcard_actions and "*" in wildcard_resources:
            rule_id = "IAM-001"
            severity = "HIGH"
            message = (
                "Allow statement grants wildcard Action ('*') across wildcard Resource ('*'), "
                "resulting in overly broad / full administrative privileges."
            )
        elif wildcard_actions:
            rule_id = "IAM-002"
            severity = "HIGH"
            message = (
                f"Allow statement uses overly broad wildcard Action(s): "
                f"{', '.join(wildcard_actions)}."
            )
        else:
            rule_id = "IAM-003"
            severity = "MEDIUM"
            message = (
                f"Allow statement targets wildcard Resource ('*') across action(s): "
                f"{', '.join(actions) if actions else 'unspecified'}."
            )

        findings.append(
            Finding(
                rule_id=rule_id,
                category="iam",
                severity=severity,
                resource=statement_label,
                file_path=file_label,
                message=message,
                impact=IMPACT_IAM_WILDCARD,
                remediation=REMEDIATION_IAM_WILDCARD,
            )
        )

    return findings


def scan_iam_file(file_path: str | Path) -> list[Finding]:
    """Load an IAM JSON file from disk and run rule checks."""
    path_obj = Path(file_path)
    data = load_json_file(path_obj)
    return scan_iam(data, file_path=path_obj)
