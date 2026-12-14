"""RDS configuration detection rules for offline JSON configurations."""

from pathlib import Path
from typing import Any

from scanner.models import (
    IMPACT_DB_EXPOSURE,
    REMEDIATION_DB_EXPOSURE,
    Finding,
    load_json_file,
    resolve_resource_name,
)


def _extract_security_group_ids(data: dict[str, Any]) -> list[str]:
    """Extract security group IDs referenced by an RDS configuration object."""
    sg_ids: list[str] = []

    vpc_sgs = data.get("VpcSecurityGroups", [])
    if isinstance(vpc_sgs, list):
        for entry in vpc_sgs:
            if isinstance(entry, dict):
                sg_id = entry.get("VpcSecurityGroupId") or entry.get("GroupId")
                if isinstance(sg_id, str) and sg_id.strip():
                    sg_ids.append(sg_id.strip())

    return sg_ids


def scan_rds(data: Any, file_path: str | Path = "<memory>") -> list[Finding]:
    """Evaluate a parsed RDS instance configuration dictionary and return findings."""
    path_obj = Path(file_path)
    file_label = str(path_obj)

    if not isinstance(data, dict):
        return []

    resource = resolve_resource_name(data, path_obj)
    findings: list[Finding] = []

    publicly_accessible = data.get("PubliclyAccessible")
    if publicly_accessible is True:
        findings.append(
            Finding(
                rule_id="RDS-001",
                category="rds",
                severity="HIGH",
                resource=resource,
                file_path=file_label,
                message="RDS instance has PubliclyAccessible set to true.",
                impact=IMPACT_DB_EXPOSURE,
                remediation=REMEDIATION_DB_EXPOSURE,
            )
        )

    sg_ids = _extract_security_group_ids(data)
    expected_backend_sg = data.get("AllowedBackendSecurityGroup")

    if isinstance(expected_backend_sg, str) and expected_backend_sg.strip():
        expected_id = expected_backend_sg.strip()
        if expected_id not in sg_ids:
            findings.append(
                Finding(
                    rule_id="RDS-002",
                    category="rds",
                    severity="MEDIUM",
                    resource=resource,
                    file_path=file_label,
                    message=(
                        f"RDS instance security groups ({', '.join(sg_ids) if sg_ids else 'none'}) "
                        f"do not include expected backend security group '{expected_id}'."
                    ),
                    impact=IMPACT_DB_EXPOSURE,
                    remediation=REMEDIATION_DB_EXPOSURE,
                )
            )
    elif not sg_ids:
        findings.append(
            Finding(
                rule_id="RDS-002",
                category="rds",
                severity="MEDIUM",
                resource=resource,
                file_path=file_label,
                message="RDS instance has no VPC security groups attached to scope network access.",
                impact=IMPACT_DB_EXPOSURE,
                remediation=REMEDIATION_DB_EXPOSURE,
            )
        )

    return findings


def scan_rds_file(file_path: str | Path) -> list[Finding]:
    """Load an RDS JSON file from disk and run rule checks."""
    path_obj = Path(file_path)
    data = load_json_file(path_obj)
    return scan_rds(data, file_path=path_obj)
