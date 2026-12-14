"""Shared data models and JSON loading helpers for the scanner."""

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# Shared attack-surface reduction guidance aligned with course architecture practices
REMEDIATION_PUBLIC_SSH = (
    "Avoid exposing SSH (port 22) to 0.0.0.0/0 or ::/0. Use AWS SSM Session Manager "
    "for administrative access or restrict access tightly to approved admin/bastion ranges "
    "using least privilege."
)

REMEDIATION_DB_EXPOSURE = (
    "Keep databases in private subnets with PubliclyAccessible set to false, and restrict "
    "ingress using security group references from only the authorized backend/application tier."
)

REMEDIATION_ADMIN_PORT = (
    "Restrict administrative or internal management ports to private networks, "
    "approved security group references, or localhost-only access rather than 0.0.0.0/0 or ::/0."
)

REMEDIATION_IAM_WILDCARD = (
    "Replace wildcard ('*') actions and resources with least-privilege permissions scoped "
    "to specific AWS actions, resource ARNs, and required conditions."
)

# Shared security impact statements describing potential attack-surface consequences
IMPACT_PUBLIC_SSH = (
    "Exposes remote shell access to automated internet scanning, credential brute-force "
    "attempts, or exploitation of SSH/OS vulnerabilities, increasing risk of host compromise."
)

IMPACT_DB_EXPOSURE = (
    "Increases attack surface against the database tier and risks unauthorized access, "
    "data exposure, or lateral movement if credentials or network controls are weak."
)

IMPACT_ADMIN_PORT = (
    "Exposes administrative or internal service endpoints to broad network traffic, "
    "raising the risk of unauthorized management access or service abuse."
)

IMPACT_IAM_WILDCARD = (
    "Grants overly broad permissions that can enable privilege escalation, unintended "
    "resource access, or a wider blast radius if credentials or workloads are compromised."
)


@dataclass(frozen=True)
class Finding:
    """Represents a single static security misconfiguration finding."""

    rule_id: str
    category: str
    severity: str
    resource: str
    file_path: str
    message: str
    impact: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Convert the finding into a JSON-serializable dictionary."""
        return asdict(self)


def load_json_file(file_path: str | Path) -> Any:
    """Load and parse a JSON configuration file from disk."""
    path = Path(file_path)
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def resolve_resource_name(data: Any, file_path: str | Path) -> str:
    """Resolve a human-readable resource identifier from JSON fields or filename."""
    path = Path(file_path)
    if isinstance(data, dict):
        for key in (
            "DBInstanceIdentifier",
            "GroupName",
            "GroupId",
            "PolicyName",
            "ResourceName",
            "Name",
            "id",
        ):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return path.stem
