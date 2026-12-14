"""Security group ingress detection rules for offline JSON configurations."""

from pathlib import Path
from typing import Any

from scanner.models import (
    Finding,
    IMPACT_ADMIN_PORT,
    IMPACT_DB_EXPOSURE,
    IMPACT_PUBLIC_SSH,
    REMEDIATION_ADMIN_PORT,
    REMEDIATION_DB_EXPOSURE,
    REMEDIATION_PUBLIC_SSH,
    load_json_file,
    resolve_resource_name,
)

SSH_PORT = 22
DB_PORTS: set[int] = {3306, 5432, 6379, 27017}
ADMIN_PORTS: set[int] = {3389}
ALLOWED_WEB_PORTS: set[int] = {80, 443, 8081}
OPEN_CIDRS: set[str] = {"0.0.0.0/0", "::/0"}


def _extract_open_cidrs(rule: dict[str, Any]) -> list[str]:
    """Return any unrestricted IPv4/IPv6 CIDRs present on an ingress rule."""
    open_cidrs: list[str] = []

    ip_ranges = rule.get("IpRanges", [])
    if isinstance(ip_ranges, list):
        for entry in ip_ranges:
            if isinstance(entry, dict):
                cidr = entry.get("CidrIp")
                if isinstance(cidr, str) and cidr.strip() in OPEN_CIDRS:
                    open_cidrs.append(cidr.strip())

    ipv6_ranges = rule.get("Ipv6Ranges", [])
    if isinstance(ipv6_ranges, list):
        for entry in ipv6_ranges:
            if isinstance(entry, dict):
                cidr6 = entry.get("CidrIpv6")
                if isinstance(cidr6, str) and cidr6.strip() in OPEN_CIDRS:
                    open_cidrs.append(cidr6.strip())

    return open_cidrs


def _parse_port(value: Any) -> int | None:
    """Safely convert a port field to int if valid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _matched_ports(from_port: int | None, to_port: int | None, protocol: str) -> list[int]:
    """Identify high-risk or non-allowlisted ports covered by an ingress rule."""
    if protocol == "-1" or (from_port == 0 and to_port == 65535):
        return sorted({SSH_PORT, *DB_PORTS, *ADMIN_PORTS})

    if from_port is None and to_port is None:
        return []

    low = from_port if from_port is not None else to_port
    high = to_port if to_port is not None else from_port
    if low is None or high is None:
        return []

    if low > high:
        low, high = high, low

    matched: list[int] = []
    for port in range(low, high + 1):
        if port in ALLOWED_WEB_PORTS:
            continue
        if port == SSH_PORT or port in DB_PORTS or port in ADMIN_PORTS:
            matched.append(port)
    return matched


def _remediation_for_ports(matched_ports: list[int]) -> str:
    """Select the appropriate remediation guidance based on matched ports."""
    if SSH_PORT in matched_ports:
        return REMEDIATION_PUBLIC_SSH
    if any(port in DB_PORTS for port in matched_ports):
        return REMEDIATION_DB_EXPOSURE
    return REMEDIATION_ADMIN_PORT


def _impact_for_ports(matched_ports: list[int]) -> str:
    """Select the appropriate security impact statement based on matched ports."""
    if SSH_PORT in matched_ports:
        return IMPACT_PUBLIC_SSH
    if any(port in DB_PORTS for port in matched_ports):
        return IMPACT_DB_EXPOSURE
    return IMPACT_ADMIN_PORT


def scan_security_group(data: Any, file_path: str | Path = "<memory>") -> list[Finding]:
    """Evaluate a parsed Security Group configuration dictionary and return findings."""
    path_obj = Path(file_path)
    file_label = str(path_obj)

    if not isinstance(data, dict):
        return []

    resource = resolve_resource_name(data, path_obj)
    permissions = data.get("IpPermissions", [])
    if not isinstance(permissions, list):
        return []

    findings: list[Finding] = []

    for rule in permissions:
        if not isinstance(rule, dict):
            continue

        open_cidrs = _extract_open_cidrs(rule)
        if not open_cidrs:
            continue

        protocol = str(rule.get("IpProtocol", "")).strip().lower()
        from_port = _parse_port(rule.get("FromPort"))
        to_port = _parse_port(rule.get("ToPort"))

        # Allow public web traffic strictly on ports 80, 443, and 8081 when not all-traffic
        if (
            protocol != "-1"
            and from_port is not None
            and to_port is not None
            and from_port == to_port
            and from_port in ALLOWED_WEB_PORTS
        ):
            continue

        matched = _matched_ports(from_port, to_port, protocol)
        if not matched:
            continue

        cidr_summary = ", ".join(open_cidrs)
        if protocol == "-1" or (from_port == 0 and to_port == 65535):
            rule_id = "SG-003"
            severity = "CRITICAL"
            message = (
                f"Ingress rule allows unrestricted traffic ({cidr_summary}) across all ports/protocols."
            )
        elif SSH_PORT in matched:
            rule_id = "SG-001"
            severity = "HIGH"
            port_desc = f"port {SSH_PORT}" if from_port == to_port == SSH_PORT else f"ports {from_port}-{to_port} (includes {SSH_PORT})"
            message = f"Ingress rule exposes SSH ({port_desc}) to {cidr_summary}."
        else:
            rule_id = "SG-002"
            severity = "HIGH"
            ports_str = ", ".join(str(p) for p in matched)
            message = f"Ingress rule exposes restricted port(s) [{ports_str}] to {cidr_summary}."

        findings.append(
            Finding(
                rule_id=rule_id,
                category="security_groups",
                severity=severity,
                resource=resource,
                file_path=file_label,
                message=message,
                impact=_impact_for_ports(matched),
                remediation=_remediation_for_ports(matched),
            )
        )

    return findings


def scan_security_group_file(file_path: str | Path) -> list[Finding]:
    """Load a Security Group JSON file from disk and run rule checks."""
    path_obj = Path(file_path)
    data = load_json_file(path_obj)
    return scan_security_group(data, file_path=path_obj)
