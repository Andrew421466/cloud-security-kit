"""Command-line interface for the offline AWS JSON static security scanner."""

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from scanner.models import Finding, load_json_file
from scanner.rules.iam import scan_iam
from scanner.rules.rds import scan_rds
from scanner.rules.security_groups import scan_security_group

VALID_CATEGORIES: tuple[str, ...] = ("security_groups", "rds", "iam")


def collect_json_files(target: Path) -> list[Path]:
    """Return a sorted list of JSON files from a target file or directory."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    if target.is_file():
        return [target] if target.suffix.lower() == ".json" else []

    if target.is_dir():
        return sorted(
            path for path in target.rglob("*.json") if path.is_file()
        )

    return []


def infer_category(file_path: Path, data: Any) -> str | None:
    """Determine the rule category from parent folder name or JSON structure."""
    parent_name = file_path.parent.name.lower()
    if parent_name in VALID_CATEGORIES:
        return parent_name

    if isinstance(data, dict):
        if "IpPermissions" in data:
            return "security_groups"
        if "PubliclyAccessible" in data or "DBInstanceIdentifier" in data:
            return "rds"
        if "Statement" in data:
            return "iam"

    return None


def scan_json_file(file_path: Path, category_filter: str = "all") -> list[Finding]:
    """Load a single JSON file and route it to the matching rule scanner."""
    data = load_json_file(file_path)
    detected_category = infer_category(file_path, data)
    if detected_category is None:
        return []

    if category_filter != "all" and detected_category != category_filter:
        return []

    if detected_category == "security_groups":
        return scan_security_group(data, file_path=file_path)
    if detected_category == "rds":
        return scan_rds(data, file_path=file_path)
    if detected_category == "iam":
        return scan_iam(data, file_path=file_path)

    return []


def format_findings_text(findings: list[Finding]) -> str:
    """Format a list of findings into readable terminal text."""
    if not findings:
        return "No misconfigurations found."

    lines: list[str] = []
    for index, finding in enumerate(findings, start=1):
        lines.append(
            f"[{index}] [{finding.severity}] {finding.rule_id} "
            f"({finding.category}) - {finding.resource}"
        )
        lines.append(f"    File:        {finding.file_path}")
        lines.append(f"    Issue:       {finding.message}")
        lines.append(f"    Impact:      {finding.impact}")
        lines.append(f"    Remediation: {finding.remediation}")

    lines.append(f"\nTotal findings: {len(findings)}")
    return "\n".join(lines)


def format_findings_json(findings: list[Finding]) -> str:
    """Format findings as a structured JSON string."""
    payload = {
        "finding_count": len(findings),
        "findings": [item.to_dict() for item in findings],
    }
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser for the scanner CLI."""
    parser = argparse.ArgumentParser(
        prog="scanner.cli",
        description="Offline static security scanner for local AWS configuration JSON files.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="fixtures",
        help="Path to a JSON file or directory of JSON fixtures (default: fixtures).",
    )
    parser.add_argument(
        "--category",
        choices=("all", *VALID_CATEGORIES),
        default="all",
        help="Restrict rule evaluation to a specific category (default: all).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format: 'text' or 'json' (default: text).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the scanner CLI and return an exit code (0=clean, 1=findings, 2=error)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    target_path = Path(args.target)

    try:
        json_files = collect_json_files(target_path)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    all_findings: list[Finding] = []
    for file_path in json_files:
        try:
            all_findings.extend(scan_json_file(file_path, category_filter=args.category))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error scanning '{file_path}': {exc}", file=sys.stderr)
            return 2

    if args.output_format == "json":
        print(format_findings_json(all_findings))
    else:
        print(format_findings_text(all_findings))

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
