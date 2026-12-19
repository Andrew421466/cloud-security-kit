"""Unit tests for rule modules and the offline CLI scanner."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.cli import main as cli_main
from scanner.rules.iam import scan_iam, scan_iam_file
from scanner.rules.rds import scan_rds, scan_rds_file
from scanner.rules.security_groups import scan_security_group, scan_security_group_file

FIXTURES_DIR = Path("fixtures")


class TestSecurityGroupRules(unittest.TestCase):
    """Test Security Group misconfiguration detection and web-port allowlisting."""

    def test_public_ssh_flagged(self) -> None:
        findings = scan_security_group_file(
            FIXTURES_DIR / "security_groups" / "sg_ssh_open_insecure.json"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "security_groups")
        self.assertIn("22", findings[0].message)
        self.assertTrue(findings[0].impact.strip())
        self.assertIn("SSM Session Manager", findings[0].remediation)

    def test_public_rds_port_flagged(self) -> None:
        findings = scan_security_group_file(
            FIXTURES_DIR / "security_groups" / "sg_rds_open_insecure.json"
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("3306", findings[0].message)
        self.assertIn("database", findings[0].impact.lower())
        self.assertIn("private subnets", findings[0].remediation.lower())

    def test_web_ports_80_443_8081_not_flagged(self) -> None:
        baseline_findings = scan_security_group_file(
            FIXTURES_DIR / "security_groups" / "sg_web_http_https_secure.json"
        )
        self.assertEqual(baseline_findings, [])

        sg_8081 = {
            "GroupName": "web-tier-8081-sg",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 8081,
                    "ToPort": 8081,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        }
        self.assertEqual(scan_security_group(sg_8081, "web_8081.json"), [])

    def test_port_range_containing_ssh_flagged(self) -> None:
        sg_range = {
            "GroupName": "range-ssh-sg",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 20,
                    "ToPort": 25,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        }
        findings = scan_security_group(sg_range, "range_ssh.json")
        self.assertEqual(len(findings), 1)
        self.assertIn("22", findings[0].message)
        self.assertTrue(findings[0].impact.strip())


class TestRdsRules(unittest.TestCase):
    """Test RDS public accessibility and security group scoping rules."""

    def test_public_rds_flagged(self) -> None:
        findings = scan_rds_file(FIXTURES_DIR / "rds" / "rds_public_insecure.json")
        self.assertGreaterEqual(len(findings), 1)
        self.assertTrue(any(f.rule_id == "RDS-001" for f in findings))
        self.assertTrue(all(f.impact.strip() for f in findings))

    def test_private_backend_sg_rds_clean(self) -> None:
        findings = scan_rds_file(
            FIXTURES_DIR / "rds" / "rds_private_backend_sg_secure.json"
        )
        self.assertEqual(findings, [])

    def test_backend_sg_mismatch_flagged(self) -> None:
        rds_cfg = {
            "DBInstanceIdentifier": "events-db-mismatch",
            "PubliclyAccessible": False,
            "AllowedBackendSecurityGroup": "sg-backend-expected",
            "VpcSecurityGroups": [
                {"VpcSecurityGroupId": "sg-other-wrong", "Status": "active"}
            ],
        }
        findings = scan_rds(rds_cfg, "rds_mismatch.json")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "RDS-002")
        self.assertTrue(findings[0].impact.strip())


class TestIamRules(unittest.TestCase):
    """Test IAM wildcard detection and string/list field normalization."""

    def test_wildcard_admin_policy_flagged(self) -> None:
        findings = scan_iam_file(
            FIXTURES_DIR / "iam" / "iam_wildcard_admin_insecure.json"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "iam")
        self.assertTrue(findings[0].impact.strip())
        self.assertIn("least-privilege", findings[0].remediation.lower())

    def test_scoped_s3_policy_clean(self) -> None:
        findings = scan_iam_file(FIXTURES_DIR / "iam" / "iam_scoped_s3_secure.json")
        self.assertEqual(findings, [])

    def test_string_vs_list_actions_and_resources(self) -> None:
        policy = {
            "PolicyName": "mixed-normalization-test",
            "Statement": [
                {
                    "Sid": "SingleStringWildcard",
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                },
                {
                    "Sid": "ExplicitListScoped",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": ["arn:aws:s3:::events-assets/*"],
                },
            ],
        }
        findings = scan_iam(policy, "mixed.json")
        self.assertEqual(len(findings), 1)
        self.assertIn("SingleStringWildcard", findings[0].resource)
        self.assertTrue(findings[0].impact.strip())


class TestScannerCli(unittest.TestCase):
    """Test CLI argument handling, exit codes, and text/json output formats."""

    def test_cli_returns_nonzero_when_fixtures_have_findings(self) -> None:
        stdout = io.StringIO()
        with patch("sys.stdout", stdout):
            code = cli_main([str(FIXTURES_DIR)])
        output = stdout.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("Impact:", output)
        self.assertIn("Remediation:", output)
        self.assertIn("Total findings:", output)

    def test_cli_json_format_includes_impact(self) -> None:
        stdout = io.StringIO()
        with patch("sys.stdout", stdout):
            code = cli_main([str(FIXTURES_DIR), "--format", "json"])
        self.assertEqual(code, 1)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["finding_count"], len(payload["findings"]))
        self.assertGreater(payload["finding_count"], 0)
        self.assertTrue(all(item.get("impact", "").strip() for item in payload["findings"]))

    def test_cli_returns_zero_on_clean_file(self) -> None:
        clean_file = FIXTURES_DIR / "security_groups" / "sg_web_http_https_secure.json"
        stdout = io.StringIO()
        with patch("sys.stdout", stdout):
            code = cli_main([str(clean_file)])
        self.assertEqual(code, 0)
        self.assertIn("No misconfigurations found.", stdout.getvalue())

    def test_cli_returns_two_on_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing = Path(tmp_dir) / "does_not_exist.json"
            stderr = io.StringIO()
            with patch("sys.stderr", stderr):
                code = cli_main([str(missing)])
            self.assertEqual(code, 2)
            self.assertIn("Error:", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()