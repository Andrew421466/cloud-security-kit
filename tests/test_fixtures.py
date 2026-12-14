import json
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = BASE_DIR / "fixtures"


def load_json(relative_path: str) -> dict:
    path = FIXTURES_DIR / relative_path
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


class TestSecurityGroupFixtures(unittest.TestCase):
    def test_ssh_open_insecure(self):
        data = load_json("security_groups/sg_ssh_open_insecure.json")
        self.assertEqual(data["VpcId"], "vpc-0a1b071b008137b4c")
        perm = data["IpPermissions"][0]
        self.assertEqual(perm["FromPort"], 22)
        self.assertEqual(perm["ToPort"], 22)
        cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
        self.assertIn("0.0.0.0/0", cidrs)

    def test_web_http_https_secure_baseline(self):
        data = load_json("security_groups/sg_web_http_https_secure.json")
        ports = {(p["FromPort"], p["ToPort"]) for p in data["IpPermissions"]}
        self.assertIn((80, 80), ports)
        self.assertIn((443, 443), ports)

    def test_rds_port_open_insecure(self):
        data = load_json("security_groups/sg_rds_open_insecure.json")
        perm = data["IpPermissions"][0]
        self.assertEqual(perm["FromPort"], 3306)
        self.assertEqual(perm["ToPort"], 3306)
        cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])]
        self.assertIn("0.0.0.0/0", cidrs)


class TestRdsFixtures(unittest.TestCase):
    def test_rds_public_insecure(self):
        data = load_json("rds/rds_public_insecure.json")
        self.assertTrue(data["PubliclyAccessible"])
        self.assertEqual(data["Port"], 3306)

    def test_rds_private_backend_sg_secure(self):
        data = load_json("rds/rds_private_backend_sg_secure.json")
        self.assertFalse(data["PubliclyAccessible"])
        self.assertIn("AllowedBackendSecurityGroup", data)


class TestIamFixtures(unittest.TestCase):
    def test_iam_wildcard_admin_insecure(self):
        data = load_json("iam/iam_wildcard_admin_insecure.json")
        stmt = data["Statement"][0]
        self.assertEqual(stmt["Effect"], "Allow")
        self.assertEqual(stmt["Action"], "*")
        self.assertEqual(stmt["Resource"], "*")

    def test_iam_scoped_s3_secure(self):
        data = load_json("iam/iam_scoped_s3_secure.json")
        stmt = data["Statement"][0]
        self.assertEqual(stmt["Effect"], "Allow")
        self.assertNotEqual(stmt["Action"], "*")
        self.assertNotEqual(stmt["Resource"], "*")


if __name__ == "__main__":
    unittest.main()
