# Cloud Security Kit (CMP_SC 4530 Project)

Intended to be an offline Python 3.12 static configuration analyzer for local AWS JSON files (Security Groups, RDS settings, and IAM policies), modeled on my CMP_SC4530 coursework & labs.

## Setup and Usage

1. Clone and open the project folder:

   `git clone https://github.com/Andrew421466/cloud-security-kit.git cd cloud-security-kit`

2. Run the scanner on the sample fixtures folder:

   `python3 -m scanner.cli fixtures`

3. Scan a single JSON file or another folder:

   `python3 -m scanner.cli path/to/config.json`

4. Filter by category (all, security_groups, rds, iam) or print JSON output:

   `python3 -m scanner.cli fixtures --category iam python3 -m scanner.cli fixtures --format json`

## Directory Layout

- `scanner/`: CLI entry point and rule modules (`security_groups.py`, `rds.py`, `iam.py`)
- `fixtures/`: Sample AWS JSON configurations (insecure and secure/acceptable)
- `tests/`: Unit tests for fixtures and scanner behavior

## Python Fixture Checks

`python3 -m unittest discover -s tests -v`

## Known Limitations & Future Work

- **All-protocol / all-port Security Group ingress:** `fixtures/security_groups/sg_all_traffic_open_insecure.json` (`IpProtocol: "-1"`, ports `0-65535`, `0.0.0.0/0`) is currently a false negative.
- **Scoped IAM actions with wildcard resources:** `fixtures/iam/iam_wildcard_resource_insecure.json` (`"Resource": "*"` with scoped actions) is currently a false negative.
- **RDS-002 key/schema lookup:** `RDS-002` triggers on `rds_wrong_backend_sg_insecure.json`, but its message reports `security groups (none)`, indicating a parser/schema key mismatch to verify in `scanner/rds.py`.
- **Static-analysis boundaries:** No live AWS runtime/drift detection, no cross-resource or SCP evaluation, and scope remains limited to Security Groups, RDS, and IAM (S3, Docker, and Nginx are out of scope).
