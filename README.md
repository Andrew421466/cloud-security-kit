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

## Benchmark Evaluation & Documentation

Baseline evaluation was executed across 11 JSON fixtures (7 original baseline fixtures and 4 added edge/negative fixtures) with output saved in `benchmark_output.json`:

- **Confusion Matrix:** `TP = 5`, `FP = 0`, `FN = 2`, `TN = 4`
- **Precision:** `100.0%` (`5 / 5`)
- **Recall:** `71.4%` (`5 / 7`)
- **Active Findings:** `SG-001` (HIGH), `SG-002` (HIGH), `RDS-001` (HIGH), `RDS-002` (MEDIUM), `IAM-001` (HIGH)
- **Comparison Matrix Doc:** [Cloud Security Kit - Benchmark Comparison Table](https://docs.google.com/document/d/1LHhNs1PLrrk09fEQIhfr7J1JkcumGGNAfDV0eHT3P4U/edit)
- **Metrics & Limitations Doc:** [Cloud Security Kit - Evaluation Metrics, Rule Coverage, and Limitations](https://docs.google.com/document/d/1ThvcxLafu_jpeBYTKbxZDHQUJsnYrRAmFoa4R3zcBT8/edit)

## Known Limitations & Future Work

- **All-protocol / all-port Security Group ingress:** `fixtures/security_groups/sg_all_traffic_open_insecure.json` (`IpProtocol: "-1"`, ports `0-65535`, `0.0.0.0/0`) is currently a false negative.
- **Scoped IAM actions with wildcard resources:** `fixtures/iam/iam_wildcard_resource_insecure.json` (`"Resource": "*"` with scoped actions) is currently a false negative.
- **RDS-002 key/schema lookup:** `RDS-002` triggers on `rds_wrong_backend_sg_insecure.json`, but its message reports `security groups (none)`, indicating a parser/schema key mismatch to verify in `scanner/rds.py`.
- **Static-analysis boundaries:** No live AWS runtime/drift detection, no cross-resource or SCP evaluation, and scope remains limited to Security Groups, RDS, and IAM (S3, Docker, and Nginx are out of scope).
