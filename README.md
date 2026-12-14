# Cloud Security Kit (CMP_SC 4530 Project)

Intended to be an offline Python 3.12 static configuration analyzer for local AWS JSON files
(Security Groups, RDS settings, and IAM policies), modeled on my CMP_SC4530 coursework & labs.

## Setup and Usage

1. Clone and open the project folder:

git clone https://github.com/Andrew421466/cloud-security-kit.git
cd cloud-security-kit

2. Run the scanner on the sample fixtures folder:

python3 -m scanner.cli fixtures

3. Scan a single JSON file or another folder:

python3 -m scanner.cli path/to/config.json

4. Filter by category (all, security_groups, rds, iam) or print JSON output:

python3 -m scanner.cli fixtures --category iam
python3 -m scanner.cli fixtures --format json

## Directory Layout
- scanner/: CLI entry point and rule modules (security_groups.py, rds.py, iam.py)
- fixtures/: Sample AWS JSON configurations (insecure and secure/acceptable)
- tests/: Unit tests for fixtures and scanner behavior

## Python Fixture Checks

python3 -m unittest discover -s tests -v
