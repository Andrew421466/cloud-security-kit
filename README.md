# Cloud Security Kit (CMP_SC 4530 Project)

Intended to be an offline Python 3.12 static configuration analyzer for local AWS JSON files
(Security Groups, RDS settings, and IAM policies), modeled on my CMP_SC4530 coursework &  labs.

## Directory Layout
- scanner/: CLI entry point and rule modules (security_groups.py, rds.py, iam.py)
- fixtures/: Sample AWS JSON configurations (insecure and secure/acceptable)
- tests/: Unit tests for fixtures and scanner behavior

## Python Fixture Checks
python3 -m unittest discover -s tests -v
