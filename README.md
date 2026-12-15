# aws-cspm-scanner

[![CI](https://github.com/SiddeshwarGoudPalle/aws-cspm-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/SiddeshwarGoudPalle/aws-cspm-scanner/actions/workflows/ci.yml)

A small, read-only AWS cloud security posture (CSPM) scanner written in Python with boto3. It checks a handful of common misconfigurations and writes the findings to JSON, ranked by severity.

## Checks

| ID | Severity | What it flags |
|----|----------|---------------|
| S3-001 | HIGH | S3 bucket without a full public access block |
| EC2-001 | HIGH / CRITICAL | Security group open to 0.0.0.0/0 or ::/0 on SSH, RDP, MySQL, PostgreSQL, MSSQL, Redis, MongoDB, or all traffic (CRITICAL) |
| EBS-001 | MEDIUM | EBS volume without encryption at rest |
| RDS-001 | MEDIUM | RDS instance without storage encryption |
| IAM-001 | HIGH | IAM user with console access and no MFA device |
| CT-001 | HIGH | No active multi-region CloudTrail trail |

## Install and run

```bash
pip install -r requirements.txt
python scanner.py --profile myprofile --region us-east-1 --output findings.json
```

`--profile` is optional (defaults to the standard credential chain), `--region` defaults to `us-east-1` and `--output` to `findings.json`. `--config` loads a JSON config file instead of repeating flags.

Exit code is 1 when any HIGH or CRITICAL finding exists, so it can gate a CI job. Findings print to the terminal as well:

```
[HIGH] S3-001 example-logs-bucket: public access block is missing or incomplete
[HIGH] EC2-001 sg-0123456789abcdef0: web-sg allows SSH from the internet
[MEDIUM] EBS-001 vol-0abc123: EBS volume is not encrypted
[HIGH] IAM-001 test-user: console user has no MFA device
severity summary: CRITICAL=0, HIGH=3, MEDIUM=1, LOW=0, INFO=0
4 finding(s) written to findings.json
```

See `sample_output.txt` for the format with made-up names, and `findings.json` for the full record (`scanned_at`, `region`, `count`, `findings[]`).

## Config file

`--config` takes a JSON file so a scheduled scan does not need a long command line:

```json
{
  "region": "eu-west-1",
  "output": "findings.json",
  "checks": {"EBS-001": false, "RDS-001": false}
}
```

```bash
python scanner.py --config cspm.json
```

Command-line flags win over the file, and the file wins over the defaults. `checks` turns individual checks off by id; any id the scanner does not know, or a value that is not `true`/`false`, is rejected with a clear error instead of being ignored. Skipped checks are listed in the report under `checks_skipped` and printed as a line.

The report also carries a `summary` object with counts per severity, so a pipeline can alert on `summary.CRITICAL` or `summary.HIGH` without walking the findings:

```json
"summary": {"CRITICAL": 0, "HIGH": 3, "MEDIUM": 1, "LOW": 0, "INFO": 0}
```

## Layout

```
scanner.py            CLI wrapper: python scanner.py --region ...
cspm_scanner/
  cli.py              argument parsing, check selection, summary, report, exit code
  config.py           optional JSON config file (region, output, per-check on/off)
  checks.py           the checks, one function per AWS service
  helpers.py          pure rule logic (no AWS calls) and the check registry
  __init__.py         public exports
test_scanner.py       unit tests
```

## Development

```bash
pip install -r requirements.txt pytest pytest-cov ruff bandit
pytest --cov=cspm_scanner --cov=scanner --cov-fail-under=80
ruff check .
bandit -q -r cspm_scanner scanner.py
```

Every push runs the same three steps in GitHub Actions on Python 3.10 and 3.12: ruff, bandit, and pytest with an 80% coverage gate (currently 100%). AWS is mocked in the tests, so no account is touched.

## Permissions

Read-only is enough: `s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`, `rds:DescribeDBInstances`, `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`. The AWS managed `SecurityAudit` policy also covers these.

## Notes

- Scope is deliberately small. For full coverage use a CNAPP/CSPM platform such as Wiz, Prowler or ScoutSuite.

## License

MIT, see `LICENSE`.
