"""Command-line entry point for the CSPM scanner."""
import argparse
import json
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from cspm_scanner.checks import ALL_CHECKS
from cspm_scanner.helpers import finding

EPILOG = """Needs read-only AWS credentials (see README for the IAM policy).
Exit code is 1 when any HIGH or CRITICAL finding is present.
"""


def main():
    p = argparse.ArgumentParser(
        prog="scanner.py",
        description="Small read-only AWS CSPM scanner.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--profile")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--output", default="findings.json")
    args = p.parse_args()
    session = boto3.Session(profile_name=args.profile, region_name=args.region)

    findings = []
    for fn in ALL_CHECKS:
        try:
            findings += fn(session)
        except ClientError as e:
            findings.append(finding("ERROR", "INFO", fn.__name__, str(e)))

    report = {"scanned_at": datetime.now(timezone.utc).isoformat(),
              "region": args.region, "count": len(findings), "findings": findings}
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    for x in findings:
        print(f"[{x['severity']}] {x['check']} {x['resource']}: {x['message']}")
    print(f"{len(findings)} finding(s) written to {args.output}")
    return 1 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
