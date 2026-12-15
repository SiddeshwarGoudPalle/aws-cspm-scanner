"""Command-line entry point for the CSPM scanner."""
import argparse
import json
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from cspm_scanner import config as config_file
from cspm_scanner.checks import CHECK_FUNCTIONS
from cspm_scanner.helpers import finding

EPILOG = """Needs read-only AWS credentials (see README for the IAM policy).
Exit code is 1 when any HIGH or CRITICAL finding is present.
Command-line flags override values from --config, which override the defaults.
"""

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def summarise(findings):
    """Count findings per severity, with every severity present."""
    counts = {sev: 0 for sev in SEVERITIES}
    for item in findings:
        sev = item.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def main():
    p = argparse.ArgumentParser(
        prog="scanner.py",
        description="Small read-only AWS CSPM scanner.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--profile")
    p.add_argument("--region", help="AWS region (default us-east-1)")
    p.add_argument("--output", help="where to write the JSON report (default findings.json)")
    p.add_argument("--config", help="JSON config file with region, output and per-check on/off")
    args = p.parse_args()

    cfg = {"region": None, "output": None, "checks": {}}
    if args.config:
        try:
            cfg = config_file.load_config(args.config)
        except config_file.ConfigError as exc:
            sys.exit(f"config error: {exc}")

    region = args.region or cfg.get("region") or "us-east-1"
    output = args.output or cfg.get("output") or "findings.json"
    disabled = sorted(check_id for check_id, enabled in cfg.get("checks", {}).items() if not enabled)
    selected = [(check_id, fn) for check_id, fn in CHECK_FUNCTIONS.items() if check_id not in disabled]

    session = boto3.Session(profile_name=args.profile, region_name=region)

    findings = []
    for check_id, fn in selected:
        try:
            findings += fn(session)
        except ClientError as exc:
            findings.append(finding("ERROR", "INFO", check_id, str(exc)))

    summary = summarise(findings)
    report = {"scanned_at": datetime.now(timezone.utc).isoformat(),
              "region": region, "count": len(findings),
              "summary": summary, "checks_skipped": disabled, "findings": findings}
    with open(output, "w") as f:
        json.dump(report, f, indent=2)
    for x in findings:
        print(f"[{x['severity']}] {x['check']} {x['resource']}: {x['message']}")
    print("severity summary: " + ", ".join(f"{sev}={n}" for sev, n in summary.items()))
    if disabled:
        print(f"checks skipped by config: {', '.join(disabled)}")
    print(f"{len(findings)} finding(s) written to {output}")
    return 1 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
