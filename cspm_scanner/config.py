"""Optional JSON config file for the scanner.

Example `cspm.json`:

    {
      "region": "eu-west-1",
      "output": "findings.json",
      "checks": {"EBS-001": false, "RDS-001": false}
    }

Command-line flags win over the file, and the file wins over the built-in
defaults. Only the check ids the scanner knows about can be listed.
"""
import json

# Check ids the scanner runs; keep in step with cspm_scanner.checks.CHECK_FUNCTIONS.
KNOWN_CHECKS = ("S3-001", "EC2-001", "EBS-001", "RDS-001", "IAM-001", "CT-001")

VALID_KEYS = ("region", "output", "checks")


class ConfigError(Exception):
    """A config file is missing, unreadable, malformed or names something unknown."""


def load_config(path):
    """Load and validate a JSON config file; returns {'region', 'output', 'checks'}."""
    try:
        with open(path) as f:
            raw = json.load(f)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must contain a JSON object")

    unknown = sorted(set(raw) - set(VALID_KEYS))
    if unknown:
        raise ConfigError(f"{path} has unknown key(s): {', '.join(unknown)}")

    checks = raw.get("checks", {})
    if not isinstance(checks, dict):
        raise ConfigError(f"{path}: 'checks' must be an object of check id to true/false")

    for check_id, enabled in checks.items():
        if check_id not in KNOWN_CHECKS:
            raise ConfigError(f"{path}: unknown check id {check_id!r}; known ids: {', '.join(KNOWN_CHECKS)}")
        if not isinstance(enabled, bool):
            raise ConfigError(f"{path}: check {check_id!r} must be true or false")

    return {"region": raw.get("region"), "output": raw.get("output"), "checks": checks}
