"""Pure helpers: finding shape and rule logic with no AWS calls."""

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                   1433: "MSSQL", 6379: "Redis", 27017: "MongoDB"}
PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

# check id -> short title
CHECKS = {
    "S3-001": "bucket without a full public access block",
    "EC2-001": "security group open to the internet on a sensitive port",
    "EBS-001": "EBS volume without encryption at rest",
    "RDS-001": "RDS instance without storage encryption",
    "IAM-001": "console user without MFA",
    "CT-001": "no active multi-region CloudTrail trail",
}


def finding(check, severity, resource, message):
    return {"check": check, "severity": severity, "resource": resource, "message": message}


def pab_is_complete(cfg):
    """True only if all four public access block settings are enabled."""
    return bool(cfg) and all(cfg.get(k) for k in PAB_KEYS)


def sg_exposed_ports(permissions):
    """Return {port: name} of sensitive ports a rule set exposes to the internet."""
    exposed = {}
    for perm in permissions:
        open_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
        open_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
        if not (open_v4 or open_v6):
            continue
        if perm.get("IpProtocol") == "-1":
            return {0: "ALL TRAFFIC"}
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        if lo is None or hi is None:
            continue
        for port, name in SENSITIVE_PORTS.items():
            if lo <= port <= hi:
                exposed[port] = name
    return exposed
