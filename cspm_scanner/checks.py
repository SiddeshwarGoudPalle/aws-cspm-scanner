"""Read-only AWS checks. Each takes a boto3 Session and returns findings."""
from botocore.exceptions import ClientError

from cspm_scanner.helpers import finding, pab_is_complete, sg_exposed_ports


def check_s3(session):
    s3 = session.client("s3")
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                cfg = None
            else:
                out.append(finding("S3-001", "INFO", name, "could not read: " + str(e)))
                continue
        if not pab_is_complete(cfg):
            out.append(finding("S3-001", "HIGH", name, "public access block is missing or incomplete"))
    return out


def check_security_groups(session):
    ec2 = session.client("ec2")
    out = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            for port, name in sg_exposed_ports(sg.get("IpPermissions", [])).items():
                sev = "CRITICAL" if port == 0 else "HIGH"
                out.append(finding("EC2-001", sev, sg["GroupId"],
                                   f"{sg.get('GroupName')} allows {name} from the internet"))
    return out


def check_ebs_encryption(session):
    ec2 = session.client("ec2")
    out = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for vol in page["Volumes"]:
            if not vol.get("Encrypted"):
                out.append(finding("EBS-001", "MEDIUM", vol["VolumeId"],
                                   "EBS volume is not encrypted"))
    return out


def check_rds_encryption(session):
    rds = session.client("rds")
    out = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page["DBInstances"]:
            if not db.get("StorageEncrypted"):
                out.append(finding("RDS-001", "MEDIUM", db["DBInstanceIdentifier"],
                                   "RDS instance storage is not encrypted"))
    return out


def check_iam_mfa(session):
    iam = session.client("iam")
    out = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchEntity":
                    continue  # no console password
                raise
            if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                out.append(finding("IAM-001", "HIGH", name, "console user has no MFA device"))
    return out


def check_cloudtrail(session):
    ct = session.client("cloudtrail")
    for t in ct.describe_trails()["trailList"]:
        if t.get("IsMultiRegionTrail") and ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
            return []
    return [finding("CT-001", "HIGH", "account", "no active multi-region CloudTrail trail")]


# Check id -> function, so a config file can turn individual checks off.
CHECK_FUNCTIONS = {
    "S3-001": check_s3,
    "EC2-001": check_security_groups,
    "EBS-001": check_ebs_encryption,
    "RDS-001": check_rds_encryption,
    "IAM-001": check_iam_mfa,
    "CT-001": check_cloudtrail,
}

ALL_CHECKS = tuple(CHECK_FUNCTIONS.values())
