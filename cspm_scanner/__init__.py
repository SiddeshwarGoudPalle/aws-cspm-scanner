"""Small read-only AWS CSPM scanner package.

Checks:
  S3-001  bucket without a full public access block
  EC2-001 security group open to 0.0.0.0/0 or ::/0 on a sensitive port
  EBS-001 EBS volume without encryption at rest
  RDS-001 RDS instance without storage encryption
  IAM-001 console user without MFA
  CT-001  no active multi-region CloudTrail trail
"""
from cspm_scanner.checks import (
                                 check_cloudtrail,
                                 check_ebs_encryption,
                                 check_iam_mfa,
                                 check_rds_encryption,
                                 check_s3,
                                 check_security_groups,
)
from cspm_scanner.helpers import CHECKS, SENSITIVE_PORTS, finding, pab_is_complete, sg_exposed_ports

__all__ = [
    "CHECKS",
    "SENSITIVE_PORTS",
    "check_cloudtrail",
    "check_ebs_encryption",
    "check_iam_mfa",
    "check_rds_encryption",
    "check_s3",
    "check_security_groups",
    "finding",
    "pab_is_complete",
    "sg_exposed_ports",
]
