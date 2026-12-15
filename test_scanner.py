import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from cspm_scanner import (
    check_cloudtrail,
    check_ebs_encryption,
    check_iam_mfa,
    check_rds_encryption,
    check_s3,
    check_security_groups,
    cli,
    finding,
    pab_is_complete,
    sg_exposed_ports,
)
from cspm_scanner import config as config_mod


def run_main(func, argv):
    """Run a CLI main() with a patched argv, capturing stdout."""
    out = io.StringIO()
    with patch.object(sys, "argv", argv), contextlib.redirect_stdout(out):
        rc = func()
    return rc, out.getvalue()


FULL_PAB = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "boom"}}, "TestOp")


def session_with(**clients):
    """A boto3 Session stand-in: session.client(name) returns clients[name]."""
    session = MagicMock()
    session.client.side_effect = lambda name: clients[name]
    return session


class FakeS3:
    """pab_map: bucket name -> config dict, None (missing), or an exception."""

    def __init__(self, pab_map):
        self.pab_map = pab_map

    def list_buckets(self):
        return {"Buckets": [{"Name": n} for n in self.pab_map]}

    def get_public_access_block(self, Bucket):
        value = self.pab_map[Bucket]
        if isinstance(value, Exception):
            raise value
        if value is None:
            raise client_error("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": value}


class FakeEC2:
    def __init__(self, security_groups, volumes=None):
        self.security_groups = security_groups
        self.volumes = volumes or []

    def get_paginator(self, name):
        paginator = MagicMock()
        if name == "describe_security_groups":
            paginator.paginate.return_value = [{"SecurityGroups": self.security_groups}]
        elif name == "describe_volumes":
            paginator.paginate.return_value = [{"Volumes": self.volumes}]
        else:
            raise AssertionError(name)
        return paginator


class FakeRDS:
    def __init__(self, instances):
        self.instances = instances

    def get_paginator(self, name):
        assert name == "describe_db_instances"
        paginator = MagicMock()
        paginator.paginate.return_value = [{"DBInstances": self.instances}]
        return paginator


class FakeIAM:
    def __init__(self, users, console_users, mfa_users):
        self.users = users
        self.console_users = console_users
        self.mfa_users = mfa_users

    def get_paginator(self, name):
        assert name == "list_users"
        paginator = MagicMock()
        paginator.paginate.return_value = [{"Users": [{"UserName": u} for u in self.users]}]
        return paginator

    def get_login_profile(self, UserName):
        if UserName not in self.console_users:
            raise client_error("NoSuchEntity")
        return {"LoginProfile": {"UserName": UserName}}

    def list_mfa_devices(self, UserName):
        has_mfa = UserName in self.mfa_users
        return {"MFADevices": [{"SerialNumber": "arn"}] if has_mfa else []}


class FakeCloudTrail:
    def __init__(self, trails, logging_arns):
        self.trails = trails
        self.logging_arns = logging_arns

    def describe_trails(self):
        return {"trailList": self.trails}

    def get_trail_status(self, Name):
        return {"IsLogging": Name in self.logging_arns}


class PureFunctionTests(unittest.TestCase):
    def test_finding_shape(self):
        f = finding("S3-001", "HIGH", "bucket", "message")
        self.assertEqual(f, {"check": "S3-001", "severity": "HIGH",
                             "resource": "bucket", "message": "message"})

    def test_pab(self):
        full = dict(FULL_PAB)
        self.assertTrue(pab_is_complete(full))
        self.assertFalse(pab_is_complete({**full, "BlockPublicPolicy": False}))
        self.assertFalse(pab_is_complete(None))
        self.assertFalse(pab_is_complete({}))

    def test_sg_ssh_open(self):
        perms = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                  "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        self.assertEqual(sg_exposed_ports(perms), {22: "SSH"})

    def test_sg_private_ok(self):
        perms = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                  "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]
        self.assertEqual(sg_exposed_ports(perms), {})

    def test_sg_all_traffic(self):
        perms = [{"IpProtocol": "-1", "IpRanges": [],
                  "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]
        self.assertEqual(sg_exposed_ports(perms), {0: "ALL TRAFFIC"})

    def test_sg_port_range_covers_sensitive(self):
        perms = [{"IpProtocol": "tcp", "FromPort": 1, "ToPort": 65535,
                  "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        exposed = sg_exposed_ports(perms)
        self.assertIn(22, exposed)
        self.assertIn(3389, exposed)

    def test_sg_open_but_not_sensitive(self):
        perms = [{"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
                  "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        self.assertEqual(sg_exposed_ports(perms), {})

    def test_sg_missing_ports_skipped(self):
        perms = [{"IpProtocol": "icmp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        self.assertEqual(sg_exposed_ports(perms), {})


class CheckS3Tests(unittest.TestCase):
    def test_secure_bucket_no_finding(self):
        session = session_with(s3=FakeS3({"good": dict(FULL_PAB)}))
        self.assertEqual(check_s3(session), [])

    def test_missing_pab_is_high(self):
        session = session_with(s3=FakeS3({"open": None}))
        out = check_s3(session)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "HIGH")
        self.assertEqual(out[0]["check"], "S3-001")

    def test_partial_pab_is_high(self):
        session = session_with(s3=FakeS3({"half": {**FULL_PAB, "IgnorePublicAcls": False}}))
        self.assertEqual(len(check_s3(session)), 1)

    def test_unreadable_bucket_is_info(self):
        session = session_with(s3=FakeS3({"locked": client_error("AccessDenied")}))
        out = check_s3(session)
        self.assertEqual(out[0]["severity"], "INFO")


class CheckSecurityGroupTests(unittest.TestCase):
    def test_open_ssh_flagged_high(self):
        sgs = [{"GroupId": "sg-1", "GroupName": "web",
                "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                   "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]
        out = check_security_groups(session_with(ec2=FakeEC2(sgs)))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "HIGH")
        self.assertEqual(out[0]["resource"], "sg-1")

    def test_all_traffic_is_critical(self):
        sgs = [{"GroupId": "sg-2", "GroupName": "bad",
                "IpPermissions": [{"IpProtocol": "-1",
                                   "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]
        out = check_security_groups(session_with(ec2=FakeEC2(sgs)))
        self.assertEqual(out[0]["severity"], "CRITICAL")

    def test_clean_sg_no_findings(self):
        sgs = [{"GroupId": "sg-3", "GroupName": "internal", "IpPermissions": []}]
        self.assertEqual(check_security_groups(session_with(ec2=FakeEC2(sgs))), [])


class CheckEbsEncryptionTests(unittest.TestCase):
    def test_unencrypted_volume_flagged_medium(self):
        ec2 = FakeEC2([], volumes=[{"VolumeId": "vol-1", "Encrypted": False}])
        out = check_ebs_encryption(session_with(ec2=ec2))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["check"], "EBS-001")
        self.assertEqual(out[0]["severity"], "MEDIUM")
        self.assertEqual(out[0]["resource"], "vol-1")

    def test_encrypted_volume_skipped(self):
        ec2 = FakeEC2([], volumes=[{"VolumeId": "vol-2", "Encrypted": True}])
        self.assertEqual(check_ebs_encryption(session_with(ec2=ec2)), [])


class CheckRdsEncryptionTests(unittest.TestCase):
    def test_unencrypted_instance_flagged_medium(self):
        rds = FakeRDS([{"DBInstanceIdentifier": "db-1", "StorageEncrypted": False}])
        out = check_rds_encryption(session_with(rds=rds))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["check"], "RDS-001")
        self.assertEqual(out[0]["severity"], "MEDIUM")
        self.assertEqual(out[0]["resource"], "db-1")

    def test_encrypted_instance_skipped(self):
        rds = FakeRDS([{"DBInstanceIdentifier": "db-2", "StorageEncrypted": True}])
        self.assertEqual(check_rds_encryption(session_with(rds=rds)), [])


class CheckIamMfaTests(unittest.TestCase):
    def test_console_user_without_mfa_flagged(self):
        iam = FakeIAM(users=["alice", "bob", "carol"],
                      console_users={"alice", "bob"}, mfa_users={"bob"})
        out = check_iam_mfa(session_with(iam=iam))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["resource"], "alice")
        self.assertEqual(out[0]["check"], "IAM-001")

    def test_all_covered_no_findings(self):
        iam = FakeIAM(users=["alice"], console_users={"alice"}, mfa_users={"alice"})
        self.assertEqual(check_iam_mfa(session_with(iam=iam)), [])

    def test_other_client_error_raises(self):
        iam = FakeIAM(users=["alice"], console_users={"alice"}, mfa_users=set())
        iam.get_login_profile = MagicMock(side_effect=client_error("AccessDenied"))
        with self.assertRaises(ClientError):
            check_iam_mfa(session_with(iam=iam))


class CheckCloudTrailTests(unittest.TestCase):
    def test_active_multi_region_trail_ok(self):
        trails = [{"TrailARN": "arn:1", "IsMultiRegionTrail": True}]
        ct = FakeCloudTrail(trails, logging_arns={"arn:1"})
        self.assertEqual(check_cloudtrail(session_with(cloudtrail=ct)), [])

    def test_multi_region_but_not_logging(self):
        trails = [{"TrailARN": "arn:1", "IsMultiRegionTrail": True}]
        ct = FakeCloudTrail(trails, logging_arns=set())
        self.assertEqual(len(check_cloudtrail(session_with(cloudtrail=ct))), 1)

    def test_no_trails_flagged(self):
        ct = FakeCloudTrail([], logging_arns=set())
        out = check_cloudtrail(session_with(cloudtrail=ct))
        self.assertEqual(out[0]["check"], "CT-001")


class MainTests(unittest.TestCase):
    def test_main_writes_report_and_exit_codes(self):
        fake_session = session_with(
            s3=FakeS3({"open": None}),
            ec2=FakeEC2([]),
            rds=FakeRDS([]),
            iam=FakeIAM(users=[], console_users=set(), mfa_users=set()),
            cloudtrail=FakeCloudTrail([], logging_arns=set()),
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "findings.json")
            argv = ["scanner.py", "--output", out_path, "--region", "eu-west-1"]
            with patch.object(sys, "argv", argv), \
                 patch.object(cli.boto3, "Session", return_value=fake_session):
                rc = cli.main()
            self.assertEqual(rc, 1)  # HIGH findings present
            with open(out_path) as f:
                report = json.load(f)
            self.assertEqual(report["region"], "eu-west-1")
            self.assertEqual(report["count"], len(report["findings"]))
            self.assertTrue(report["findings"])

    def test_main_clean_account_exit_zero(self):
        fake_session = session_with(
            s3=FakeS3({}),
            ec2=FakeEC2([]),
            rds=FakeRDS([]),
            iam=FakeIAM(users=[], console_users=set(), mfa_users=set()),
            cloudtrail=FakeCloudTrail(
                [{"TrailARN": "arn:1", "IsMultiRegionTrail": True}],
                logging_arns={"arn:1"}),
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "findings.json")
            argv = ["scanner.py", "--output", out_path]
            with patch.object(sys, "argv", argv), \
                 patch.object(cli.boto3, "Session", return_value=fake_session):
                rc = cli.main()
            self.assertEqual(rc, 0)
            with open(out_path) as f:
                self.assertEqual(json.load(f)["count"], 0)

    def test_main_client_error_becomes_info_finding(self):
        broken = MagicMock()
        broken.client.side_effect = client_error("AccessDenied")
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "findings.json")
            argv = ["scanner.py", "--output", out_path]
            with patch.object(sys, "argv", argv), \
                 patch.object(cli.boto3, "Session", return_value=broken):
                rc = cli.main()
            self.assertEqual(rc, 0)  # INFO-only findings
            with open(out_path) as f:
                checks = {x["check"] for x in json.load(f)["findings"]}
            self.assertEqual(checks, {"ERROR"})


class SummariseTests(unittest.TestCase):
    def test_empty_report_has_every_severity_at_zero(self):
        self.assertEqual(cli.summarise([]),
                         {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0})

    def test_counts_grouped_by_severity(self):
        findings = [finding("S3-001", "HIGH", "b", "m"),
                    finding("CT-001", "HIGH", "account", "m"),
                    finding("EBS-001", "MEDIUM", "vol", "m"),
                    finding("ERROR", "INFO", "S3-001", "m")]
        summary = cli.summarise(findings)
        self.assertEqual(summary["HIGH"], 2)
        self.assertEqual(summary["MEDIUM"], 1)
        self.assertEqual(summary["INFO"], 1)
        self.assertEqual(summary["CRITICAL"], 0)

    def test_unknown_severity_is_counted(self):
        summary = cli.summarise([{"check": "X", "severity": "WEIRD", "resource": "r", "message": "m"}])
        self.assertEqual(summary["WEIRD"], 1)


class ConfigFileTests(unittest.TestCase):
    def write(self, tmp, text):
        path = os.path.join(tmp, "cspm.json")
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_full_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.load_config(
                self.write(tmp, '{"region": "eu-west-1", "output": "out.json", "checks": {"EBS-001": false}}'))
        self.assertEqual(cfg, {"region": "eu-west-1", "output": "out.json", "checks": {"EBS-001": False}})

    def test_empty_object_gives_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.load_config(self.write(tmp, "{}"))
        self.assertEqual(cfg, {"region": None, "output": None, "checks": {}})

    def test_unknown_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, '{"regions": "eu-west-1"}')
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(path)

    def test_unknown_check_id_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, '{"checks": {"S3-999": true}}')
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(path)

    def test_non_boolean_check_value_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, '{"checks": {"S3-001": "yes"}}')
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(path)

    def test_invalid_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "{not json")
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(path)

    def test_missing_file_rejected(self):
        with self.assertRaises(config_mod.ConfigError):
            config_mod.load_config("/nonexistent/cspm.json")

    def test_non_object_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "[]")
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(path)

    def test_checks_must_be_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, '{"checks": []}')
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(path)


class CliConfigTests(unittest.TestCase):
    def write_config(self, tmp, text):
        path = os.path.join(tmp, "cspm.json")
        with open(path, "w") as f:
            f.write(text)
        return path

    def clean_session(self, buckets=None):
        return session_with(
            s3=FakeS3(buckets if buckets is not None else {}),
            ec2=FakeEC2([]),
            rds=FakeRDS([]),
            iam=FakeIAM(users=[], console_users=set(), mfa_users=set()),
            cloudtrail=FakeCloudTrail([{"TrailARN": "arn:1", "IsMultiRegionTrail": True}], {"arn:1"}),
        )

    def test_config_disables_a_check(self):
        fake = self.clean_session({"open-bucket": None})  # would be an S3-001 HIGH
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.write_config(tmp, '{"checks": {"S3-001": false}}')
            out_path = os.path.join(tmp, "findings.json")
            with patch.object(cli.boto3, "Session", return_value=fake):
                rc, out = run_main(cli.main, ["scanner.py", "--config", cfg, "--output", out_path])
            with open(out_path) as f:
                report = json.load(f)
        self.assertEqual(rc, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["checks_skipped"], ["S3-001"])
        self.assertIn("checks skipped by config: S3-001", out)

    def test_enabled_check_still_runs(self):
        fake = self.clean_session({"open-bucket": None})
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.write_config(tmp, '{"checks": {"S3-001": true}}')
            out_path = os.path.join(tmp, "findings.json")
            with patch.object(cli.boto3, "Session", return_value=fake):
                rc, _ = run_main(cli.main, ["scanner.py", "--config", cfg, "--output", out_path])
            with open(out_path) as f:
                report = json.load(f)
        self.assertEqual(rc, 1)
        self.assertEqual(report["summary"]["HIGH"], 1)
        self.assertEqual(report["checks_skipped"], [])

    def test_config_supplies_region_and_output(self):
        fake = self.clean_session()
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "from-config.json")
            cfg = self.write_config(tmp, json.dumps({"region": "eu-central-1", "output": out_path}))
            with patch.object(cli.boto3, "Session", return_value=fake):
                rc, out = run_main(cli.main, ["scanner.py", "--config", cfg])
            self.assertTrue(os.path.exists(out_path))
            with open(out_path) as f:
                report = json.load(f)
        self.assertEqual(rc, 0)
        self.assertEqual(report["region"], "eu-central-1")
        self.assertIn("severity summary:", out)
        self.assertEqual(report["summary"]["HIGH"], 0)

    def test_cli_flags_override_config(self):
        fake = self.clean_session()
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "cli.json")
            cfg = self.write_config(tmp, '{"region": "eu-central-1", "output": "ignored.json"}')
            with patch.object(cli.boto3, "Session", return_value=fake):
                run_main(cli.main, ["scanner.py", "--config", cfg,
                                    "--region", "us-west-2", "--output", out_path])
            with open(out_path) as f:
                report = json.load(f)
        self.assertEqual(report["region"], "us-west-2")

    def test_bad_config_exits_without_writing_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.write_config(tmp, '{"nope": 1}')
            out_path = os.path.join(tmp, "never.json")
            with self.assertRaises(SystemExit):
                run_main(cli.main, ["scanner.py", "--config", cfg, "--output", out_path])
            self.assertFalse(os.path.exists(out_path))


if __name__ == "__main__":
    unittest.main()
