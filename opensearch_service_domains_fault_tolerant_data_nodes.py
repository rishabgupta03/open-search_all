#!/usr/bin/env python3
"""
Control      : Amazon OpenSearch Service domain has at least 3 data nodes
               and Zone Awareness enabled
Description  : Scans all enabled regions, evaluates every OpenSearch domain,
               and determines whether the cluster is provisioned with a
               minimum of 3 data nodes AND has Zone Awareness enabled
               (i.e. is spread across multiple Availability Zones for
               high availability).

Logic:
  describe_domain() returns DomainStatus.ClusterConfig:
    {
      "InstanceType": str,
      "InstanceCount": int,               <- data node count
      "DedicatedMasterEnabled": bool,
      "DedicatedMasterCount": int,        <- separate from data nodes, not counted here
      "ZoneAwarenessEnabled": bool,
      "ZoneAwarenessConfig": {"AvailabilityZoneCount": int},
      ...
    }

  Both conditions must be true for COMPLIANT:
    1. InstanceCount >= 3        (data node count only; dedicated master
                                   nodes are a separate pool and are NOT
                                   counted towards this minimum)
    2. ZoneAwarenessEnabled = True

    - Both conditions met                    -> COMPLIANT
    - Either/both conditions not met         -> NON_COMPLIANT
                                                 (evidence states exactly
                                                 which condition(s) failed)

  Note: When Zone Awareness is enabled, AWS also requires InstanceCount to
  be an even multiple of the AvailabilityZoneCount for balanced node
  distribution across AZs. This is not itself part of the pass/fail logic
  here (the control only asks for >=3 nodes + zone awareness on), but the
  AZ count is surfaced in the evidence for extra context.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "OpenSearch Domain - At Least 3 Data Nodes With Zone Awareness Enabled"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"]
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """
    Turns a ClientError/BotoCoreError into a short, human-readable
    evidence string in one place, instead of a large if/else block
    at every call site.
    """
    if isinstance(e, ClientError):
        code = e.response.get("Error", {}).get("Code", "UnknownError")
        friendly = {
            "AccessDeniedException": "Access denied - insufficient IAM permissions",
            "UnrecognizedClientException": "Invalid or expired credentials",
            "ResourceNotFoundException": "Domain not found (may have been deleted mid-scan)",
            "ThrottlingException": "Request throttled by AWS API",
            "ValidationException": "Invalid request parameters",
        }
        return friendly.get(code, f"AWS Error [{code}]")
    return f"Unexpected error: {str(e)}"


def build_domain_arn(region, account_id, domain_name):
    return f"arn:aws:es:{region}:{account_id}:domain/{domain_name}"


MIN_DATA_NODES = 3


def evaluate_data_nodes_and_zone_awareness(domain_status):
    """
    Returns (status, evidence) for a single domain based on
    ClusterConfig.InstanceCount and ClusterConfig.ZoneAwarenessEnabled.
    """
    cluster_config = domain_status.get("ClusterConfig", {}) or {}
    instance_count = cluster_config.get("InstanceCount", 0)
    zone_awareness_enabled = cluster_config.get("ZoneAwarenessEnabled", False)
    az_count = cluster_config.get("ZoneAwarenessConfig", {}).get("AvailabilityZoneCount", "N/A")

    meets_node_count = instance_count >= MIN_DATA_NODES

    if meets_node_count and zone_awareness_enabled:
        return (
            "COMPLIANT",
            f"Domain has {instance_count} data node(s) with Zone Awareness enabled across {az_count} AZ(s)"
        )

    failures = []
    if not meets_node_count:
        failures.append(f"only {instance_count} data node(s) configured (minimum required: {MIN_DATA_NODES})")
    if not zone_awareness_enabled:
        failures.append("Zone Awareness is not enabled")

    evidence = "Requirement not met: " + "; ".join(failures)
    return "NON_COMPLIANT", evidence


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("opensearch", region_name=region)
            domain_names = [d["DomainName"] for d in client.list_domain_names().get("DomainNames", [])]
        except (ClientError, BotoCoreError) as e:
            skipped += 1
            results.append({
                "Region": region,
                "DomainName": "N/A",
                "DomainArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })
            continue

        if not domain_names:
            continue

        for domain_name in tqdm(domain_names, desc=f"  {region} domains", leave=False):
            domain_arn = build_domain_arn(region, account_id, domain_name)
            try:
                domain_status = client.describe_domain(DomainName=domain_name)["DomainStatus"]
                domain_arn = domain_status.get("ARN", domain_arn)
                total_checked += 1

                status, evidence = evaluate_data_nodes_and_zone_awareness(domain_status)

                if status == "COMPLIANT":
                    compliant += 1
                else:
                    non_compliant += 1

                results.append({
                    "Region": region,
                    "DomainName": domain_name,
                    "DomainArn": domain_arn,
                    "Status": status,
                    "Evidence": evidence
                })

            except (ClientError, BotoCoreError) as e:
                skipped += 1
                results.append({
                    "Region": region,
                    "DomainName": domain_name,
                    "DomainArn": domain_arn,
                    "Status": "SKIPPED",
                    "Evidence": classify_error(e)
                })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def generate_csv(results, account_id):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"opensearch_data_nodes_zone_awareness_{account_id}_{timestamp}.csv"

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Account", "Region", "DomainName", "DomainArn", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({
                "Account": account_id,
                "Region": row["Region"],
                "DomainName": row["DomainName"],
                "DomainArn": row["DomainArn"],
                "Status": row["Status"],
                "Evidence": row["Evidence"]
            })

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description="Audit: OpenSearch Domain At Least 3 Data Nodes With Zone Awareness Enabled")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id_preview = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id_preview}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped, account_id = check_control(session)

    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = generate_csv(results, account_id)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall_status}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()