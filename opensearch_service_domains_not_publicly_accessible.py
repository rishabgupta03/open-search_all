#!/usr/bin/env python3
"""
Control      : Amazon OpenSearch Service domain is not publicly accessible
Description  : Scans all enabled regions, evaluates every OpenSearch domain,
               and determines whether it exposes a public endpoint.

Logic (matches AWS Security Hub control OpenSearch.2 / ES.2 intent):
  1. If the domain has VPCOptions with a VPCId -> it has NO public endpoint
     at all -> COMPLIANT.
  2. If the domain does NOT use a VPC -> it has a public endpoint by
     definition. In that case we inspect the resource-based Access Policy:
       - No policy at all                              -> NON_COMPLIANT
       - A statement with Effect=Allow, Principal="*"
         (or AWS:"*") and NO restricting Condition
         (IpAddress / NotIpAddress / StringEquals /
         ArnEquals / ArnLike)                           -> NON_COMPLIANT
       - Otherwise (principal restricted OR wildcard
         principal scoped down by a condition)          -> COMPLIANT
"""

import boto3
import argparse
import csv
import json
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "OpenSearch Domain - Not Publicly Accessible"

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
    Turns a ClientError/BotoCoreError/ValueError into a short,
    human-readable evidence string in one place, instead of a large
    if/else block at every call site.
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
    if isinstance(e, (BotoCoreError,)):
        return f"AWS connection/config error: {str(e)}"
    return f"Could not evaluate access policy: {str(e)}"


def build_domain_arn(region, account_id, domain_name):
    return f"arn:aws:es:{region}:{account_id}:domain/{domain_name}"


RESTRICTING_CONDITION_KEYS = {"IpAddress", "NotIpAddress", "StringEquals", "ArnEquals", "ArnLike"}


def _principal_is_wildcard(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")
        if aws_principal == "*":
            return True
        if isinstance(aws_principal, list) and "*" in aws_principal:
            return True
    return False


def _policy_allows_public_access(statements):
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        if not _principal_is_wildcard(stmt.get("Principal")):
            continue
        condition = stmt.get("Condition")
        if not condition:
            return True
        if not any(key in condition for key in RESTRICTING_CONDITION_KEYS):
            return True
    return False


def evaluate_domain_public_access(domain_status):
    """
    Returns (status, evidence) for a single domain.
    Raises ValueError if the access policy cannot be parsed, so the
    caller can route it through the same SKIPPED handling as API errors.
    """
    vpc_options = domain_status.get("VPCOptions")
    if vpc_options and vpc_options.get("VPCId"):
        return "COMPLIANT", "Domain is deployed inside a VPC; no public endpoint is exposed"

    policy_str = (domain_status.get("AccessPolicies") or "").strip()
    if not policy_str:
        return "NON_COMPLIANT", "Domain uses a public endpoint and has no access policy restricting access"

    try:
        policy = json.loads(policy_str)
    except (ValueError, TypeError) as e:
        raise ValueError(f"Unable to parse access policy JSON: {e}")

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    if _policy_allows_public_access(statements):
        return "NON_COMPLIANT", "Domain uses a public endpoint with an access policy allowing unrestricted (Principal '*') access"

    return "COMPLIANT", "Domain uses a public endpoint but access policy restricts principals/source IPs"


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

                status, evidence = evaluate_domain_public_access(domain_status)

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

            except (ClientError, BotoCoreError, ValueError) as e:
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
    filename = f"opensearch_public_access_{account_id}_{timestamp}.csv"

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
    parser = argparse.ArgumentParser(description="Audit: OpenSearch Domain Not Publicly Accessible")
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