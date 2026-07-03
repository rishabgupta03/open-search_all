#!/usr/bin/env python3
"""
Control : Amazon OpenSearch Service domain has either Amazon Cognito
          or SAML authentication enabled for Kibana / OpenSearch Dashboards.

Usage:
    python3 opensearch_cognito_saml_auth_check.py [-R ROLE_ARN]
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError, EndpointConnectionError

CONTROL_NAME = "OpenSearch Domain - Cognito or SAML Auth Enabled for Dashboards"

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
    Compact, single-purpose error classifier.
    Returns a short human-readable reason instead of dumping raw exceptions.
    """
    if isinstance(e, EndpointConnectionError):
        return "Region endpoint not reachable"
    code = e.response.get("Error", {}).get("Code", "Unknown")
    if code in ("AccessDeniedException", "UnauthorizedOperation", "AccessDenied"):
        return "Access denied for OpenSearch API in this region"
    if code in ("ResourceNotFoundException",):
        return "Domain not found (may have been deleted mid-scan)"
    if code in ("ThrottlingException",):
        return "Throttled by AWS API"
    return f"API error: {code}"


def is_auth_enabled(domain_status):
    """
    Returns (compliant: bool, evidence: str) based on Cognito / SAML config.
    """
    cognito_enabled = domain_status.get("CognitoOptions", {}).get("Enabled", False)

    adv_sec = domain_status.get("AdvancedSecurityOptions", {}) or {}
    saml_enabled = adv_sec.get("SAMLOptions", {}).get("Enabled", False)

    if cognito_enabled and saml_enabled:
        return True, "Both Cognito and SAML authentication are enabled for Dashboards"
    if cognito_enabled:
        return True, "Amazon Cognito authentication is enabled for Dashboards"
    if saml_enabled:
        return True, "SAML authentication is enabled for Dashboards"
    return False, "Neither Cognito nor SAML authentication is enabled for Dashboards"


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
            domain_list = client.list_domain_names().get("DomainNames", [])
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            results.append({
                "Region": region,
                "DomainName": "N/A",
                "DomainArn": "N/A",
                "Status": "SKIPPED",
                "Evidence": classify_error(e)
            })
            continue

        if not domain_list:
            continue  # no domains in this region - nothing to check, not a skip

        domain_names = [d["DomainName"] for d in domain_list]

        try:
            desc = client.describe_domains(DomainNames=domain_names)
            domain_statuses = desc.get("DomainStatusList", [])
        except (ClientError, EndpointConnectionError) as e:
            skipped += len(domain_names)
            reason = classify_error(e)
            for name in domain_names:
                results.append({
                    "Region": region,
                    "DomainName": name,
                    "DomainArn": "N/A",
                    "Status": "SKIPPED",
                    "Evidence": reason
                })
            continue

        for ds in tqdm(domain_statuses, desc=f"  {region} domains", leave=False):
            total_checked += 1
            domain_name = ds.get("DomainName", "N/A")
            domain_arn = ds.get("ARN", "N/A")

            compliant_flag, evidence = is_auth_enabled(ds)

            if compliant_flag:
                status = "COMPLIANT"
                compliant += 1
            else:
                status = "NON_COMPLIANT"
                non_compliant += 1

            results.append({
                "Region": region,
                "DomainName": domain_name,
                "DomainArn": domain_arn,
                "Status": status,
                "Evidence": evidence
            })

    return results, total_checked, compliant, non_compliant, skipped, account_id


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"opensearch_cognito_saml_auth_{account_id}.csv"
    fieldnames = ["Account", "Region", "DomainName", "DomainArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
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
    parser = argparse.ArgumentParser(description="Check OpenSearch Cognito/SAML auth control")
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)

    (results, total_checked, compliant,
     non_compliant, skipped, account_id) = check_control(session)

    overall_status = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"

    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL      : {CONTROL_NAME}")
    print(f"ACCOUNT      : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall_status}")
    print("=" * 60)
    print(f"CSV Report Generated: {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()