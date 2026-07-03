x#!/usr/bin/env python3
"""
Control      : Amazon OpenSearch Service domain is updated to the latest
               service software version
Description  : Scans all enabled regions, evaluates every OpenSearch domain,
               and determines whether a newer service software version is
               available and pending, versus the domain already running the
               latest version.

Logic:
  describe_domain() returns DomainStatus.ServiceSoftwareOptions:
    {
      "CurrentVersion": str,
      "NewVersion": str,
      "UpdateAvailable": bool,
      "Cancellable": bool,
      "UpdateStatus": "COMPLETED" | "ELIGIBLE" | "IN_PROGRESS" |
                       "PENDING_UPDATE" | "NOT_ELIGIBLE",
      "Description": str,
      "AutomatedUpdateDate": timestamp,
      "OptionalDeployment": bool
    }

    - ServiceSoftwareOptions missing entirely   -> SKIPPED
                                                    (API did not return version data)
    - UpdateAvailable = True                    -> NON_COMPLIANT
                                                    (domain is behind the latest version)
    - UpdateAvailable = False                   -> COMPLIANT
                                                    (domain already runs the latest version)

  The evidence field includes CurrentVersion, NewVersion (when behind), and
  UpdateStatus so the reviewer can see exactly what's pending and whether
  AWS has already scheduled an automated update.
"""

import boto3
import argparse
import csv
from datetime import datetime
from tqdm import tqdm
from botocore.exceptions import ClientError, BotoCoreError

CONTROL_NAME = "OpenSearch Domain - Updated to Latest Service Software Version"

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


def evaluate_service_software_version(domain_status):
    """
    Returns (status, evidence) for a single domain based on
    ServiceSoftwareOptions.UpdateAvailable.
    """
    sso = domain_status.get("ServiceSoftwareOptions")
    if not sso:
        return "SKIPPED", "ServiceSoftwareOptions not returned by the API for this domain"

    current_version = sso.get("CurrentVersion", "Unknown")
    new_version = sso.get("NewVersion", "N/A")
    update_status = sso.get("UpdateStatus", "Unknown")
    update_available = sso.get("UpdateAvailable", False)

    if update_available:
        return (
            "NON_COMPLIANT",
            f"Update available - currently running {current_version}, latest is {new_version} "
            f"(UpdateStatus: {update_status})"
        )

    return "COMPLIANT", f"Domain is running the latest available service software version ({current_version})"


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

                status, evidence = evaluate_service_software_version(domain_status)

                if status == "COMPLIANT":
                    compliant += 1
                elif status == "NON_COMPLIANT":
                    non_compliant += 1
                else:
                    skipped += 1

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
    filename = f"opensearch_service_software_version_{account_id}_{timestamp}.csv"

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
    parser = argparse.ArgumentParser(description="Audit: OpenSearch Domain Updated to Latest Service Software Version")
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