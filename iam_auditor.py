"""
AWS IAM Security Auditor
========================
Scans your AWS account for common IAM security misconfigurations
and generates a detailed security report.

Author: Your Name
GitHub: github.com/yourusername
"""

import boto3
import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError, NoCredentialsError


# ─────────────────────────────────────────────
# COLORS for terminal output
# ─────────────────────────────────────────────
class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    BOLD = '\033[1m'
    RESET = '\033[0m'

def passed(msg): print(f"  {Colors.GREEN}[PASS]{Colors.RESET} {msg}")
def failed(msg): print(f"  {Colors.RED}[FAIL]{Colors.RESET} {msg}")
def warning(msg): print(f"  {Colors.YELLOW}[WARN]{Colors.RESET} {msg}")
def info(msg):   print(f"  {Colors.BLUE}[INFO]{Colors.RESET} {msg}")


# ─────────────────────────────────────────────
# CHECK 1: MFA on all IAM users
# ─────────────────────────────────────────────
def check_mfa(iam_client):
    print(f"\n{Colors.BOLD}[1] Checking MFA status for all IAM users...{Colors.RESET}")
    results = {"passed": [], "failed": []}

    users = iam_client.list_users()["Users"]

    if not users:
        info("No IAM users found in this account.")
        return results

    for user in users:
        username = user["UserName"]
        mfa_devices = iam_client.list_mfa_devices(UserName=username)["MFADevices"]
        if mfa_devices:
            passed(f"User '{username}' has MFA enabled.")
            results["passed"].append(username)
        else:
            failed(f"User '{username}' does NOT have MFA enabled!")
            results["failed"].append(username)

    return results


# ─────────────────────────────────────────────
# CHECK 2: Root account MFA & usage
# ─────────────────────────────────────────────
def check_root_account(iam_client):
    print(f"\n{Colors.BOLD}[2] Checking root account security...{Colors.RESET}")
    results = {"root_mfa": False, "root_used_recently": False}

    try:
        summary = iam_client.get_account_summary()["SummaryMap"]

        if summary.get("AccountMFAEnabled", 0) == 1:
            passed("Root account has MFA enabled.")
            results["root_mfa"] = True
        else:
            failed("Root account does NOT have MFA enabled! This is critical.")

        # Check root account last used via credential report
        iam_client.generate_credential_report()
        import time
        time.sleep(2)
        report = iam_client.get_credential_report()
        report_content = report["Content"].decode("utf-8").splitlines()
        headers = report_content[0].split(",")

        for line in report_content[1:]:
            fields = dict(zip(headers, line.split(",")))
            if fields.get("user") == "<root_account>":
                last_used = fields.get("password_last_used", "N/A")
                if last_used == "N/A" or last_used == "no_information":
                    passed("Root account has never been used for console login.")
                else:
                    warning(f"Root account was last used on: {last_used}")
                    results["root_used_recently"] = True

    except ClientError as e:
        warning(f"Could not fully check root account: {e}")

    return results


# ─────────────────────────────────────────────
# CHECK 3: Password Policy
# ─────────────────────────────────────────────
def check_password_policy(iam_client):
    print(f"\n{Colors.BOLD}[3] Checking account password policy...{Colors.RESET}")
    results = {}

    try:
        policy = iam_client.get_account_password_policy()["PasswordPolicy"]

        min_length = policy.get("MinimumPasswordLength", 0)
        if min_length >= 12:
            passed(f"Minimum password length is {min_length} characters (recommended: 12+).")
            results["min_length"] = True
        else:
            failed(f"Minimum password length is only {min_length} characters. Set to 12 or more.")
            results["min_length"] = False

        checks = [
            ("RequireUppercaseCharacters", "Requires uppercase letters"),
            ("RequireLowercaseCharacters", "Requires lowercase letters"),
            ("RequireNumbers",             "Requires numbers"),
            ("RequireSymbols",             "Requires symbols"),
            ("PreventPasswordReuse",       "Prevents password reuse"),
        ]

        for key, label in checks:
            if policy.get(key):
                passed(f"{label}: enabled.")
                results[key] = True
            else:
                failed(f"{label}: NOT enabled.")
                results[key] = False

    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            failed("No password policy is set for this account!")
        else:
            warning(f"Could not retrieve password policy: {e}")

    return results


# ─────────────────────────────────────────────
# CHECK 4: Users with admin access
# ─────────────────────────────────────────────
def check_admin_users(iam_client):
    print(f"\n{Colors.BOLD}[4] Checking for users with AdministratorAccess...{Colors.RESET}")
    admin_users = []

    users = iam_client.list_users()["Users"]

    for user in users:
        username = user["UserName"]

        # Check directly attached policies
        attached = iam_client.list_attached_user_policies(UserName=username)["AttachedPolicies"]
        for policy in attached:
            if policy["PolicyName"] == "AdministratorAccess":
                warning(f"User '{username}' has AdministratorAccess directly attached.")
                admin_users.append(username)

        # Check group memberships
        groups = iam_client.list_groups_for_user(UserName=username)["Groups"]
        for group in groups:
            group_policies = iam_client.list_attached_group_policies(
                GroupName=group["GroupName"]
            )["AttachedPolicies"]
            for policy in group_policies:
                if policy["PolicyName"] == "AdministratorAccess":
                    warning(f"User '{username}' has AdministratorAccess via group '{group['GroupName']}'.")
                    if username not in admin_users:
                        admin_users.append(username)

    if not admin_users:
        passed("No users found with AdministratorAccess.")

    return admin_users


# ─────────────────────────────────────────────
# CHECK 5: Inactive users (never logged in)
# ─────────────────────────────────────────────
def check_inactive_users(iam_client):
    print(f"\n{Colors.BOLD}[5] Checking for inactive IAM users...{Colors.RESET}")
    inactive = []

    users = iam_client.list_users()["Users"]

    for user in users:
        username = user["UserName"]
        password_last_used = user.get("PasswordLastUsed")

        if password_last_used is None:
            warning(f"User '{username}' has NEVER logged into the console.")
            inactive.append(username)
        else:
            days_since = (datetime.now(timezone.utc) - password_last_used).days
            if days_since > 90:
                warning(f"User '{username}' last logged in {days_since} days ago (inactive).")
                inactive.append(username)
            else:
                passed(f"User '{username}' is active (last login: {days_since} days ago).")

    return inactive


# ─────────────────────────────────────────────
# GENERATE REPORT
# ─────────────────────────────────────────────
def generate_report(mfa_results, root_results, password_results, admin_users, inactive_users):
    print(f"\n{'='*55}")
    print(f"{Colors.BOLD}           AWS IAM SECURITY AUDIT REPORT{Colors.RESET}")
    print(f"{'='*55}")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    total_checks = 0
    passed_checks = 0

    # MFA
    total_checks += 1
    if not mfa_results["failed"]:
        passed_checks += 1
        print(f"{Colors.GREEN}[PASS]{Colors.RESET} MFA: All users have MFA enabled.")
    else:
        print(f"{Colors.RED}[FAIL]{Colors.RESET} MFA: {len(mfa_results['failed'])} user(s) missing MFA: {', '.join(mfa_results['failed'])}")

    # Root
    total_checks += 1
    if root_results.get("root_mfa"):
        passed_checks += 1
        print(f"{Colors.GREEN}[PASS]{Colors.RESET} Root: MFA is enabled on root account.")
    else:
        print(f"{Colors.RED}[FAIL]{Colors.RESET} Root: MFA is NOT enabled on root account!")

    # Password policy
    total_checks += 1
    policy_ok = all(v for v in password_results.values()) if password_results else False
    if policy_ok:
        passed_checks += 1
        print(f"{Colors.GREEN}[PASS]{Colors.RESET} Password Policy: All requirements met.")
    else:
        print(f"{Colors.RED}[FAIL]{Colors.RESET} Password Policy: Some requirements not met.")

    # Admin users
    total_checks += 1
    if not admin_users:
        passed_checks += 1
        print(f"{Colors.GREEN}[PASS]{Colors.RESET} Admin Access: No unexpected admin users found.")
    else:
        print(f"{Colors.YELLOW}[WARN]{Colors.RESET} Admin Access: {len(admin_users)} admin user(s): {', '.join(admin_users)}")

    # Inactive users
    total_checks += 1
    if not inactive_users:
        passed_checks += 1
        print(f"{Colors.GREEN}[PASS]{Colors.RESET} Inactive Users: No inactive users found.")
    else:
        print(f"{Colors.YELLOW}[WARN]{Colors.RESET} Inactive Users: {len(inactive_users)} inactive user(s) found.")

    # Score
    score = int((passed_checks / total_checks) * 100)
    print(f"\n{'─'*55}")
    print(f"  Security Score: {Colors.BOLD}{score}/100{Colors.RESET}", end="  ")
    if score == 100:
        print(f"{Colors.GREEN}Excellent!{Colors.RESET}")
    elif score >= 70:
        print(f"{Colors.YELLOW}Needs Improvement{Colors.RESET}")
    else:
        print(f"{Colors.RED}Critical Issues Found{Colors.RESET}")
    print(f"{'─'*55}\n")

    # Save JSON report
    report_data = {
        "generated_at": datetime.now().isoformat(),
        "score": score,
        "mfa_failures": mfa_results["failed"],
        "root_mfa_enabled": root_results.get("root_mfa", False),
        "password_policy": password_results,
        "admin_users": admin_users,
        "inactive_users": inactive_users,
    }

    with open("iam_security_report.json", "w") as f:
        json.dump(report_data, f, indent=2)

    print(f"  Full report saved to: {Colors.BLUE}iam_security_report.json{Colors.RESET}\n")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main():
    print(f"\n{Colors.BOLD}{'='*55}{Colors.RESET}")
    print(f"{Colors.BOLD}        AWS IAM Security Auditor v1.0{Colors.RESET}")
    print(f"{Colors.BOLD}{'='*55}{Colors.RESET}")
    print("  Connecting to AWS...\n")

    try:
        iam_client = boto3.client("iam")
        # Test connection
        iam_client.get_account_summary()
        passed("Successfully connected to AWS.")
    except NoCredentialsError:
        print(f"\n{Colors.RED}ERROR: AWS credentials not found!{Colors.RESET}")
        print("  Please configure your credentials by running:")
        print("  aws configure\n")
        return
    except ClientError as e:
        print(f"\n{Colors.RED}ERROR: {e}{Colors.RESET}\n")
        return

    # Run all checks
    mfa_results      = check_mfa(iam_client)
    root_results     = check_root_account(iam_client)
    password_results = check_password_policy(iam_client)
    admin_users      = check_admin_users(iam_client)
    inactive_users   = check_inactive_users(iam_client)

    # Generate report
    generate_report(mfa_results, root_results, password_results, admin_users, inactive_users)


if __name__ == "__main__":
    main()
