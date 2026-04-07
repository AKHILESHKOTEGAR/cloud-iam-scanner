<<<<<<< HEAD
# 🔐 AWS IAM Security Auditor

A Python tool that scans your AWS account for common IAM (Identity and Access Management) security misconfigurations and generates a detailed security report.

Built as part of a hands-on cloud security learning project.

---

## 📋 What It Checks

| Check | Description |
|-------|-------------|
| 🔑 MFA Status | Detects IAM users without Multi-Factor Authentication |
| 👑 Root Account | Verifies root account has MFA and is not actively used |
| 🔒 Password Policy | Audits strength requirements (length, symbols, reuse) |
| 🛡️ Admin Access | Lists all users with AdministratorAccess permissions |
| 💤 Inactive Users | Flags accounts unused for 90+ days |

---

## 📸 Sample Output

```
=======================================================
        AWS IAM Security Auditor v1.0
=======================================================
  Connecting to AWS...

  [PASS] Successfully connected to AWS.

[1] Checking MFA status for all IAM users...
  [PASS] User 'admin-akhilesh' has MFA enabled.
  [FAIL] User 'readonly-test' does NOT have MFA enabled!

[2] Checking root account security...
  [PASS] Root account has MFA enabled.
  [PASS] Root account has never been used for console login.

[3] Checking account password policy...
  [PASS] Minimum password length is 12 characters.
  [PASS] Requires uppercase letters: enabled.
  [FAIL] Requires symbols: NOT enabled.

[4] Checking for users with AdministratorAccess...
  [WARN] User 'admin-akhilesh' has AdministratorAccess directly attached.

[5] Checking for inactive IAM users...
  [WARN] User 'readonly-test' has NEVER logged into the console.

=======================================================
           AWS IAM SECURITY AUDIT REPORT
=======================================================
  Generated: 2026-04-07 14:32:10

[PASS] MFA: All users have MFA enabled.
[PASS] Root: MFA is enabled on root account.
[FAIL] Password Policy: Some requirements not met.
[WARN] Admin Access: 1 admin user(s): admin-akhilesh
[WARN] Inactive Users: 1 inactive user(s) found.

───────────────────────────────────────────────────────
  Security Score: 60/100  Needs Improvement
───────────────────────────────────────────────────────

  Full report saved to: iam_security_report.json
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.8 or higher
- An AWS account (Free Tier works)
- AWS CLI installed and configured

### Installation

**1. Clone this repository**
```bash
git clone https://github.com/yourusername/aws-iam-security-auditor.git
cd aws-iam-security-auditor
```

**2. Create a virtual environment**
```bash
python -m venv venv
source venv/bin/activate        # On Mac/Linux
venv\Scripts\activate           # On Windows
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. Configure AWS credentials**
```bash
aws configure
```
You will be prompted for:
- AWS Access Key ID
- AWS Secret Access Key
- Default region (e.g. `eu-central-1`)
- Output format (enter `json`)

> ⚠️ **Important:** Never hardcode credentials in the script. Always use `aws configure` or environment variables.

**5. Run the auditor**
```bash
python iam_auditor.py
```

---

## 📁 Project Structure

```
aws-iam-security-auditor/
│
├── iam_auditor.py           # Main auditor script
├── requirements.txt         # Python dependencies
├── .gitignore               # Prevents credentials from being uploaded
└── README.md                # This file
```

---

## 🔐 Security Notes

- This tool requires **read-only** IAM permissions to run
- No changes are made to your AWS account — it is purely for auditing
- The generated `iam_security_report.json` is excluded from Git via `.gitignore`
- **Never commit AWS credentials or access keys to GitHub**

### Minimum Required IAM Permissions
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:GetAccountSummary",
        "iam:GetAccountPasswordPolicy",
        "iam:ListAttachedUserPolicies",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## 🛠️ Built With

- [Python 3](https://www.python.org/)
- [Boto3](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html) — AWS SDK for Python
- [AWS IAM](https://aws.amazon.com/iam/) — Identity and Access Management

---

## 📚 What I Learned

- How IAM users, groups, and policies work in AWS
- Why MFA is critical for cloud account security
- The principle of least privilege
- How to use the Boto3 SDK to interact with AWS programmatically
- Real-world cloud security auditing techniques

---

## 🗺️ Future Improvements

- [ ] Add S3 bucket security checks
- [ ] Add CloudTrail logging verification
- [ ] Export report as HTML or PDF
- [ ] Add email alerts via AWS SNS
- [ ] Support for multiple AWS accounts

---

## 👤 Author

**Your Name**
- GitHub: [@yourusername](https://github.com/yourusername)
- LinkedIn: [your-linkedin](https://linkedin.com/in/yourprofile)

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).
=======
# cloud-iam-scanner
>>>>>>> ae56f4b490b19a31052210d04d32788f43f84fda
