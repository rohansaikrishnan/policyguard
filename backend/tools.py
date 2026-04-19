import httpx

async def get_action_details(action: str) -> dict:
    """
    Look up what a specific AWS action does using AWS docs search API.
    e.g. action = "s3:GetObject" or "iam:PassRole"
    """
    try:
        service, action_name = action.split(":")
    except ValueError:
        return {"action": action, "result": "Invalid action format. Expected service:action"}

    query = f"AWS {service} {action_name} permission documentation"

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(
            "https://docs.aws.amazon.com/search/doc-search.html",
            params={
                "searchPath": "documentation",
                "searchQuery": query,
                "this_doc_product": "IAM",
                "format": "json"
            }
        )

        if response.status_code == 200:
            try:
                data = response.json()
                items = data.get("items", [])[:2]
                results = []
                for item in items:
                    results.append({
                        "title": item.get("title", ""),
                        "excerpt": item.get("excerpt", ""),
                        "url": item.get("url", "")
                    })
                return {
                    "action": action,
                    "results": results if results else [{"title": "No results found", "excerpt": "", "url": ""}]
                }
            except Exception:
                pass

        # Fallback to a curated knowledge base if the API doesn't return JSON
        return get_action_details_fallback(action)


def get_attack_scenarios(issue_type: str) -> dict:
    """
    Returns known attack scenarios for a given misconfiguration type.
    """
    scenarios = {
        "wildcard_action": {
            "issue": "Wildcard Action (*)",
            "scenarios": [
                "Privilege Escalation: Attacker calls iam:CreateUser and iam:AttachUserPolicy to create a backdoor admin account",
                "Data Exfiltration: Attacker uses s3:GetObject across all buckets to steal sensitive data",
                "Persistence: Attacker creates new access keys via iam:CreateAccessKey on existing privileged users",
                "Destruction: Attacker calls ec2:TerminateInstances and s3:DeleteBucket to destroy infrastructure",
                "Cost Attack: Attacker spins up expensive GPU fleets for cryptomining"
            ]
        },
        "wildcard_resource": {
            "issue": "Wildcard Resource (*)",
            "scenarios": [
                "Lateral Movement: Attacker accesses resources across all regions and accounts",
                "Data Breach: All S3 buckets readable regardless of sensitivity classification",
                "Secrets Theft: All Secrets Manager and Parameter Store values accessible",
                "Cross-account Access: Trust policies can be modified to pivot to other AWS accounts"
            ]
        },
        "full_admin": {
            "issue": "Full Admin Access (Action:* + Resource:*)",
            "scenarios": [
                "Complete Account Takeover: Equivalent to root access — attacker owns the entire AWS account",
                "Supply Chain Attack: Attacker modifies Lambda functions or CodePipeline to inject malicious code",
                "Ransomware: Attacker encrypts all S3 buckets with a new KMS key they control",
                "Billing Fraud: Unlimited resource creation leads to potentially millions in AWS charges"
            ]
        },
        "missing_condition": {
            "issue": "Missing Condition on Sensitive Action",
            "scenarios": [
                "Unrestricted Access: Action can be triggered from any IP address, including attacker-controlled infrastructure",
                "No MFA Requirement: Sensitive operations can be performed without multi-factor authentication",
                "Time-based Bypass: No time conditions means access is granted 24/7 with no restriction"
            ]
        },
        "not_action": {
            "issue": "NotAction Usage",
            "scenarios": [
                "Unintended Access: NotAction grants everything except listed actions — often far broader than intended",
                "Future Service Exposure: New AWS services launched after policy creation are automatically granted"
            ]
        }
    }

    # Try to match the issue type to a known scenario
    issue_lower = issue_type.lower()
    if "wildcard" in issue_lower and "action" in issue_lower:
        return scenarios["wildcard_action"]
    elif "wildcard" in issue_lower and "resource" in issue_lower:
        return scenarios["wildcard_resource"]
    elif "full admin" in issue_lower or ("wildcard" in issue_lower and "admin" in issue_lower):
        return scenarios["full_admin"]
    elif "condition" in issue_lower:
        return scenarios["missing_condition"]
    elif "notaction" in issue_lower:
        return scenarios["not_action"]
    else:
        return {"issue": issue_type, "scenarios": ["No specific scenarios found for this issue type"]}


def get_action_details_fallback(action: str) -> dict:
    """Curated fallback knowledge base for common sensitive actions."""
    knowledge = {
        "iam:*": "Grants full IAM control — create users, roles, policies, and access keys. Highest risk action in AWS.",
        "sts:AssumeRole": "Allows assuming other IAM roles, enabling lateral movement and privilege escalation across accounts.",
        "s3:*": "Full S3 access — read, write, delete all objects and buckets including sensitive data stores.",
        "ec2:*": "Full EC2 control — launch, terminate, modify instances and security groups.",
        "iam:PassRole": "Allows passing an IAM role to an AWS service — commonly exploited for privilege escalation.",
        "iam:CreateUser": "Creates new IAM users — used by attackers to establish persistent backdoor access.",
        "iam:AttachUserPolicy": "Attaches policies to users — used to escalate privileges of compromised accounts.",
        "iam:CreateAccessKey": "Creates programmatic access keys — used to maintain persistent access after initial compromise.",
        "s3:GetObject": "Read any object from S3 — risk depends on resource scope.",
        "s3:PutObject": "Write objects to S3 — can be used to overwrite critical data or inject malicious content.",
        "logs:PutLogEvents": "Write to CloudWatch logs — low risk, commonly needed for application logging.",
    }
    return {
        "action": action,
        "results": [{"title": action, "excerpt": knowledge.get(action, f"No details available for {action}"), "url": ""}]
    }