def analyze_policy(policy: dict) -> list:
    findings = []
    statements = policy.get("Statement", [])

    for i, statement in enumerate(statements):
        effect = statement.get("Effect", "")
        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])

        # Normalize to lists so we handle both strings and lists
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]

        # Rule 1: Wildcard action
        if "*" in actions:
            findings.append({
                "statement_index": i,
                "severity": "CRITICAL",
                "issue": "Wildcard action detected",
                "detail": "Action '*' grants unrestricted access to all AWS services. This violates least-privilege.",
                "recommendation": "Replace '*' with only the specific actions this role requires."
            })

        # Rule 2: Wildcard resource
        if "*" in resources:
            findings.append({
                "statement_index": i,
                "severity": "HIGH",
                "issue": "Wildcard resource detected",
                "detail": "Resource '*' applies permissions to every resource in your account.",
                "recommendation": "Scope resources to specific ARNs (e.g. arn:aws:s3:::my-bucket)."
            })

        # Rule 3: Allow + wildcard action + wildcard resource (worst combo)
        if effect == "Allow" and "*" in actions and "*" in resources:
            findings.append({
                "statement_index": i,
                "severity": "CRITICAL",
                "issue": "Full admin access granted",
                "detail": "This statement grants unrestricted access to all actions on all resources — equivalent to root access.",
                "recommendation": "This policy should never be used in production. Define explicit actions and scoped resources."
            })

        # Rule 4: NotAction usage
        not_action = statement.get("NotAction", [])
        if not_action:
            findings.append({
                "statement_index": i,
                "severity": "HIGH",
                "issue": "NotAction detected",
                "detail": "NotAction grants access to everything EXCEPT the listed actions, which is often broader than intended.",
                "recommendation": "Use explicit Action lists instead of NotAction."
            })

        # Rule 5: Missing condition on sensitive actions
        sensitive_actions = ["iam:*", "sts:AssumeRole", "s3:*", "ec2:*"]
        conditions = statement.get("Condition", {})
        for action in actions:
            if action in sensitive_actions and not conditions:
                findings.append({
                    "statement_index": i,
                    "severity": "MEDIUM",
                    "issue": f"Sensitive action '{action}' has no condition",
                    "detail": "Sensitive actions without conditions can be triggered from any IP, time, or context.",
                    "recommendation": "Add conditions like aws:SourceIp or aws:MultiFactorAuthPresent."
                })

    return findings