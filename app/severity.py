import pandas as pd

SENSITIVE_IAM = {
    "CreateAccessKey",
    "AttachRolePolicy",
    "PutUserPolicy",
    "CreateUser",
    "AddUserToGroup",
    "UpdateAssumeRolePolicy",
}

def compute_severity(row: pd.Series) -> tuple[str, list[str]]:
    """
    Rule-based severity (product-friendly).
    Returns: (severity, reasons[])
    """
    reasons = []

    # base points from ML risk score
    risk = float(row.get("risk_score", 0))

    # rule signals
    if int(row.get("is_error", 0)) == 1:
        reasons.append("AccessDenied/errors detected")

    if int(row.get("ip_is_new_for_user", 0)) == 1:
        reasons.append("New IP for this user")

    if int(row.get("region_is_new_for_user", 0)) == 1:
        reasons.append("New AWS region for this user")

    if str(row.get("eventName", "")) in SENSITIVE_IAM:
        reasons.append("Sensitive IAM action")

    hour = int(row.get("hour", 0))
    if 0 <= hour <= 5:
        reasons.append("Off-hours activity (0–5 AM UTC)")

    # severity logic (simple + strong)
    sensitive = "Sensitive IAM action" in reasons
    off_hours = any("Off-hours" in r for r in reasons)
    new_ip = "New IP for this user" in reasons
    new_region = "New AWS region for this user" in reasons

    if risk >= 85 and sensitive and (off_hours or new_ip or new_region):
        return "CRITICAL", reasons
    if risk >= 70 and (sensitive or (new_ip and new_region) or off_hours):
        return "HIGH", reasons
    if risk >= 45:
        return "MEDIUM", reasons
    return "LOW", reasons
