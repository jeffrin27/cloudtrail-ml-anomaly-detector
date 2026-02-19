import pandas as pd


def cloudtrail_to_df(payload: dict) -> pd.DataFrame:
    """
    CloudTrail JSON usually looks like:
    { "Records": [ {event1}, {event2}, ... ] }
    This converts Records into a clean table.
    """
    records = payload.get("Records", [])
    rows = []

    for r in records:
        ui = r.get("userIdentity") or {}
        user = ui.get("arn") or ui.get("principalId") or "unknown"

        rows.append({
            "eventTime": r.get("eventTime"),
            "eventName": r.get("eventName"),
            "eventSource": r.get("eventSource"),
            "awsRegion": r.get("awsRegion"),
            "sourceIPAddress": r.get("sourceIPAddress"),
            "userAgent": r.get("userAgent"),
            "user": user,
            "errorCode": r.get("errorCode"),
        })

    df = pd.DataFrame(rows)

    # parse timestamp
    if not df.empty:
        df["eventTime"] = pd.to_datetime(df["eventTime"], errors="coerce", utc=True)

    return df
