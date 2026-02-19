import pandas as pd


def add_behavior_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Adds simple, security-relevant behavior features.
    We compute "new IP / new region / rare event" PER USER within this uploaded file.
    """
    df = df.copy()

    # time features
    df["hour"] = df["eventTime"].dt.hour.fillna(0).astype(int)
    df["weekday"] = df["eventTime"].dt.weekday.fillna(0).astype(int)
    df["is_weekend"] = (df["weekday"] >= 5).astype(int)

    # error feature
    df["is_error"] = df["errorCode"].notna().astype(int)

    # behavior flags (initialized)
    df["ip_is_new_for_user"] = 0
    df["region_is_new_for_user"] = 0
    df["event_is_rare_for_user"] = 0

    # track first-seen values per user within this file
    seen_ip = {}
    seen_region = {}
    event_counts = {}

    for i, row in df.iterrows():
        user = row.get("user", "unknown")
        ip = row.get("sourceIPAddress", "")
        region = row.get("awsRegion", "")
        ev = row.get("eventName", "")

        # new IP for this user
        seen_ip.setdefault(user, set())
        if ip not in seen_ip[user]:
            df.at[i, "ip_is_new_for_user"] = 1
            seen_ip[user].add(ip)

        # new region for this user
        seen_region.setdefault(user, set())
        if region not in seen_region[user]:
            df.at[i, "region_is_new_for_user"] = 1
            seen_region[user].add(region)

        # rare event for this user (first time)
        event_counts.setdefault(user, {})
        event_counts[user][ev] = event_counts[user].get(ev, 0) + 1
        if event_counts[user][ev] == 1:
            df.at[i, "event_is_rare_for_user"] = 1

    return df
