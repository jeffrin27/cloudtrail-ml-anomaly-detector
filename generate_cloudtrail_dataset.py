import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(42)

ACCOUNT_ID = "123456789012"
USERS = [
    f"arn:aws:iam::{ACCOUNT_ID}:user/alice",
    f"arn:aws:iam::{ACCOUNT_ID}:user/bob",
    f"arn:aws:iam::{ACCOUNT_ID}:user/charlie",
    f"arn:aws:iam::{ACCOUNT_ID}:user/devops",
]

REGIONS_NORMAL = ["us-east-1", "eu-west-1"]
REGIONS_RARE = ["us-west-2", "ap-south-1", "sa-east-1"]

IPS_NORMAL = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5"]
IPS_SUSPICIOUS = ["203.0.113.55", "198.51.100.77", "45.33.32.156"]

NORMAL_EVENTS = [
    ("ec2.amazonaws.com", "DescribeInstances"),
    ("s3.amazonaws.com", "ListBuckets"),
    ("s3.amazonaws.com", "GetObject"),
    ("cloudwatch.amazonaws.com", "GetMetricData"),
    ("logs.amazonaws.com", "DescribeLogGroups"),
    ("iam.amazonaws.com", "ListUsers"),
]

SUSPICIOUS_EVENTS = [
    ("iam.amazonaws.com", "CreateAccessKey"),
    ("iam.amazonaws.com", "AttachRolePolicy"),
    ("iam.amazonaws.com", "PutUserPolicy"),
    ("iam.amazonaws.com", "AddUserToGroup"),
    ("iam.amazonaws.com", "CreateUser"),
]


def isoformat(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_record(dt, user_arn, region, ip, event_source, event_name, user_agent, error=False):
    record = {
        "eventTime": isoformat(dt),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": ip,
        "userAgent": user_agent,
        "userIdentity": {
            "type": "IAMUser",
            "arn": user_arn
        }
    }
    if error:
        record["errorCode"] = "AccessDenied"
    return record


def generate_dataset(total_events=500, suspicious_events=25):
    start_time = datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc)
    records = []

    normal_count = total_events - suspicious_events

    # Generate normal events
    for _ in range(normal_count):
        user = random.choice(USERS)
        region = random.choice(REGIONS_NORMAL)
        ip = random.choice(IPS_NORMAL)
        event_source, event_name = random.choice(NORMAL_EVENTS)

        day_offset = random.randint(0, 20)
        hour = random.randint(8, 20)  # office hours
        minute = random.randint(0, 59)
        second = random.randint(0, 59)

        dt = start_time + timedelta(days=day_offset, hours=hour, minutes=minute, seconds=second)
        user_agent = random.choice(["aws-cli/2.x", "console.amazonaws.com", "Boto3/1.x"])

        records.append(make_record(dt, user, region, ip, event_source, event_name, user_agent))

    # Generate suspicious events
    for _ in range(suspicious_events):
        user = random.choice(USERS)
        region = random.choice(REGIONS_RARE)
        ip = random.choice(IPS_SUSPICIOUS)
        event_source, event_name = random.choice(SUSPICIOUS_EVENTS)

        day_offset = random.randint(0, 20)
        hour = random.randint(0, 5)  # off-hours
        minute = random.randint(0, 59)
        second = random.randint(0, 59)

        dt = start_time + timedelta(days=day_offset, hours=hour, minutes=minute, seconds=second)
        user_agent = random.choice(["aws-cli/2.x", "unknown", "python-requests/2.x"])

        records.append(make_record(dt, user, region, ip, event_source, event_name, user_agent))

    records.sort(key=lambda r: r["eventTime"])

    return {"Records": records}


def main():
    output_path = Path("data") / "synthetic_cloudtrail.json"
    output_path.parent.mkdir(exist_ok=True)

    dataset = generate_dataset()
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(dataset, f, indent=2)

    print(f"✅ Generated {len(dataset['Records'])} events at {output_path}")


if __name__ == "__main__":
    main()
