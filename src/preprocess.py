"""
Parse raw SSH auth logs into a structured DataFrame ready for anomaly detection.
"""

import re
import pandas as pd

LOG_PATTERN = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+\S+\s+\S+:\s+(?P<message>.+)"
)
IP_PATTERN = re.compile(r"from\s+(\d+\.\d+\.\d+\.\d+)")


def parse_log_line(line: str) -> dict | None:
    m = LOG_PATTERN.match(line.strip())
    if not m:
        return None
    message = m.group("message")
    ip_match = IP_PATTERN.search(message)
    return {
        "raw": line.strip(),
        "time": m.group("time"),
        "message": message,
        "ip": ip_match.group(1) if ip_match else None,
        "failed": "Failed password" in message or "Invalid user" in message,
    }


def load_logs(path: str) -> pd.DataFrame:
    records = []
    with open(path) as f:
        for line in f:
            parsed = parse_log_line(line)
            if parsed:
                records.append(parsed)
    df = pd.DataFrame(records)
    df = df.dropna(subset=["ip"])
    df["ip_encoded"] = df["ip"].astype("category").cat.codes
    df["failed_int"] = df["failed"].astype(int)
    return df


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "data/auth.log"
    df = load_logs(path)
    print(df.head(10))
    print(f"\n{len(df)} log entries loaded, {df['failed'].sum()} failed attempts")
