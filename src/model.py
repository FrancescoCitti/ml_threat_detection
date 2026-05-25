"""
Isolation Forest anomaly detection on parsed auth logs.
Flags IPs with statistically unusual failure patterns.
"""

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from preprocess import load_logs


FEATURES = ["ip_encoded", "failed_int"]
CONTAMINATION = 0.01


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    agg = (
        df.groupby("ip_encoded")
        .agg(
            total_attempts=("raw", "count"),
            failed_attempts=("failed_int", "sum"),
        )
        .reset_index()
    )
    agg["failure_rate"] = agg["failed_attempts"] / agg["total_attempts"]
    return agg


def detect_anomalies(df: pd.DataFrame, contamination: float = CONTAMINATION) -> pd.DataFrame:
    features = build_features(df)
    X = features[["total_attempts", "failed_attempts", "failure_rate"]]
    X_scaled = StandardScaler().fit_transform(X)

    model = IsolationForest(contamination=contamination, random_state=42)
    features["anomaly"] = model.fit_predict(X_scaled)

    anomalies = features[features["anomaly"] == -1].copy()
    return anomalies.sort_values("failed_attempts", ascending=False)


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "data/auth.log"
    df = load_logs(path)
    anomalies = detect_anomalies(df)

    if anomalies.empty:
        print("No anomalies detected.")
    else:
        print(f"{len(anomalies)} anomalous IP(s) detected:\n")
        print(anomalies.to_string(index=False))
