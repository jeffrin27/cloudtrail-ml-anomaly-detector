import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURE_COLS = [
    "hour",
    "weekday",
    "is_weekend",
    "is_error",
    "ip_is_new_for_user",
    "region_is_new_for_user",
    "event_is_rare_for_user",
]

def run_isolation_forest(df: pd.DataFrame, top_percent: float = 0.05) -> pd.DataFrame:
    """
    Fits IsolationForest on current dataset and produces:
    - anomaly_score (lower = more anomalous)
    - is_anomaly flag (top_percent most anomalous)
    - risk_score (0-100, higher = riskier)
    """
    df = df.copy()
    X = df[FEATURE_COLS].fillna(0)

    model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42
    )
    model.fit(X)

    scores = model.decision_function(X)  # higher = normal, lower = anomalous
    df["anomaly_score"] = scores

    # Mark anomalies by quantile threshold
    threshold = df["anomaly_score"].quantile(top_percent)
    df["is_anomaly"] = (df["anomaly_score"] <= threshold).astype(int)

    # Convert anomaly_score -> risk_score (0-100)
    # Invert so lower score => higher risk
    inv = -df["anomaly_score"]
    inv_min, inv_max = float(inv.min()), float(inv.max())
    if inv_max - inv_min < 1e-9:
        df["risk_score"] = 50.0
    else:
        df["risk_score"] = ((inv - inv_min) / (inv_max - inv_min)) * 100.0

    return df
