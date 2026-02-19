from fastapi import FastAPI, UploadFile, File, HTTPException
import json

from app.cloudtrail_parser import cloudtrail_to_df
from app.features import add_behavior_features
from app.detector import run_isolation_forest
from app.severity import compute_severity  # <-- NEW

app = FastAPI(title="AWS CloudTrail Anomaly Detector (Pure ML)")


# -------------------------
# Home Endpoint
# -------------------------
@app.get("/")
def home():
    return {"message": "CloudTrail Anomaly Detector is running 🚀"}


# -------------------------
# CloudTrail Analyze Endpoint
# -------------------------
@app.post("/cloudtrail/analyze")
async def analyze_cloudtrail(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".json"):
        raise HTTPException(status_code=400, detail="Please upload a CloudTrail .json file")

    raw = await file.read()

    try:
        payload = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON file")

    df = cloudtrail_to_df(payload)

    if df.empty:
        raise HTTPException(status_code=400, detail="No CloudTrail Records found in file")

    # Feature engineering + ML
    df = add_behavior_features(df)
    df = run_isolation_forest(df, top_percent=0.05)  # detector.py should now add risk_score too

    # -------------------------
    # Severity + Reasons (NEW)
    # -------------------------
    df["severity"] = ""
    df["reasons"] = ""

    for i, row in df.iterrows():
        sev, reasons = compute_severity(row)
        df.at[i, "severity"] = sev
        df.at[i, "reasons"] = "; ".join(reasons)

    # Return top 20 most anomalous events (lowest anomaly_score)
    anomalies = (
        df.sort_values("anomaly_score")
        .head(20)[[
            "eventTime",
            "user",
            "eventSource",
            "eventName",
            "awsRegion",
            "sourceIPAddress",
            "anomaly_score",
            "risk_score",     # <-- NEW (from detector.py)
            "severity",       # <-- NEW
            "reasons",        # <-- NEW
            "ip_is_new_for_user",
            "region_is_new_for_user",
            "event_is_rare_for_user",
            "is_error",
        ]]
    )

    return {
        "events_total": int(len(df)),
        "anomalies_returned": int(len(anomalies)),
        "anomalies": anomalies.fillna("").to_dict(orient="records"),
    }


# -------------------------
# Startup Print (Method 1)
# -------------------------
@app.on_event("startup")
async def startup_event():
    print("\n🚀 Server Started Successfully!")
    print("👉 API Home:     http://127.0.0.1:8000/")
    print("👉 Swagger Docs: http://127.0.0.1:8000/docs")
    print("👉 ReDoc Docs:   http://127.0.0.1:8000/redoc\n")
