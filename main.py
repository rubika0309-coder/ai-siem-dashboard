import re
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sklearn.ensemble import RandomForestClassifier

app = FastAPI(title="AI SIEM Security Log Analyzer")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

LOG_FILE = "access.log"
LOG_PATTERN = r'(?P<ip>\S+) - - \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+) (?P<bytes>\d+)'

# --- MACHINE LEARNING MODEL SETUP ---
# Feature vector: [path_length, status_code, has_sqli_chars, has_login_path]
# Target classes: 0 = Normal, 1 = SQL Injection, 2 = Brute Force

X_train = np.array([
    [5, 200, 0, 0],   # /home -> Normal
    [6, 200, 0, 0],   # /about -> Normal
    [6, 401, 0, 1],   # /login failed -> Brute Force
    [6, 401, 0, 1],   # /login failed -> Brute Force
    [45, 403, 1, 0],  # SQLi attack -> SQL Injection
    [62, 403, 1, 0],  # SQLi attack -> SQL Injection
])
y_train = np.array([0, 0, 2, 2, 1, 1])

ml_model = RandomForestClassifier(n_estimators=10, random_state=42)
ml_model.fit(X_train, y_train)

LABEL_MAP = {0: "Normal", 1: "SQL Injection", 2: "Brute Force"}

def extract_features(path: str, status: int):
    path_len = len(path)
    has_sqli = 1 if any(kw in path.upper() for kw in ["SELECT", "UNION", "OR '1'='1", "DROP", "--", "'"]) else 0
    has_login = 1 if "/login" in path else 0
    return np.array([[path_len, status, has_sqli, has_login]])

def parse_and_predict_logs():
    parsed_logs = []
    try:
        with open(LOG_FILE, "r") as f:
            for line in f:
                match = re.match(LOG_PATTERN, line)
                if match:
                    data = match.groupdict()
                    status = int(data["status"])
                    path = data["path"]

                    # ML Feature Extraction & Prediction
                    features = extract_features(path, status)
                    pred_class = ml_model.predict(features)[0]
                    confidence = float(np.max(ml_model.predict_proba(features)))

                    threat_label = LABEL_MAP[pred_class]
                    threat_level = "HIGH" if threat_label == "SQL Injection" else ("MEDIUM" if threat_label == "Brute Force" else "LOW")

                    data["status"] = status
                    data["threat_level"] = threat_level
                    data["attack_type"] = threat_label
                    data["ml_confidence"] = round(confidence * 100, 1)

                    parsed_logs.append(data)
    except FileNotFoundError:
        return []
    return parsed_logs

# --- API ENDPOINTS ---

@app.get("/api/logs")
def get_parsed_logs():
    logs = parse_and_predict_logs()
    return {
        "total_logs": len(logs),
        "high_threats": sum(1 for l in logs if l["threat_level"] == "HIGH"),
        "medium_threats": sum(1 for l in logs if l["threat_level"] == "MEDIUM"),
        "logs": logs[-50:]
    }

class ExplainRequest(BaseModel):
    ip: str
    attack_type: str
    path: str
    status: int

@app.post("/api/explain")
def explain_threat(req: ExplainRequest):
    """Simulates/Generates plain-English AI incident analysis."""
    if req.attack_type == "SQL Injection":
        summary = f"Attacker from IP {req.ip} attempted to execute malicious SQL code via the URL parameter '{req.path}'."
        impact = "Database exposure, unauthorized data exfiltration, or table deletion."
        remediation = f"Block IP address {req.ip} immediately at the firewall and inspect backend database queries for parameterized statements."
    elif req.attack_type == "Brute Force":
        summary = f"Multiple failed authentication requests detected from IP {req.ip} targeting the endpoint '{req.path}'."
        impact = "Potential account takeover or credential stuffing attempt."
        remediation = f"Enforce rate limiting on {req.path}, enable multi-factor authentication (MFA), and temporarily lock affected accounts."
    else:
        summary = "Routine web request with no malicious indicators."
        impact = "None."
        remediation = "No action required."

    return {
        "summary": summary,
        "impact": impact,
        "recommended_action": remediation
    }
# --- FIREWALL / IP BLOCKING FEATURE ---
blocked_ips = set()

class BlockRequest(BaseModel):
    ip: str

@app.post("/api/block")
def block_ip(req: BlockRequest):
    blocked_ips.add(req.ip)
    return {
        "status": "success",
        "message": f"IP address {req.ip} added to active firewall drop list.",
        "blocked_ips": list(blocked_ips)
    }

@app.get("/api/blocked")
def get_blocked_ips():
    return {"blocked_ips": list(blocked_ips)}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8001)