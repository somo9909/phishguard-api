from pathlib import Path
import joblib
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from app.features import explain_url_risk, extract_url_features

app = FastAPI(
    title="PhishGuard URL Risk API",
    description="Explainable ML microservice for real-time phishing URL scoring.",
    version="1.1.0",
)

app.mount("/static", StaticFiles(directory="static"), name="static")

MODEL_PATH = Path("models/url_model.joblib")
model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None


class URLRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(
        ...,
        min_length=4,
        json_schema_extra={"examples": ["https://rnicrosoft.com"]},
    )


class ScanResponse(BaseModel):
    url: str
    is_malicious: bool
    risk_score: float
    verdict: str
    reasons: list[str]


@app.get("/", include_in_schema=False)
def serve_frontend():
    return FileResponse("static/index.html")


@app.get("/health")
def health_check():
    return {"status": "online", "model_loaded": model is not None}


@app.post("/scan", response_model=ScanResponse)
def scan_url(payload: URLRequest):
    if model is None:
        raise HTTPException(
            status_code=503,
            detail="Model artifact not found. Run 'python -m app.train' first.",
        )

    raw_features = extract_url_features(payload.url)
    reasons = explain_url_risk(payload.url)
    malicious_prob = float(model.predict_proba([raw_features])[0][1])

    # Hybrid floor for confirmed brand spoofing, typosquatting, or raw IP host
    if raw_features[6] == 1 or raw_features[7] == 1 or raw_features[8] == 1:
        malicious_prob = max(malicious_prob, 0.88)

    is_malicious = malicious_prob >= 0.5

    if malicious_prob >= 0.75:
        verdict = "HIGH_RISK"
    elif is_malicious:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return ScanResponse(
        url=payload.url,
        is_malicious=is_malicious,
        risk_score=round(malicious_prob, 4),
        verdict=verdict,
        reasons=reasons,
    )