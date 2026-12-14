# PhishGuard AI — Explainable URL Threat Scanner

[![Live Demo](https://img.shields.io/badge/Live_Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=white)](https://phishguard-api-x6py.onrender.com)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://phishguard-api-x6py.onrender.com/docs)
![Python](https://img.shields.io/badge/Python_3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scikit-Learn](https://img.shields.io/badge/Random_Forest-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)

A real-time, explainable phishing URL threat-scoring microservice built with **FastAPI** and a **Hybrid Random Forest + Deterministic Security Engine**.

- **Live Web Scanner:** https://phishguard-api-x6py.onrender.com
- **Interactive Swagger API Docs:** https://phishguard-api-x6py.onrender.com/docs

> *Note: Hosted on Render's free tier — the first request after inactivity may take ~30–50 seconds to wake the container.*

## Key Features
- **13-Feature Lexical & Structural Extraction:** Detects brand spoofing (subdomains & paths), typosquatting/homoglyphs (`rn` → `m`, `0` → `o`, `1` → `l`), Punycode (`xn--`) IDN domains, raw IP hosts, high-risk TLDs, `@` redirect tricks, and Shannon entropy (DGA detection).
- **Explainable Threat Signals:** Returns human-readable `reasons` explaining why a URL was flagged alongside its risk probability.
- **Hybrid Security Guardrails:** Pairs a 150-tree Random Forest classifier (`predict_proba`) with high-confidence risk floors for confirmed spoofing/typosquatting and a verified root-domain allowlist to prevent false positives on legitimate deep links.

## Project Structure
- `app/features.py` — 13-feature lexical/entropy extractor and human-readable risk explanation generator
- `app/train.py` — Random Forest training & stratified validation pipeline saving `models/url_model.joblib`
- `app/main.py` — FastAPI server serving the web UI (`/`), health check (`/health`), and hybrid scoring endpoint (`/scan`)
- `scripts/build_dataset.py` — Dataset builder combining PhishTank malicious feeds with Tranco benign domains
- `data/train_urls.csv` — Balanced training dataset used for reproducible cloud builds
- `static/index.html` — Dark glassmorphism frontend dashboard with detected risk signal badges

## API Usage

```bash
curl -X POST "[https://phishguard-api-x6py.onrender.com/scan](https://phishguard-api-x6py.onrender.com/scan)" \
  -H "Content-Type: application/json" \
  -d '{"url": "[https://rnicrosoft.com](https://rnicrosoft.com)"}'
```

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Train and save the ML model
python -m app.train

# 3. Run the web server
uvicorn app.main:app --reload
```

- **Web Dashboard:** `http://127.0.0.1:8000`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`
