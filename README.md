@"
# PhishGuard AI — URL Threat Scanner

A lightweight FastAPI and Scikit-learn web application that extracts lexical features from URLs and scores phishing risk in real time via both a REST API and an interactive web dashboard.

## Project Structure
- `app/features.py` — Lexical & entropy URL feature extraction (brand spoofing, raw IP detection, Shannon entropy)
- `app/train.py` — Random Forest training pipeline saving `models/url_model.joblib`
- `app/main.py` — FastAPI server serving the web UI (`/`) and JSON inference endpoint (`/scan`)
- `static/index.html` — Dark glassmorphism frontend dashboard

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Train and save the ML model
python -m app.train

# 3. Run the web server
uvicorn app.main:app --reload
Web Dashboard: http://127.0.0.1:8000

API Docs (Swagger): http://127.0.0.1:8000/docs
"@ | Out-File -Encoding utf8 README.md


---

