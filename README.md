# AI SIEM Security Log Analyzer & Dashboard

An end-to-end Security Information and Event Management (SIEM) dashboard that ingests raw server logs, detects cyber threats using Machine Learning, and provides plain-English AI incident analysis and active IP firewall response.

## Key Features
- **Real-Time Log Ingestion:** Parses unstructured Apache/Nginx web logs into structured JSON streams.
- **ML Threat Detection:** Uses a Scikit-Learn Random Forest Classifier to categorize attacks (SQL Injection, Brute Force) with confidence scoring.
- **AI Incident Summarizer:** Translates complex security events into plain-English summaries with actionable mitigation steps.
- **Active Response Panel:** Allows SOC analysts to instantly block attacking IP addresses via simulated firewall rules.

## Tech Stack
- **Backend:** Python, FastAPI, Scikit-Learn, NumPy, Uvicorn
- **Frontend:** React, Vite, Axios, Lucide Icons
- **Data Pipeline:** Python RegEx Log Engine

## How to Run
1. Start Backend: `python main.py` (runs on `http://127.0.0.1:8001`)
2. Start Frontend: `cd frontend && npm run dev` (runs on `http://localhost:5173`)
3. Simulate Logs: `python generate_logs.py`