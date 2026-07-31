# AI-Based API Latency Classification and Attack Detection System

An intelligent web-based system that monitors REST API performance, measures API latency, extracts request/response metrics, and uses a Random Forest machine learning model to classify API request behavior as **Normal** or **Suspicious**.

## Features

- **API Endpoint Analysis** — Send requests to public REST APIs and collect response metrics
- **Random Forest Classification** — Trained on 8 request-level features to detect suspicious behavior
- **Real-time Dashboard** — Monitor API latency, status codes, and classification results
- **Request Logging** — Full audit trail stored in MongoDB
- **AI Explainer Chatbot** — Ask questions about specific request logs and model decisions
- **Simulation Engine** — Generate Normal and Suspicious request patterns for testing

## Tech Stack

- **Frontend**: React + Vite + Tailwind CSS
- **Backend**: Python Flask REST API
- **Database**: MongoDB
- **ML Model**: Scikit-learn RandomForestClassifier

## Quick Start

### Prerequisites
- Python 3.11+
- Node 18+ / npm
- MongoDB running locally or a connection string

### Backend

1. Install Python dependencies:
   ```
   python -m pip install -r backend/requirements.txt
   ```

2. Train the Random Forest model:
   ```
   python backend/train_model.py
   ```

3. Start the Flask server:
   ```
   python backend/app.py
   ```

### Frontend

1. Install frontend dependencies:
   ```
   npm install
   ```

2. Start the dev server:
   ```
   npm run dev
   ```

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/analyze-api` | POST | Analyze a live API endpoint and classify request behavior |
| `/api/logs` | GET | Fetch all request logs |
| `/api/logs` | POST | Add a simulated request log |
| `/api/logs` | DELETE | Clear all logs |
| `/api/alerts` | GET | Fetch alerts |
| `/api/recommendations` | GET | Fetch AI recommendations |
| `/api/ai/explain` | POST | AI chatbot explainer |
| `/api/auth/login` | POST | Admin login |

## Classification Features

The Random Forest model uses 8 request-level features:
1. Response Time (ms)
2. HTTP Status Code
3. Response Size (KB)
4. Request Method
5. Timestamp
6. Request Frequency
7. Success/Failure
8. Content Type

## Notes
- The backend runs on http://127.0.0.1:5000
- On Windows, run `python backend/app.py` directly (avoid Flask auto-reloader)
