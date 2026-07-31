import os
import sys

# Ensure backend directory is in sys.path for Vercel Serverless environment
backend_dir = os.path.dirname(os.path.abspath(__file__))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

# ---------------------------------------------------------------------------
# Load environment variables manually from .env files
# ---------------------------------------------------------------------------
for env_file in ['.env', '.env.local', '../.env', '../.env.local']:
    env_path = os.path.join(os.path.dirname(__file__), env_file)
    if os.path.exists(env_path):
        try:
            with open(env_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or '=' not in line:
                        continue
                    key, val = line.strip().split('=', 1)
                    val = val.strip().strip("'").strip('"')
                    os.environ[key.strip()] = val
            print(f"Loaded environment variables from {env_file}")
        except Exception as e:
            print(f"Error loading env file {env_file}: {e}")

import random
import time
import json
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from urllib.parse import unquote

# Import modular helpers
from database import seed_database, seed_crud_users, logs_col, recommendations_col, alerts_col
from ml_model import clf, classes_mapping, check_payload_malicious, encode_method, encode_content_type, seconds_since_midnight

# Import blueprints
from routes.auth import auth_bp
from routes.logs import logs_bp
from routes.users import users_bp
from routes.alerts import alerts_bp
from routes.diagnostics import diagnostics_bp
from routes.chatbot import chatbot_bp

def get_client_ip(req):
    """Extract true client IP address supporting Vercel, Cloudflare, proxies, and local dev."""
    for header in ['x-vercel-forwarded-for', 'x-real-ip', 'X-Forwarded-For', 'X-Real-IP']:
        val = req.headers.get(header)
        if val:
            ip = val.split(',')[0].strip()
            if ip:
                return ip
    return req.remote_addr or '127.0.0.1'

# ---------------------------------------------------------------------------
# Flask Server & CORS Setup
# ---------------------------------------------------------------------------
app = Flask(__name__)
CORS_ORIGINS = os.getenv('CORS_ORIGINS', '*').split(',')
CORS(app, resources={r"/api/*": {"origins": CORS_ORIGINS}})

# ---------------------------------------------------------------------------
# Auto-seed MongoDB on Initialization
# ---------------------------------------------------------------------------
seed_database()
seed_crud_users()

# ---------------------------------------------------------------------------
# Register Blueprints
# ---------------------------------------------------------------------------
app.register_blueprint(auth_bp)
app.register_blueprint(logs_bp)
app.register_blueprint(users_bp)
app.register_blueprint(alerts_bp)
app.register_blueprint(diagnostics_bp)
app.register_blueprint(chatbot_bp)


# ========================== GLOBAL MIDDLEWARE =============================

@app.before_request
def check_api_security():
    """
    Intercepts requests to the demo Users API, checks for malicious payload patterns
    using Random Forest model predictions and security heuristics, and immediately
    blocks threats with a 403 Forbidden.
    """
    # Only run check for requests to our created User CRUD API: /api/users
    if request.path.startswith('/api/users'):
        # Let preflight CORS requests pass through untouched
        if request.method == 'OPTIONS':
            return
            
        # Record request start time
        g.start_time = time.monotonic()
        g.is_users_request = True
        
        # 1. Gather request data
        method = request.method
        path = request.path
        query = request.query_string.decode('utf-8')
        body = request.get_data(as_text=True)
        # Re-cache data for JSON parser
        request._cached_data = body.encode('utf-8')
        
        content_type = request.content_type or ""
        ip = get_client_ip(request)
            
        # 2. Check for malicious payloads / URL attacks
        has_sig = (
            check_payload_malicious(body)
            or check_payload_malicious(path)
            or check_payload_malicious(query)
            or check_payload_malicious(unquote(request.url))
        )
        
        # 3. Calculate features
        response_time = 50.0  # default normal latency for prediction
        status_code = 200     # default provisional
        response_size = 1.0   # default provisional
        request_method = encode_method(method)
        timestamp = seconds_since_midnight()
        
        # Request frequency
        try:
            one_min_ago = datetime.utcnow() - timedelta(seconds=60)
            req_freq = logs_col.count_documents({"ip": ip, "createdAt": {"$gte": one_min_ago}}) + 1
        except Exception:
            req_freq = 1
            
        success_failure = 1
        content_type_enc = encode_content_type(content_type)
        
        # 4. Model Prediction
        prediction_label = 'Normal'
        if clf:
            features = [[response_time, status_code, response_size, request_method,
                          timestamp, req_freq, success_failure, content_type_enc, has_sig]]
            pred_idx = clf.predict(features)[0]
            prediction_label = classes_mapping.get(pred_idx, 'Normal')
            
        # Heuristic overrides
        reasons = []
        is_suspicious = False
        
        if has_sig:
            is_suspicious = True
            reasons.append("Suspicious injection pattern detected in URL or request body")
            
        if req_freq > 150:
            is_suspicious = True
            reasons.append(f"High request frequency ({req_freq} req/min)")
            
        if is_suspicious or prediction_label == 'Suspicious':
            prediction_label = 'Suspicious'
            
        # If it is Suspicious / Attack: block it immediately!
        if prediction_label == 'Suspicious':
            latency_ms = int((time.monotonic() - g.start_time) * 1000)
            status_code = 403
            status = 'Flagged'
            
            root_cause = f"Suspicious API request behavior detected: {', '.join(reasons) if reasons else 'Random Forest classification anomaly'}"
            recommendation_list = ["Review request payload for injection patterns", "Apply rate limiting and enforce client concurrency quotas"]
            
            now_iso = datetime.utcnow().isoformat() + "Z"
            new_log = {
                "id": 'REQ' + str(logs_col.count_documents({}) + 100),
                "time": now_iso,
                "ip": ip,
                "endpoint": path,
                "method": method,
                "latency": latency_ms,
                "prediction": prediction_label,
                "status": status,
                "payload": body or query or path,
                "createdAt": now_iso,
                "recommendation_summary": root_cause,
                "recommended_actions": recommendation_list,
                "status_code": status_code,
                "response_time": float(latency_ms),
                "response_size": 0.1,
                "request_method": request_method,
                "timestamp": float(timestamp),
                "request_frequency": req_freq,
                "success_failure": 0,
                "content_type": content_type_enc,
                "payload_signature": has_sig
            }
            
            # Log to DB
            logs_col.insert_one(new_log)
            recommendations_col.insert_one({
                "log_id": new_log['id'],
                "endpoint": new_log['endpoint'],
                "prediction": new_log['prediction'],
                "recommendation_summary": new_log['recommendation_summary'],
                "recommended_actions": new_log['recommended_actions'],
                "createdAt": now_iso
            })
            alerts_col.insert_one({
                "time": now_iso,
                "threat": "Suspicious API Request Behavior",
                "severity": "High" if (latency_ms > 3000 or has_sig or status_code in (500, 502, 503)) else "Medium",
                "status": "Active",
                "createdAt": now_iso,
                "color": "border-[#F59E0B]/20 text-[#F59E0B] bg-[#F59E0B]/10"
            })
            
            # Abort request and return 403 Forbidden
            return jsonify({
                "prediction": "Suspicious",
                "status": "Flagged",
                "status_code": 403,
                "error": f"Attack Detected: {reasons[0] if reasons else 'Suspicious behavior detected'}",
                "reasons": reasons,
                "latency": latency_ms,
                "log_id": new_log['id'],
                "recommended_actions": recommendation_list
            }), 403
            
        # If safe: proceed
        g.is_normal_request = True
        g.ip = ip
        g.request_frequency = req_freq
        g.content_type_enc = content_type_enc
        g.request_method_enc = request_method
        g.timestamp_sec = timestamp
        g.has_payload_sig = has_sig
        g.raw_payload = body or query or path


@app.after_request
def log_successful_request(response):
    """
    Logs metadata and response size parameters for normal API requests that
    passed the before_request security interception layer successfully.
    """
    # Only run for requests that passed check_api_security as Normal
    if getattr(g, 'is_users_request', False) and getattr(g, 'is_normal_request', False):
        try:
            latency_ms = int((time.monotonic() - g.start_time) * 1000)
            status_code = response.status_code
            response_size_kb = round(len(response.get_data()) / 1024.0, 4)
            success_fail = 1 if status_code < 400 else 0
            
            root_cause = "Normal API request behavior. System is operating within expected parameters."
            recommendation_list = ["Maintain current API monitoring policy", "Continue collecting request metrics"]
            
            now_iso = datetime.utcnow().isoformat() + "Z"
            new_log = {
                "id": 'REQ' + str(logs_col.count_documents({}) + 100),
                "time": now_iso,
                "ip": g.ip,
                "endpoint": request.path,
                "method": request.method,
                "latency": latency_ms,
                "prediction": "Normal",
                "status": "Completed",
                "payload": g.raw_payload,
                "createdAt": now_iso,
                "recommendation_summary": root_cause,
                "recommended_actions": recommendation_list,
                "status_code": status_code,
                "response_time": float(latency_ms),
                "response_size": response_size_kb,
                "request_method": g.request_method_enc,
                "timestamp": float(g.timestamp_sec),
                "request_frequency": g.request_frequency,
                "success_failure": success_fail,
                "content_type": g.content_type_enc,
                "payload_signature": g.has_payload_sig
            }
            
            # Log to DB
            logs_col.insert_one(new_log)
            recommendations_col.insert_one({
                "log_id": new_log['id'],
                "endpoint": new_log['endpoint'],
                "prediction": new_log['prediction'],
                "recommendation_summary": new_log['recommendation_summary'],
                "recommended_actions": new_log['recommended_actions'],
                "createdAt": new_log['createdAt']
            })
            
            # Inject prediction details into response body if it's JSON
            if response.is_json:
                data = response.get_json()
                if isinstance(data, dict):
                    data['prediction'] = 'Normal'
                    data['status'] = 'Completed'
                    data['latency'] = latency_ms
                    data['log_id'] = new_log['id']
                    data['status_code'] = status_code
                    response.set_data(json.dumps(data))
        except Exception as e:
            print("Error in after_request logging:", e)
            
    return response


# ---------------------------------------------------------------------------
# Server Entrypoint
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    app.debug = False
    app.config['DEBUG'] = False
    app.run(host='0.0.0.0', port=5000, debug=False, use_reloader=False, use_debugger=False, threaded=True)
