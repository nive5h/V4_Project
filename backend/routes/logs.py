import random
import time
import urllib.request
import urllib.error
import ssl
import json
from datetime import datetime
from flask import Blueprint, request, jsonify
from urllib.parse import urlparse

# Import database, collections and ML models
from database import logs_col, recommendations_col, alerts_col
from ml_model import (
    clf, classes_mapping, check_payload_malicious, 
    encode_method, encode_content_type, seconds_since_midnight, build_safe_url
)

def get_client_ip(req):
    """Extract true client IP address supporting Vercel, Cloudflare, proxies, and local dev."""
    for header in ['x-vercel-forwarded-for', 'x-real-ip', 'X-Forwarded-For', 'X-Real-IP']:
        val = req.headers.get(header)
        if val:
            ip = val.split(',')[0].strip()
            if ip:
                return ip
    return req.remote_addr or '127.0.0.1'

# Initialize Blueprint
logs_bp = Blueprint('logs', __name__)

# ---------------------------------------------------------------------------
# GET: Retrieve API Logs
# ---------------------------------------------------------------------------
@logs_bp.route('/api/logs', methods=['GET'])
def get_logs():
    try:
        limit = request.args.get('limit', 100, type=int)
        skip = request.args.get('skip', 0, type=int)

        logs_cursor = logs_col.find().sort("createdAt", -1).skip(skip).limit(limit)
        logs = []
        for log in logs_cursor:
            log['id'] = log.get('id', str(log['_id']))
            del log['_id']
            if 'createdAt' in log:
                log['createdAt'] = str(log['createdAt'])
            logs.append(log)
        return jsonify(logs)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# POST: Add and Classify Simulated Telemetry Log
# ---------------------------------------------------------------------------
@logs_bp.route('/api/logs', methods=['POST'])
def add_log():
    try:
        data = request.json or {}
        payload = data.get('payload', '')
        latency = float(data.get('latency', data.get('response_time', 50.0)))
        ep = data.get('endpoint', '/api/resource')
        prediction_label = data.get('prediction', 'Normal')
        status_code = int(data.get('status_code', 200))
        method = data.get('method', 'GET').upper()

        has_sig = check_payload_malicious(payload)

        # Extract features for RF input
        response_time = latency
        resp_size = float(data.get('response_size', random.uniform(0.5, 50)))
        req_method_enc = encode_method(method)
        ts = float(data.get('timestamp', seconds_since_midnight()))
        req_freq = int(data.get('request_frequency', random.randint(1, 50)))
        success_fail = int(data.get('success_failure', 1 if status_code < 400 else 0))
        ct_enc = int(data.get('content_type', 1))

        # Run model classifier if loaded
        if clf:
            features = [[response_time, status_code, resp_size, req_method_enc,
                          ts, req_freq, success_fail, ct_enc, has_sig]]
            pred_idx = clf.predict(features)[0]
            prediction_label = classes_mapping.get(pred_idx, 'Normal')

        # Heuristic overrides for alert conditions
        reasons = []
        is_suspicious = False

        if status_code == 429:
            is_suspicious = True
            reasons.append("HTTP 429 Rate Limiting triggered")
        elif status_code in (401, 403):
            is_suspicious = True
            reasons.append(f"HTTP {status_code} Unauthorized/Forbidden")
        elif status_code in (500, 502, 503):
            is_suspicious = True
            reasons.append(f"HTTP {status_code} Server Error")

        if has_sig:
            is_suspicious = True
            reasons.append("Suspicious payload pattern detected")

        if req_freq > 150:
            is_suspicious = True
            reasons.append(f"High request frequency ({req_freq} req/min)")

        if latency > 5000:
            is_suspicious = True
            reasons.append("Very high latency (>5000ms) — possible DoS/resource-exhaustion pattern")
        elif latency > 2000 and (req_freq > 100 or has_sig or status_code in (429, 500, 502, 503)):
            is_suspicious = True
            reasons.append(f"Elevated latency ({latency}ms) combined with other anomaly indicators")

        if is_suspicious or prediction_label == 'Suspicious':
            prediction_label = 'Suspicious'
        else:
            prediction_label = 'Normal'

        status = 'Completed' if prediction_label == 'Normal' else 'Flagged'

        # Generate recommendations
        recommendation_list = []
        if prediction_label == 'Suspicious':
            root_cause = f"Suspicious API request behavior detected: {', '.join(reasons) if reasons else 'Random Forest classification anomaly'}"
            if status_code in (500, 502, 503):
                recommendation_list.append("Investigate server logs for server-side exceptions")
            if status_code == 429 or req_freq > 150:
                recommendation_list.append("Apply rate limiting and enforce client concurrency quotas")
            if has_sig:
                recommendation_list.append("Review request payload for injection patterns")
            if latency > 1500:
                recommendation_list.append("Enable caching for slow endpoint paths")
            if status_code in (401, 403):
                recommendation_list.append("Check API authentication key/token validity")
            if not recommendation_list:
                recommendation_list.append("Investigate abnormal request patterns and audit security credentials")
        else:
            root_cause = "Normal API request behavior. System is operating within expected parameters."
            recommendation_list = ["Maintain current API monitoring policy", "Continue collecting request metrics"]

        now_iso = datetime.utcnow().isoformat() + "Z"
        new_log = {
            "id": data.get('id', 'REQ' + str(logs_col.count_documents({}) + 100)),
            "time": data.get('time', now_iso),
            "ip": data.get('ip', '127.0.0.1'),
            "endpoint": ep,
            "method": method,
            "latency": latency,
            "prediction": prediction_label,
            "status": status,
            "payload": payload,
            "createdAt": now_iso,
            "recommendation_summary": root_cause,
            "recommended_actions": recommendation_list,
            "status_code": status_code,
            "response_time": round(response_time, 2),
            "response_size": round(resp_size, 4),
            "request_method": req_method_enc,
            "timestamp": round(ts, 2),
            "request_frequency": req_freq,
            "success_failure": success_fail,
            "content_type": ct_enc,
            "payload_signature": has_sig,
        }

        logs_col.insert_one(new_log)

        recommendations_col.insert_one({
            "log_id": new_log['id'],
            "endpoint": new_log['endpoint'],
            "prediction": new_log['prediction'],
            "recommendation_summary": new_log['recommendation_summary'],
            "recommended_actions": new_log['recommended_actions'],
            "createdAt": now_iso
        })

        if prediction_label == 'Suspicious':
            alerts_col.insert_one({
                "time": now_iso,
                "threat": "Suspicious API Request Behavior",
                "severity": "High" if (latency > 3000 or has_sig or status_code in (500, 502, 503)) else "Medium",
                "status": "Active",
                "createdAt": now_iso,
                "color": "border-[#F59E0B]/20 text-[#F59E0B] bg-[#F59E0B]/10"
            })

        if '_id' in new_log:
            del new_log['_id']
        return jsonify(new_log), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# DELETE: Clear logs telemetry history
# ---------------------------------------------------------------------------
@logs_bp.route('/api/logs', methods=['DELETE'])
def clear_logs():
    try:
        logs_col.delete_many({})
        return jsonify({"success": True, "message": "Log database cleared."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# PATCH: Update Log Threat Status
# ---------------------------------------------------------------------------
@logs_bp.route('/api/logs/<log_id>', methods=['PATCH'])
def update_log_status(log_id):
    try:
        data = request.json or {}
        status = data.get('status')
        if not status:
            return jsonify({"error": "Status is required"}), 400

        result = logs_col.update_one({"id": log_id}, {"$set": {"status": status}})
        if result.matched_count == 0:
            result = logs_col.update_one({"id": str(log_id)}, {"$set": {"status": status}})

        return jsonify({"success": True, "message": f"Log {log_id} status updated to {status}."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# GET: Retrieve Recommendations
# ---------------------------------------------------------------------------
@logs_bp.route('/api/recommendations', methods=['GET'])
def get_recommendations():
    try:
        recs = list(recommendations_col.find().sort('createdAt', -1))
        recommendations = []
        for rec in recs:
            rec['id'] = str(rec['_id'])
            del rec['_id']
            if 'createdAt' in rec:
                rec['createdAt'] = str(rec['createdAt'])
            recommendations.append(rec)
        return jsonify(recommendations)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# POST: Trigger Real-time Endpoint Analysis
# ---------------------------------------------------------------------------
@logs_bp.route('/api/analyze-api', methods=['POST'])
def analyze_api():
    try:
        data = request.json or {}
        url = data.get('url', '').strip()
        method = data.get('method', 'GET').upper().strip()
        body = data.get('body', '').strip()

        if not url:
            return jsonify({"error": "API endpoint URL is required."}), 400

        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        parsed_url = urlparse(url)
        if parsed_url.scheme not in ('http', 'https') or not parsed_url.netloc:
            return jsonify({"error": "Invalid URL scheme or format."}), 400

        has_sig = (
            check_payload_malicious(body)
            or check_payload_malicious(url)
            or check_payload_malicious(urllib.parse.unquote(url))
        )

        safe_url = build_safe_url(url)
        start_time = time.monotonic()
        content_type = ""
        response_size = 0
        status_code = 200
        success = True

        try:
            req = urllib.request.Request(safe_url, method=method)
            req.add_header('User-Agent', 'API-Sentinel/1.0')
            req.add_header('Accept', 'application/json, application/xml, */*')

            if method in ('POST', 'PUT') and body:
                try:
                    json.loads(body)
                    body_bytes = body.encode('utf-8')
                except ValueError:
                    return jsonify({"error": "Invalid JSON payload in request body."}), 400

                req.data = body_bytes
                req.add_header('Content-Type', 'application/json')

            ssl_context = ssl.create_default_context()
            with urllib.request.urlopen(req, context=ssl_context, timeout=10) as response:
                status_code = getattr(response, 'status', None) or response.getcode()
                headers_dict = dict(response.info())
                content_type = headers_dict.get('Content-Type', '').lower()

                resp_data = response.read()
                response_size = len(resp_data)
                latency = int((time.monotonic() - start_time) * 1000)

        except urllib.error.HTTPError as e:
            latency = int((time.monotonic() - start_time) * 1000)
            status_code = e.code
            headers_dict = dict(e.headers)
            content_type = headers_dict.get('Content-Type', '').lower()

            try:
                resp_data = e.read()
                response_size = len(resp_data)
            except Exception:
                response_size = 0

            success = False

        except urllib.error.URLError as e:
            latency = int((time.monotonic() - start_time) * 1000)
            reason_str = str(e.reason).lower()
            if 'timeout' in reason_str or 'timed out' in reason_str:
                return jsonify({"error": "Connection timed out. The API server did not respond in time."}), 408
            elif 'ssl' in reason_str or 'cert' in reason_str:
                return jsonify({"error": "SSL validation error. The remote site has invalid or expired certificates."}), 495
            elif 'refused' in reason_str:
                return jsonify({"error": "Connection refused. The server might be down or not listening."}), 502
            else:
                return jsonify({"error": f"DNS failure or endpoint host unresolved: {e.reason}"}), 404

        except TimeoutError:
            return jsonify({"error": "Connection timed out. The API server did not respond in time."}), 408
        except ssl.SSLError as e:
            return jsonify({"error": f"SSL validation error: {str(e)}"}), 495
        except Exception as e:
            return jsonify({"error": f"Connection failed to API endpoint: {str(e)}"}), 500

        # Build feature vector
        response_time = latency
        resp_size_kb = round(response_size / 1024.0, 4)
        req_method_enc = encode_method(method)
        ts = seconds_since_midnight()
        req_freq = random.randint(5, 25)
        success_fail = 1 if status_code < 400 else 0
        ct_enc = encode_content_type(content_type)

        prediction_label = 'Normal'
        if clf:
            features = [[response_time, status_code, resp_size_kb, req_method_enc,
                          ts, req_freq, success_fail, ct_enc, has_sig]]
            pred_idx = clf.predict(features)[0]
            prediction_label = classes_mapping.get(pred_idx, 'Normal')

        # Heuristic overrides
        reasons = []
        is_suspicious = False

        if status_code == 429:
            is_suspicious = True
            reasons.append("HTTP 429 Rate Limiting triggered")
        elif status_code in (401, 403):
            is_suspicious = True
            reasons.append(f"HTTP {status_code} Unauthorized/Forbidden")
        elif status_code in (500, 502, 503):
            is_suspicious = True
            reasons.append(f"HTTP {status_code} Server Error")

        if has_sig:
            is_suspicious = True
            reasons.append("Suspicious injection pattern detected in URL or request body")

        if resp_size_kb > 1000:
            is_suspicious = True
            reasons.append("Abnormal response payload size (>1MB)")

        if latency > 5000:
            is_suspicious = True
            reasons.append("Very high latency (>5000ms) — possible DoS/resource-exhaustion pattern")
        elif latency > 2000 and (req_freq > 100 or has_sig or status_code in (429, 500, 502, 503)):
            is_suspicious = True
            reasons.append(f"Elevated latency ({latency}ms) combined with other anomaly indicators")

        if is_suspicious or prediction_label == 'Suspicious':
            prediction_label = 'Suspicious'
        else:
            prediction_label = 'Normal'

        status = 'Completed' if prediction_label == 'Normal' else 'Flagged'

        recommendation_list = []
        if prediction_label == 'Suspicious':
            root_cause = f"Suspicious API request behavior detected: {', '.join(reasons) if reasons else 'Random Forest classification anomaly'}"
            if status_code in (500, 502, 503):
                recommendation_list.append("Investigate server logs for server-side exceptions")
            if status_code == 429 or req_freq > 150:
                recommendation_list.append("Apply rate limiting and enforce client concurrency quotas")
            if has_sig:
                recommendation_list.append("Review request payload for injection patterns")
            if latency > 1500:
                recommendation_list.append("Enable caching for slow endpoint paths")
            if status_code in (401, 403):
                recommendation_list.append("Check API authentication key/token validity")
            if not recommendation_list:
                recommendation_list.append("Investigate abnormal request patterns and audit security credentials")
        else:
            root_cause = "Normal API request behavior. System is operating within expected parameters."
            recommendation_list = ["Maintain current API monitoring policy", "Continue collecting request metrics"]

        now_iso = datetime.utcnow().isoformat() + "Z"
        new_log = {
            "id": 'REQ' + str(logs_col.count_documents({}) + 100),
            "time": now_iso,
            "ip": get_client_ip(request),
            "endpoint": parsed_url.path if parsed_url.path else '/',
            "method": method,
            "latency": latency,
            "prediction": prediction_label,
            "status": status,
            "payload": body or url,
            "createdAt": now_iso,
            "recommendation_summary": root_cause,
            "recommended_actions": recommendation_list,
            "status_code": status_code,
            "response_time": round(float(response_time), 2),
            "response_size": resp_size_kb,
            "request_method": req_method_enc,
            "timestamp": round(float(ts), 2),
            "request_frequency": req_freq,
            "success_failure": success_fail,
            "content_type": ct_enc,
            "payload_signature": has_sig,
        }

        logs_col.insert_one(new_log)

        recommendations_col.insert_one({
            "log_id": new_log['id'],
            "endpoint": new_log['endpoint'],
            "prediction": new_log['prediction'],
            "recommendation_summary": new_log['recommendation_summary'],
            "recommended_actions": new_log['recommended_actions'],
            "createdAt": now_iso
        })

        if prediction_label == 'Suspicious':
            alerts_col.insert_one({
                "time": now_iso,
                "threat": "Suspicious API Request Behavior",
                "severity": "High" if (latency > 3000 or has_sig or status_code in (500, 502, 503)) else "Medium",
                "status": "Active",
                "createdAt": now_iso,
                "color": "border-[#F59E0B]/20 text-[#F59E0B] bg-[#F59E0B]/10"
            })

        if '_id' in new_log:
            del new_log['_id']

        return jsonify(new_log), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500
