from flask import Blueprint, request, jsonify

# Import database and collections
from database import logs_col

# Initialize Blueprint
chatbot_bp = Blueprint('chatbot', __name__)

# ---------------------------------------------------------------------------
# POST: AI SOC Explainer Chatbot helper
# ---------------------------------------------------------------------------
@chatbot_bp.route('/api/ai/explain', methods=['POST'])
def explain_log():
    try:
        data = request.json or {}
        message = data.get('message', '').strip().lower()

        if 'hello' in message or 'hi' in message:
            reply = "Hello Admin! I am the API Sentinel AI Assistant. You can ask me to explain any API request log, describe how the Random Forest classifier makes decisions, or suggest security rules."
        elif 'random forest' in message or 'classifier' in message or 'model' in message:
            reply = "The system uses a Scikit-learn RandomForestClassifier trained on 9 request-level features (Response Time, Status Code, Response Size, Request Method, Timestamp, Request Frequency, Success/Failure, Content Type, Payload Signature). It classifies API request behavior as Normal or Suspicious."
        elif 'sql injection' in message or 'sqli' in message:
            reply = "SQL Injection is a pattern where an attacker injects database commands (e.g. `' OR 1=1` or `UNION SELECT`) into API request payloads. The system detects suspicious payload patterns and flags these requests."
        elif 'dos' in message or 'denial of service' in message:
            reply = "A DoS pattern is identified by abnormally high request frequency and elevated latency. The system flags such behavior as Suspicious, indicating potential resource exhaustion."
        elif 'suspicious' in message and 'normal' in message:
            reply = "The system classifies API request behavior as Normal or Suspicious based on latency and request characteristics. Suspicious classifications may indicate abnormal usage patterns or potential attack behavior that warrant further investigation."
        elif 'reset' in message or 'clear' in message:
            reply = "Clearing the logs drops the requestlogs and alerts collections in MongoDB, resetting your dashboard counters back to zero."
        elif 'req' in message:
            req_id = message.replace('explain', '').strip().upper()
            log = logs_col.find_one({"id": req_id})
            if log:
                pred = log.get('prediction', 'Normal')
                latency = log.get('latency', 50)
                ip = log.get('ip', 'unknown')
                path = log.get('endpoint', '/')
                status_code = log.get('status_code', 200)
                resp_size = log.get('response_size', 0)
                req_freq = log.get('request_frequency', 1)
                recommendation = ", ".join(log.get('recommended_actions', []))

                if pred == 'Suspicious':
                    reason = f"elevated latency ({latency}ms), status code {status_code}, and request frequency ({req_freq} req/min)."
                    action = f"Further investigation recommended. Actions: {recommendation}."
                else:
                    reason = f"response time is healthy ({latency}ms), status code {status_code} indicates success, and request pattern is normal."
                    action = "No intervention necessary."

                reply = (
                    f"**Request {req_id} Analysis**:\n"
                    f"- **API Endpoint**: `{path}`\n"
                    f"- **Client IP**: `{ip}`\n"
                    f"- **Latency**: `{latency} ms`\n"
                    f"- **Status Code**: `{status_code}`\n"
                    f"- **Response Size**: `{resp_size} KB`\n"
                    f"- **Request Frequency**: `{req_freq} req/min`\n"
                    f"- **Prediction**: `{pred}`\n\n"
                    f"**Reasoning**: The classifier flagged this as `{pred}` because {reason} "
                    f"**Suggested Action**: {action}"
                )
            else:
                reply = f"I couldn't find a request with ID `{req_id}` in MongoDB. Please double check the ID."
        else:
            reply = "I am analyzing the API request logs in MongoDB. Ask me about a specific Request ID (e.g. 'Explain REQ102'), how the Random Forest classifier works, or about suspicious request patterns!"

        return jsonify({"reply": reply})
    except Exception as e:
        return jsonify({"reply": f"Sorry, I encountered an error explaining the log: {str(e)}"}), 500
