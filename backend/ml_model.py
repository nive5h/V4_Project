import os
import joblib
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit, quote

# ---------------------------------------------------------------------------
# Load Scikit-learn Random Forest Classifier Model
# ---------------------------------------------------------------------------
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'classifier.joblib')
clf = None
classes_mapping = None

if os.path.exists(MODEL_PATH):
    try:
        model_data = joblib.load(MODEL_PATH)
        clf = model_data['classifier']
        classes_mapping = model_data['classes']
        print("Scikit-learn RandomForest model loaded successfully.")
        print("Classes mapping:", classes_mapping)
    except Exception as e:
        print("Error loading classifier model:", e)
else:
    print(f"WARNING: Model file {MODEL_PATH} not found. Please run train_model.py first.")

# ---------------------------------------------------------------------------
# ML Feature Encoders & Preprocessing Helpers
# ---------------------------------------------------------------------------
METHOD_ENCODING = {'GET': 1, 'POST': 2, 'PUT': 3, 'DELETE': 4}
CONTENT_TYPE_ENCODING = {'application/json': 1, 'text/plain': 2, 'application/xml': 3}


def encode_method(method_str):
    """Encode HTTP methods into numeric categories for Random Forest input."""
    return METHOD_ENCODING.get(str(method_str).upper(), 5)


def encode_content_type(ct_str):
    """Encode HTTP Content-Type headers into numeric categories for ML input."""
    ct = str(ct_str).lower().split(';')[0].strip()
    return CONTENT_TYPE_ENCODING.get(ct, 4)


def seconds_since_midnight():
    """Calculate the number of seconds since midnight as a time feature for ML."""
    now = datetime.now()
    return (now.hour * 3600) + (now.minute * 60) + now.second


def build_safe_url(raw_url):
    """
    Percent-encode a raw, possibly-hostile URL to prevent crashes in urllib,
    preserving existing query parameters and percent-encoding tokens.
    """
    parts = urlsplit(raw_url)
    safe_path = quote(parts.path, safe="/%")
    safe_query = quote(parts.query, safe="=&%")
    safe_fragment = quote(parts.fragment, safe="%")
    return urlunsplit((parts.scheme, parts.netloc, safe_path, safe_query, safe_fragment))

# ---------------------------------------------------------------------------
# Attack Signature Verification helper
# ---------------------------------------------------------------------------
def check_payload_malicious(payload):
    """
    Scans the request payloads or paths for common injection attack signatures
    (e.g., SQL injections, directory traversals, cross-site scripting tags).
    """
    payload = str(payload).lower()
    signatures = [
        "'", "union", "select", "or 1=1", "drop", "--", "#",
        "threads=", "flood=true", "login_attempts=", "root", "admin", "password=",
        "..", "etc/passwd", "<script", "onerror=", "javascript:", "%00"
    ]
    return 1 if any(sig in payload for sig in signatures) else 0
