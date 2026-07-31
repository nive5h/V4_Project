import time
from flask import Blueprint, jsonify

# Import database
from database import db

# Initialize Blueprint
diagnostics_bp = Blueprint('diagnostics', __name__)

# ---------------------------------------------------------------------------
# GET: DB connectivity check and response latency
# ---------------------------------------------------------------------------
@diagnostics_bp.route('/api/diagnostics/db-latency', methods=['GET'])
def check_db_latency():
    try:
        start_time = time.monotonic()
        db.command('ping')
        elapsed_ms = int((time.monotonic() - start_time) * 1000)
        return jsonify({
            "status": "connected",
            "db_latency_ms": elapsed_ms
        })
    except Exception as e:
        return jsonify({
            "status": "disconnected",
            "error": str(e)
        }), 500
