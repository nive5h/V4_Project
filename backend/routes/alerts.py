from datetime import datetime
from flask import Blueprint, request, jsonify

# Import database and collections
from database import alerts_col, mitigations_col

# Initialize Blueprint
alerts_bp = Blueprint('alerts', __name__)

# ---------------------------------------------------------------------------
# GET: Retrieve alerts
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/alerts', methods=['GET'])
def get_alerts():
    try:
        alerts_cursor = alerts_col.find().sort("createdAt", -1)
        alerts = []
        for alert in alerts_cursor:
            del alert['_id']
            alerts.append(alert)
        return jsonify(alerts)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# POST: Manually append alert
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/alerts', methods=['POST'])
def add_alert():
    try:
        data = request.json or {}
        data['createdAt'] = datetime.utcnow()
        alerts_col.insert_one(data)
        if '_id' in data:
            del data['_id']
        return jsonify(data), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# DELETE: Clear alerts collection history
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/alerts', methods=['DELETE'])
def clear_alerts():
    try:
        alerts_col.delete_many({})
        return jsonify({"success": True, "message": "Alerts database cleared."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# GET: Retrieve active mitigations
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/mitigations', methods=['GET'])
def get_mitigations():
    try:
        mitigations = list(mitigations_col.find({}).sort('createdAt', -1))
        return jsonify([m['action'] for m in mitigations])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# POST: Add new security mitigation rule
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/mitigations', methods=['POST'])
def add_mitigation():
    try:
        data = request.json or {}
        action = data.get('action')
        if action:
            mitigations_col.update_one(
                {"action": action},
                {"$setOnInsert": {"action": action, "createdAt": datetime.utcnow()}},
                upsert=True
            )
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# POST: Remove specific security mitigation rule
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/mitigations/remove', methods=['POST'])
def remove_mitigation():
    try:
        data = request.json or {}
        action = data.get('action')
        if action:
            mitigations_col.delete_one({"action": action})
        return jsonify({"success": True, "message": f"Mitigation {action} removed."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# DELETE: Reset/Clear mitigations rules
# ---------------------------------------------------------------------------
@alerts_bp.route('/api/mitigations', methods=['DELETE'])
def clear_mitigations():
    try:
        mitigations_col.delete_many({})
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
