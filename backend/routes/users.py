from flask import Blueprint, request, jsonify

# Import database and collections
from database import crud_users_col

# Initialize Blueprint
users_bp = Blueprint('users', __name__)

# ---------------------------------------------------------------------------
# CRUD Helpers
# ---------------------------------------------------------------------------
def _next_user_id():
    """Generates the next unique integer id for CRUD Users."""
    last = crud_users_col.find_one(sort=[("id", -1)])
    return (last["id"] + 1) if last else 1


def _serialize_user(user):
    """Utility function to strip mongo ObjectId from the returned dict."""
    user = dict(user)
    if '_id' in user:
        del user['_id']
    return user


# ---------------------------------------------------------------------------
# GET: Retrieve all CRUD Users
# ---------------------------------------------------------------------------
@users_bp.route('/api/users', methods=['GET'])
def get_crud_users():
    try:
        query = {}

        role = request.args.get('role')
        if role:
            query['role'] = {'$regex': f'^{role}$', '$options': 'i'}

        search = request.args.get('search')
        if search:
            query['name'] = {'$regex': search, '$options': 'i'}

        cursor = crud_users_col.find(query).sort('id', 1)
        users = [_serialize_user(u) for u in cursor]

        page = request.args.get('page', type=int)
        limit = request.args.get('limit', type=int)
        if page and limit:
            start = (page - 1) * limit
            users = users[start:start + limit]

        return jsonify({"count": len(users), "users": users}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# GET: Count summary of roles
# ---------------------------------------------------------------------------
@users_bp.route('/api/users/count', methods=['GET'])
def count_crud_users():
    try:
        total = crud_users_col.count_documents({})
        role_counts = {}
        for u in crud_users_col.find():
            role_counts[u['role']] = role_counts.get(u['role'], 0) + 1
        return jsonify({"total_users": total, "by_role": role_counts}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# GET: Retrieve specific user
# ---------------------------------------------------------------------------
@users_bp.route('/api/users/<int:user_id>', methods=['GET'])
def get_crud_user(user_id):
    try:
        user = crud_users_col.find_one({"id": user_id})
        if user is None:
            return jsonify({"error": f"User with id {user_id} not found"}), 404
        return jsonify(_serialize_user(user)), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# POST: Create a new user
# ---------------------------------------------------------------------------
@users_bp.route('/api/users', methods=['POST'])
def create_crud_user():
    try:
        data = request.json or {}
        name = (data.get('name') or '').strip()

        if not name:
            return jsonify({"error": "Missing or empty 'name' field"}), 400

        if crud_users_col.find_one({"name": {'$regex': f'^{name}$', '$options': 'i'}}):
            return jsonify({"error": f"User '{name}' already exists"}), 409

        new_user = {
            "id": _next_user_id(),
            "name": name,
            "role": (data.get('role') or 'student').strip()
        }
        crud_users_col.insert_one(new_user)
        return jsonify(_serialize_user(new_user)), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# PUT: Update specific user details
# ---------------------------------------------------------------------------
@users_bp.route('/api/users/<int:user_id>', methods=['PUT'])
def update_crud_user(user_id):
    try:
        user = crud_users_col.find_one({"id": user_id})
        if user is None:
            return jsonify({"error": f"User with id {user_id} not found"}), 404

        data = request.json or {}
        updates = {}
        if data.get('name', '').strip():
            updates['name'] = data['name'].strip()
        if data.get('role', '').strip():
            updates['role'] = data['role'].strip()

        if updates:
            crud_users_col.update_one({"id": user_id}, {"$set": updates})

        updated_user = crud_users_col.find_one({"id": user_id})
        return jsonify(_serialize_user(updated_user)), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# DELETE: Remove specific user record
# ---------------------------------------------------------------------------
@users_bp.route('/api/users/<int:user_id>', methods=['DELETE'])
def delete_crud_user(user_id):
    try:
        result = crud_users_col.delete_one({"id": user_id})
        if result.deleted_count == 0:
            return jsonify({"error": f"User with id {user_id} not found"}), 404
        return jsonify({"message": f"User {user_id} deleted"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
