import os
import secrets
import smtplib
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from flask import Blueprint, request, jsonify
import bcrypt

# Import database and collections
from database import db, users_col

# Initialize Blueprint
auth_bp = Blueprint('auth', __name__)

# ---------------------------------------------------------------------------
# POST: Admin Sign In
# ---------------------------------------------------------------------------
@auth_bp.route('/api/auth/login', methods=['POST'])
def login():
    try:
        data = request.json or {}
        username = data.get('username', '').strip().lower()
        password = data.get('password', '')

        if not username or not password:
            return jsonify({"error": "Username and password are required."}), 400

        user = users_col.find_one({"username": username})
        if not user:
            return jsonify({"error": "Invalid username or password."}), 401

        # Check bcrypt hash match
        if bcrypt.checkpw(password.encode('utf-8'), user['password'].encode('utf-8')):
            return jsonify({"success": True, "username": username})
        else:
            return jsonify({"error": "Invalid username or password."}), 401
    except Exception as e:
        return jsonify({"error": "Internal authentication server error."}), 500


# ---------------------------------------------------------------------------
# POST: Legacy Reset Password (Clearance Code Auth)
# ---------------------------------------------------------------------------
@auth_bp.route('/api/auth/reset-password', methods=['POST'])
def reset_password_legacy():
    try:
        data = request.json or {}
        username = data.get('username', '').strip().lower()
        clearance_code = data.get('clearanceCode', '').strip().lower()
        new_password = data.get('newPassword', '')

        if not username or not clearance_code or not new_password:
            return jsonify({"error": "All fields are required."}), 400

        if clearance_code != 'nivesh':
            return jsonify({"error": "Unauthorized: Invalid Security Clearance Code."}), 403

        if username not in ['admin', 'admin@sentinel.ai']:
            return jsonify({"error": "Admin username not found."}), 404

        salt = bcrypt.gensalt(10)
        hashed_pass = bcrypt.hashpw(new_password.encode('utf-8'), salt).decode('utf-8')

        # Update all matching admin accounts
        users_col.update_one({"username": "admin"}, {"$set": {"password": hashed_pass}})
        users_col.update_one({"username": "admin@sentinel.ai"}, {"$set": {"password": hashed_pass}})
        users_col.update_one({"username": "nive5h"}, {"$set": {"password": hashed_pass}})
        return jsonify({"success": True, "message": "Password updated and synced successfully in MongoDB!"})
    except Exception as e:
        return jsonify({"error": "Password reset server error."}), 500


# ---------------------------------------------------------------------------
# POST: Send Forgot Password Email Link
# ---------------------------------------------------------------------------
@auth_bp.route('/api/auth/forgot-password', methods=['POST'])
def forgot_password():
    try:
        data = request.json or {}
        email = data.get('email', '').strip().lower()

        if not email:
            return jsonify({"error": "Email address is required."}), 400

        # Look up if a user exists with this email
        user = users_col.find_one({"email": email})
        if not user:
            return jsonify({"error": "Unauthorized email address."}), 403

        # Generate unique token
        token = secrets.token_urlsafe(32)
        expires_at = datetime.utcnow() + timedelta(hours=1)

        # Save to resets collection (clearing any old reset tokens for this email)
        db['password_resets'].update_one(
            {"email": email},
            {"$set": {"token": token, "expires_at": expires_at}},
            upsert=True
        )

        frontend_url = os.getenv('FRONTEND_URL', 'http://localhost:5173')
        reset_link = f"{frontend_url}/reset-password?token={token}"

        # Send email config
        smtp_user = os.getenv('SMTP_USER')
        smtp_password = os.getenv('SMTP_PASSWORD')
        smtp_server = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
        smtp_port = int(os.getenv('SMTP_PORT', '587'))

        email_sent = False
        if smtp_user and smtp_password:
            try:
                msg = MIMEMultipart()
                msg['From'] = smtp_user
                msg['To'] = email
                msg['Subject'] = "Password Reset Request - API Sentinel"

                body = f"""
                <html>
                <head>
                    <style>
                        body {{ font-family: Arial, sans-serif; background-color: #030814; color: #f8fafc; padding: 20px; }}
                        .card {{ background-color: #0b1220; border: 1px solid #1e293b; border-radius: 12px; padding: 32px; max-width: 480px; margin: 0 auto; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }}
                        .button {{ display: inline-block; background-color: #2563eb; color: #ffffff !important; padding: 12px 24px; text-decoration: none; border-radius: 8px; font-weight: bold; margin: 20px 0; text-align: center; }}
                        .footer {{ font-size: 11px; color: #64748b; margin-top: 32px; text-align: center; border-top: 1px solid #1e293b; pt: 16px; }}
                        h2 {{ color: #2563eb; font-size: 20px; margin-bottom: 16px; }}
                        p {{ line-height: 1.5; font-size: 14px; color: #94a3b8; }}
                    </style>
                </head>
                <body>
                    <div class="card">
                        <h2>API Sentinel</h2>
                        <p>Hello,</p>
                        <p>We received a request to reset the password for your admin account associated with <strong>{email}</strong>.</p>
                        <p>Click the button below to choose a new password. This reset link is valid for 1 hour.</p>
                        <div style="text-align: center;">
                            <a href="{reset_link}" class="button" style="color: white; text-decoration: none;">Reset Password</a>
                        </div>
                        <p>If you did not request this, you can safely ignore this email. Your password will remain unchanged.</p>
                        <p style="font-size: 12px;">If you're having trouble with the button, copy and paste this URL into your browser:</p>
                        <p style="word-break: break-all; font-size: 12px; color: #2563eb;"><a href="{reset_link}">{reset_link}</a></p>
                        <div class="footer">
                            &copy; 2026 API Sentinel. All rights reserved.
                        </div>
                    </div>
                </body>
                </html>
                """
                msg.attach(MIMEText(body, 'html'))

                server = smtplib.SMTP(smtp_server, smtp_port)
                server.starttls()
                server.login(smtp_user, smtp_password)
                server.sendmail(smtp_user, email, msg.as_string())
                server.quit()
                email_sent = True
            except Exception as e:
                print(f"[SMTP ERROR] Failed to send email: {e}")

        # Print mock_link to backend console logs for developer testing if email sending is disabled
        if not email_sent:
            print(f"\n[DEVELOPMENT MOCK EMAIL] Reset link generated for developer testing:\nTo: {email}\nLink: {reset_link}\n")
            return jsonify({
                "success": True,
                "message": "Password reset link generated. Please check your email or contact system administrator."
            })

        return jsonify({
            "success": True,
            "message": "Reset password link has been sent to your email."
        })
    except Exception as e:
        return jsonify({"error": f"Password reset request failed: {str(e)}"}), 500


# ---------------------------------------------------------------------------
# POST: Confirm Token Reset & Update Password
# ---------------------------------------------------------------------------
@auth_bp.route('/api/auth/reset-password-confirm', methods=['POST'])
def reset_password_confirm():
    try:
        data = request.json or {}
        token = data.get('token', '').strip()
        new_password = data.get('newPassword', '')

        if not token or not new_password:
            return jsonify({"error": "Token and new password are required."}), 400

        # Validate token
        reset_req = db['password_resets'].find_one({"token": token})
        if not reset_req:
            return jsonify({"error": "Invalid or expired password reset token."}), 400

        # Check expiration
        if reset_req.get('expires_at') and reset_req['expires_at'] < datetime.utcnow():
            db['password_resets'].delete_one({"token": token})
            return jsonify({"error": "Password reset token has expired."}), 400

        email = reset_req['email']

        # Enforce password strength (Capital, Numeric, Special character)
        has_capital = any(c.isupper() for c in new_password)
        has_numeric = any(c.isdigit() for c in new_password)
        has_special = any(not c.isalnum() for c in new_password)

        if not has_capital or not has_numeric or not has_special or len(new_password) < 8:
            return jsonify({
                "error": "Password is too weak. It must be at least 8 characters long and contain at least one capital letter, one number, and one special character."
            }), 400

        # Hash new password
        salt = bcrypt.gensalt(10)
        hashed_pass = bcrypt.hashpw(new_password.encode('utf-8'), salt).decode('utf-8')

        # Update all users matching this email
        users_col.update_many({"email": email}, {"$set": {"password": hashed_pass}})

        # Clean up the token
        db['password_resets'].delete_one({"token": token})

        return jsonify({
            "success": True,
            "message": "Password updated successfully! You can now log in."
        })
    except Exception as e:
        return jsonify({"error": f"Password reset confirmation failed: {str(e)}"}), 500
