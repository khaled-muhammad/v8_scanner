"""
MedPortal - Intentionally Vulnerable Web Application (v2)
For V-8 Scanner Demonstration Only

WARNING: This application contains INTENTIONAL security vulnerabilities.
DO NOT deploy in production environments.

THEME: Medical patient portal with appointment scheduling, lab results,
       prescriptions, and doctor messaging.
"""

import os
import subprocess
import sqlite3
import hashlib
import jwt
import requests
import xml.etree.ElementTree as ET
from functools import wraps
from flask import (
    Flask, request, render_template, redirect, jsonify,
    make_response, url_for, send_file, Response
)

import config
import database

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

# Initialize database on startup
database.init_db()

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def get_current_user():
    """Get current user from JWT token (VULNERABLE: weak validation)."""
    token = request.cookies.get('session_token')
    if not token:
        return None
    try:
        # VULNERABLE: Accepts 'none' algorithm — forged tokens bypass auth
        payload = jwt.decode(token, config.SECRET_KEY, algorithms=["HS256", "none"])
        return payload
    except Exception:
        return None


def login_required(f):
    """Decorator for protected routes."""
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_user()
        if not user:
            return redirect('/login')
        return f(*args, **kwargs)
    return decorated


# ============================================================================
# PUBLIC ROUTES
# ============================================================================

@app.route('/')
def index():
    """Landing page."""
    user = get_current_user()
    return render_template('index.html', user=user)


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login — VULNERABLE: Second-order SQL Injection via ORDER BY."""
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        conn = database.get_db()
        cursor = conn.cursor()

        # VULNERABLE: SQL Injection — uses f-string inside WHERE clause
        # Hash the password with MD5 before comparing (still weak!)
        pw_hash = hashlib.md5(password.encode()).hexdigest()
        query = f"SELECT * FROM patients WHERE username = '{username}' AND password_hash = '{pw_hash}'"
        try:
            cursor.execute(query)
            user = cursor.fetchone()

            if user:
                token = jwt.encode({
                    'user_id': user['id'],
                    'username': user['username'],
                    'role': user['role'],
                    'dept': user['department']
                }, config.SECRET_KEY, algorithm=config.JWT_ALGORITHM)

                response = make_response(redirect('/portal'))
                response.set_cookie('session_token', token)
                return response
            else:
                error = "Invalid username or password"
        except Exception as e:
            error = f"System error: {str(e)}"
        finally:
            conn.close()

    return render_template('login.html', error=error)


@app.route('/logout')
def logout():
    """Logout user."""
    response = make_response(redirect('/'))
    response.delete_cookie('session_token')
    return response


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Patient registration — VULNERABLE: No CSRF, no input validation."""
    error = None
    success = None

    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        email = request.form.get('email', '')
        full_name = request.form.get('full_name', '')

        conn = database.get_db()
        cursor = conn.cursor()

        try:
            # VULNERABLE: Password stored as weak MD5 hash (trivially reversible)
            pw_hash = hashlib.md5(password.encode()).hexdigest()
            cursor.execute(
                '''INSERT INTO patients (username, password_hash, email, full_name, role, department)
                   VALUES (?, ?, ?, ?, ?, ?)''',
                (username, pw_hash, email, full_name, 'patient', 'general')
            )
            conn.commit()
            success = "Registration successful! Please login."
        except sqlite3.IntegrityError:
            error = "Username already exists"
        except Exception as e:
            error = str(e)
        finally:
            conn.close()

    return render_template('register.html', error=error, success=success)


# ============================================================================
# SEARCH — XSS VULNERABLE (Stored + Reflected)
# ============================================================================

@app.route('/search')
def search():
    """Search doctors — VULNERABLE: Stored XSS via doctor notes + Reflected XSS."""
    query = request.args.get('q', '')
    results = []
    specialty_filter = request.args.get('specialty', '')

    if query:
        conn = database.get_db()
        cursor = conn.cursor()
        # Safe SQL query but XSS in template rendering
        cursor.execute(
            "SELECT * FROM doctors WHERE full_name LIKE ? OR specialty LIKE ?",
            (f'%{query}%', f'%{query}%')
        )
        results = cursor.fetchall()
        conn.close()

    # VULNERABLE: query and specialty_filter reflected unsanitized in template
    return render_template('search.html', query=query, results=results,
                           specialty=specialty_filter)


# ============================================================================
# PROTECTED ROUTES
# ============================================================================

@app.route('/portal')
@login_required
def portal():
    """Patient portal dashboard."""
    user = get_current_user()

    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM appointments WHERE patient_id = ? ORDER BY appointment_date DESC",
        (user['user_id'],)
    )
    appointments = cursor.fetchall()

    cursor.execute(
        "SELECT * FROM lab_results WHERE patient_id = ? ORDER BY result_date DESC",
        (user['user_id'],)
    )
    labs = cursor.fetchall()
    conn.close()

    return render_template('dashboard.html', user=user,
                           appointments=appointments, labs=labs)


@app.route('/admin')
@login_required
def admin():
    """Admin panel — VULNERABLE: Broken Access Control.
    Only checks login, does NOT verify role == 'admin'.
    """
    user = get_current_user()
    # VULNERABLE: Missing role check — any authenticated user can reach admin
    # Should have: if user['role'] != 'admin': abort(403)

    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role, department, full_name FROM patients")
    users = cursor.fetchall()
    conn.close()

    return render_template('admin.html', user=user, users=users)


@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    """Account settings — VULNERABLE: No CSRF protection, Stored XSS in bio field."""
    user = get_current_user()
    message = None

    if request.method == 'POST':
        new_email = request.form.get('email', '')
        new_phone = request.form.get('phone', '')

        conn = database.get_db()
        cursor = conn.cursor()
        # VULNERABLE: No CSRF token; also the phone field is stored and
        # rendered with |safe elsewhere, allowing Stored XSS
        cursor.execute(
            "UPDATE patients SET email = ?, phone = ? WHERE id = ?",
            (new_email, new_phone, user['user_id'])
        )
        conn.commit()
        conn.close()
        message = "Profile updated successfully!"

    return render_template('settings.html', user=user, message=message)


# ============================================================================
# API ENDPOINTS — VARIOUS VULNERABILITIES
# ============================================================================

@app.route('/api/patients')
def api_patients():
    """List patients — VULNERABLE: SQL Injection via sort parameter."""
    sort_col = request.args.get('sort', 'id')
    dept = request.args.get('dept', '')

    conn = database.get_db()
    cursor = conn.cursor()

    # VULNERABLE: SQL Injection via ORDER BY / filter concatenation
    # Different from v1: injection point is in ORDER BY clause,
    # requiring different exploitation techniques
    if dept:
        query = f"SELECT id, username, email, role, department FROM patients WHERE department = '{dept}' ORDER BY {sort_col}"
    else:
        query = f"SELECT id, username, email, role, department FROM patients ORDER BY {sort_col}"

    try:
        cursor.execute(query)
        patients = cursor.fetchall()
        return jsonify([dict(p) for p in patients])
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/records/<int:patient_id>')
@login_required
def api_records(patient_id):
    """Get patient medical records — VULNERABLE: IDOR.
    No check that the requesting user owns these records.
    """
    # VULNERABLE: Any authenticated user can access any patient's records
    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM patients WHERE id = ?", (patient_id,))
    patient = cursor.fetchone()
    conn.close()

    if patient:
        return jsonify({
            "id": patient['id'],
            "username": patient['username'],
            "full_name": patient['full_name'],
            "email": patient['email'],
            "role": patient['role'],
            "department": patient['department'],
            "insurance_id": patient['insurance_id'],    # SENSITIVE
            "ssn": patient['ssn'],                      # SENSITIVE
            "medical_record": patient['medical_record'],# SENSITIVE
            "phone": patient['phone']                   # SENSITIVE
        })
    return jsonify({"error": "Patient not found"}), 404


@app.route('/api/proxy')
def api_proxy():
    """Fetch external lab results — VULNERABLE: SSRF.
    No validation on the target URL.
    """
    target = request.args.get('url', '')
    if not target:
        return jsonify({"error": "url parameter required"}), 400

    # VULNERABLE: Unrestricted SSRF — can reach internal services, cloud metadata
    try:
        resp = requests.get(target, timeout=5, allow_redirects=True)
        return jsonify({
            "requested_url": target,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body": resp.text[:2000]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/diagnostics')
def api_diagnostics():
    """Network diagnostics — VULNERABLE: Command Injection / RCE.
    Uses nslookup instead of ping (different binary, different payloads).
    """
    target = request.args.get('target', '')
    tool = request.args.get('tool', 'nslookup')  # nslookup or tracert

    if not target:
        return jsonify({"error": "target parameter required"}), 400

    # VULNERABLE: Shell injection via unsanitized target in command string
    try:
        cmd = f"{tool} {target}"
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=10
        )
        return jsonify({
            "tool": tool,
            "target": target,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.returncode
        })
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Command timed out"}), 408
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/reports')
def api_reports():
    """Download lab report — VULNERABLE: Path Traversal / LFI.
    Uses a 'report' query param that feeds directly into open().
    """
    report_name = request.args.get('file', '')
    if not report_name:
        return "file parameter required", 400

    # VULNERABLE: No path sanitization — read arbitrary files
    report_path = os.path.join('reports', report_name)
    try:
        return send_file(report_path)
    except Exception:
        # VULNERABLE: Fallback reads ANY path on the filesystem
        try:
            with open(report_name, 'r') as f:
                content = f.read()
            return Response(content, mimetype='text/plain')
        except Exception as e:
            return f"Report not found: {str(e)}", 404


@app.route('/goto')
def goto():
    """External link redirector — VULNERABLE: Open Redirect.
    No validation on the target URL.
    """
    dest = request.args.get('url', '/')
    # VULNERABLE: Unvalidated redirect — phishing via trusted domain
    return redirect(dest)


@app.route('/api/auth', methods=['POST'])
def api_auth():
    """API token auth — VULNERABLE: JWT weaknesses (same as cookie auth)."""
    data = request.get_json() or {}
    username = data.get('username', '')
    password = data.get('password', '')

    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM patients WHERE username = ? AND password_hash = ?",
        (username, password)
    )
    user = cursor.fetchone()
    conn.close()

    if user:
        token = jwt.encode({
            'user_id': user['id'],
            'username': user['username'],
            'role': user['role'],
            'dept': user['department'],
            'is_admin': user['role'] == 'admin'
        }, config.SECRET_KEY, algorithm=config.JWT_ALGORITHM)

        return jsonify({"token": token, "message": "Authentication successful"})

    return jsonify({"error": "Invalid credentials"}), 401


@app.route('/api/debug')
def api_debug():
    """System health/debug — VULNERABLE: Information Disclosure.
    Exposes config secrets and environment variables.
    """
    return jsonify({
        "app_name": "MedPortal",
        "version": "2.0.0",
        "debug_mode": True,
        "jwt_secret": config.SECRET_KEY[:12] + "...",       # LEAKED
        "jwt_algorithm": config.JWT_ALGORITHM,
        "db_path": config.DATABASE,
        "environment": dict(os.environ),                    # MASSIVE LEAK
        "python_version": os.popen("python --version").read().strip(),
        "internal_services": {
            "db": "sqlite:///" + config.DATABASE,
            "cache": "redis://localhost:6379",
            "queue": "amqp://guest:guest@localhost:5672"
        }
    })


# ============================================================================
# ADDITIONAL ENDPOINTS (expand attack surface)
# ============================================================================

@app.route('/api/appointments', methods=['GET', 'POST'])
@login_required
def api_appointments():
    """Manage appointments — VULNERABLE: Mass assignment."""
    user = get_current_user()

    if request.method == 'POST':
        data = request.get_json() or {}
        conn = database.get_db()
        cursor = conn.cursor()
        # VULNERABLE: Accepts any field from JSON body including 'status'
        # which should only be settable by doctors
        cursor.execute(
            '''INSERT INTO appointments (patient_id, doctor_id, appointment_date, reason, status)
               VALUES (?, ?, ?, ?, ?)''',
            (user['user_id'],
             data.get('doctor_id', 1),
             data.get('date', ''),
             data.get('reason', ''),
             data.get('status', 'pending'))
        )
        conn.commit()
        conn.close()
        return jsonify({"message": "Appointment created"}), 201

    # GET — return user's appointments
    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM appointments WHERE patient_id = ?",
        (user['user_id'],)
    )
    appts = cursor.fetchall()
    conn.close()
    return jsonify([dict(a) for a in appts])


@app.route('/api/messages', methods=['GET', 'POST'])
@login_required
def api_messages():
    """Doctor-patient messaging."""
    user = get_current_user()

    if request.method == 'POST':
        data = request.get_json() or {}
        body = data.get('body', '')
        recipient = data.get('recipient_id', '')

        conn = database.get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO messages (sender_id, recipient_id, body) VALUES (?, ?, ?)",
            (user['user_id'], recipient, body)
        )
        conn.commit()
        conn.close()
        return jsonify({"message": "Sent"}), 201

    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM messages WHERE sender_id = ? OR recipient_id = ? ORDER BY created_at DESC",
        (user['user_id'], user['user_id'])
    )
    msgs = cursor.fetchall()
    conn.close()
    return jsonify([dict(m) for m in msgs])


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', error="Page not found"), 404


@app.errorhandler(500)
def server_error(e):
    # VULNERABLE: Stack trace exposure
    return f"Internal Server Error: {str(e)}", 500


# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║            MedPortal - Vulnerable Demo Application            ║
    ║                                                               ║
    ║  WARNING: This app contains INTENTIONAL vulnerabilities!      ║
    ║  For V-8 Scanner demonstration only.                          ║
    ║                                                               ║
    ║  DO NOT deploy in production!                                 ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
