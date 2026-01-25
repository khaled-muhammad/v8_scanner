"""
SecureVault - Intentionally Vulnerable Web Application
For V-8 Scanner Demonstration Only

WARNING: This application contains INTENTIONAL security vulnerabilities.
DO NOT deploy in production environments.
"""

import os
import subprocess
import sqlite3
import jwt
import requests
from functools import wraps
from flask import Flask, request, render_template, redirect, jsonify, make_response, url_for, send_file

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
    token = request.cookies.get('token')
    if not token:
        return None
    try:
        # VULNERABLE: Accepts 'none' algorithm
        payload = jwt.decode(token, config.SECRET_KEY, algorithms=["HS256", "none"])
        return payload
    except:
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
    """Login page - VULNERABLE: No rate limiting, weak passwords allowed."""
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        conn = database.get_db()
        cursor = conn.cursor()
        
        # VULNERABLE: SQL Injection in login
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            cursor.execute(query)
            user = cursor.fetchone()
            
            if user:
                # Create JWT token
                token = jwt.encode({
                    'user_id': user['id'],
                    'username': user['username'],
                    'role': user['role']
                }, config.SECRET_KEY, algorithm=config.JWT_ALGORITHM)
                
                response = make_response(redirect('/dashboard'))
                response.set_cookie('token', token)
                return response
            else:
                error = "Invalid credentials"
        except Exception as e:
            error = f"Database error: {str(e)}"
        finally:
            conn.close()
    
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    """Logout user."""
    response = make_response(redirect('/'))
    response.delete_cookie('token')
    return response

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Register page - VULNERABLE: No input validation."""
    error = None
    success = None
    
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        email = request.form.get('email', '')
        
        conn = database.get_db()
        cursor = conn.cursor()
        
        try:
            # VULNERABLE: No password strength requirements
            cursor.execute(
                'INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)',
                (username, password, email, 'user')
            )
            conn.commit()
            success = "Account created! Please login."
        except sqlite3.IntegrityError:
            error = "Username already exists"
        except Exception as e:
            error = str(e)
        finally:
            conn.close()
    
    return render_template('register.html', error=error, success=success)

# ============================================================================
# SEARCH - XSS VULNERABLE
# ============================================================================

@app.route('/search')
def search():
    """Search page - VULNERABLE: Reflected XSS."""
    query = request.args.get('q', '')
    results = []
    
    if query:
        conn = database.get_db()
        cursor = conn.cursor()
        # Safe query but XSS in template
        cursor.execute("SELECT * FROM users WHERE username LIKE ?", (f'%{query}%',))
        results = cursor.fetchall()
        conn.close()
    
    # VULNERABLE: Query is reflected without sanitization in template
    return render_template('search.html', query=query, results=results)

# ============================================================================
# PROTECTED ROUTES
# ============================================================================

@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard."""
    user = get_current_user()
    
    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM files WHERE user_id = ?", (user['user_id'],))
    files = cursor.fetchall()
    conn.close()
    
    return render_template('dashboard.html', user=user, files=files)

@app.route('/admin')
@login_required
def admin():
    """Admin panel - VULNERABLE: Broken Access Control."""
    user = get_current_user()
    
    # VULNERABLE: Only checks if user exists, not if they are admin
    # Should check: if user['role'] != 'admin': return "Access denied", 403
    
    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, role FROM users")
    users = cursor.fetchall()
    conn.close()
    
    return render_template('admin.html', user=user, users=users)

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    """Settings page - VULNERABLE: No CSRF protection."""
    user = get_current_user()
    message = None
    
    if request.method == 'POST':
        new_email = request.form.get('email', '')
        
        conn = database.get_db()
        cursor = conn.cursor()
        # VULNERABLE: No CSRF token validation
        cursor.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, user['user_id']))
        conn.commit()
        conn.close()
        message = "Email updated successfully!"
    
    return render_template('settings.html', user=user, message=message)

# ============================================================================
# API ENDPOINTS - VARIOUS VULNERABILITIES
# ============================================================================

@app.route('/api/users')
def api_users():
    """Get user by ID - VULNERABLE: SQL Injection."""
    user_id = request.args.get('id', '')
    
    conn = database.get_db()
    cursor = conn.cursor()
    
    # VULNERABLE: Direct string interpolation
    query = f"SELECT id, username, email, role FROM users WHERE id = {user_id}"
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        if user:
            return jsonify(dict(user))
        return jsonify({"error": "User not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/profile/<int:user_id>')
@login_required
def api_profile(user_id):
    """Get user profile - VULNERABLE: IDOR."""
    # VULNERABLE: No check if current user owns this profile
    
    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return jsonify({
            "id": user['id'],
            "username": user['username'],
            "email": user['email'],
            "role": user['role'],
            "api_key": user['api_key'],  # SENSITIVE DATA LEAKED
            "credit_card": user['credit_card'],  # SENSITIVE DATA LEAKED
            "ssn": user['ssn']  # SENSITIVE DATA LEAKED
        })
    return jsonify({"error": "User not found"}), 404

@app.route('/api/fetch')
def api_fetch():
    """Fetch URL content - VULNERABLE: SSRF."""
    url = request.args.get('url', '')
    
    if not url:
        return jsonify({"error": "URL parameter required"}), 400
    
    # VULNERABLE: No URL validation, can access internal services
    try:
        response = requests.get(url, timeout=5)
        return jsonify({
            "url": url,
            "status": response.status_code,
            "content": response.text[:1000]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/ping')
def api_ping():
    """Ping host - VULNERABLE: Command Injection / RCE."""
    host = request.args.get('host', '')
    
    if not host:
        return jsonify({"error": "Host parameter required"}), 400
    
    # VULNERABLE: Direct command execution
    try:
        result = subprocess.run(
            f"ping -c 1 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=5
        )
        return jsonify({
            "host": host,
            "output": result.stdout,
            "error": result.stderr
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/download')
def download():
    """Download file - VULNERABLE: Path Traversal / LFI."""
    filename = request.args.get('file', '')
    
    if not filename:
        return "File parameter required", 400
    
    # VULNERABLE: No path sanitization
    filepath = os.path.join('uploads', filename)
    
    try:
        return send_file(filepath)
    except:
        # VULNERABLE: Also allows reading arbitrary files
        try:
            with open(filename, 'r') as f:
                return f.read()
        except Exception as e:
            return f"Error: {str(e)}", 404

@app.route('/redirect')
def redirect_page():
    """Redirect to URL - VULNERABLE: Open Redirect."""
    url = request.args.get('url', '/')
    
    # VULNERABLE: No validation of redirect target
    return redirect(url)

@app.route('/api/auth', methods=['POST'])
def api_auth():
    """API authentication - VULNERABLE: JWT weaknesses."""
    data = request.get_json() or {}
    username = data.get('username', '')
    password = data.get('password', '')
    
    conn = database.get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
    user = cursor.fetchone()
    conn.close()
    
    if user:
        # VULNERABLE: Weak secret, algorithm confusion possible
        token = jwt.encode({
            'user_id': user['id'],
            'username': user['username'],
            'role': user['role'],
            'is_admin': user['role'] == 'admin'
        }, config.SECRET_KEY, algorithm=config.JWT_ALGORITHM)
        
        return jsonify({"token": token, "message": "Login successful"})
    
    return jsonify({"error": "Invalid credentials"}), 401

@app.route('/api/debug')
def api_debug():
    """Debug endpoint - VULNERABLE: Information Disclosure."""
    return jsonify({
        "app_version": "1.0.0",
        "debug_mode": True,
        "secret_key": config.SECRET_KEY[:10] + "...",  # LEAKED
        "database": config.DATABASE,
        "environment": dict(os.environ)  # MASSIVE INFO LEAK
    })

# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', error="Page not found"), 404

@app.errorhandler(500)
def server_error(e):
    # VULNERABLE: Stack trace exposure
    return f"Server error: {str(e)}", 500

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║         SecureVault - Vulnerable Demo Application             ║
    ║                                                               ║
    ║  WARNING: This app contains INTENTIONAL vulnerabilities!      ║
    ║  For V-8 Scanner demonstration only.                          ║
    ║                                                               ║
    ║  DO NOT deploy in production!                                 ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
