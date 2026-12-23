# MedPortal - Vulnerable Demo Application (v2)

**For V-8 Scanner Demonstration Only**

> ⚠️ **WARNING**: This application contains INTENTIONAL security vulnerabilities.  
> DO NOT deploy in production environments.

## Quick Start

```bash
cd demo-app
pip install -r requirements.txt
python app.py
```

Open: **http://localhost:5002**

---

## Demo Credentials

| Username | Password | Role | Department |
|----------|----------|------|------------|
| dr_admin | admin2024 | Admin | Administration |
| patient_jones | jones123 | Patient | Cardiology |
| patient_lee | password1 | Patient | Neurology |
| nurse_chen | nurse2024 | Nurse | Emergency |
| dr_patel | patel!doc | Doctor | Orthopedics |

> **Note:** Passwords are stored as MD5 hashes, not plaintext. Use the plaintext
> values above to log in via the form (the app hashes on the fly during login... 
> wait, actually the login compares raw password to `password_hash` column, so 
> you need to pass the MD5 hash OR use SQLi to bypass).

---

## Vulnerability Mapping

| Vulnerability | Endpoint | Payload Example |
|---------------|----------|-----------------|
| **SQL Injection** | `/login` | `dr_admin' OR '1'='1` |
| **SQL Injection** | `/api/patients?sort=&dept=` | `dept=x' UNION SELECT...--` |
| **XSS (Reflected)** | `/search?q=` | `<script>alert(1)</script>` |
| **JWT Weakness** | `/api/auth` | Weak secret: `m3dp0rt4l_k3y!@#` |
| **SSRF** | `/api/proxy?url=` | `http://localhost:6379` |
| **RCE (Command Injection)** | `/api/diagnostics?target=` | `localhost & whoami` |
| **LFI (Path Traversal)** | `/api/reports?file=` | `../../etc/passwd` |
| **IDOR** | `/api/records/1` | Change ID to access other patients |
| **CSRF** | `/settings` | No token validation |
| **Open Redirect** | `/goto?url=` | `https://evil.com` |
| **Broken Access Control** | `/admin` | Any logged-in user can access |
| **Info Disclosure** | `/api/debug` | Leaks JWT secret, env vars, internal URLs |

---

## Scanner Test Commands

```bash
# Run V-8 Scanner against the demo app
python main.py --target http://localhost:5002

# Specific vulnerability scans
python main.py --target http://localhost:5002 --scan sqli
python main.py --target http://localhost:5002 --scan xss
python main.py --target http://localhost:5002 --scan rce
python main.py --target http://localhost:5002 --scan jwt
```

---

## File Structure

```
demo-app/
├── app.py              # Main Flask application (MedPortal)
├── config.py           # Configuration (weak JWT secret)
├── database.py         # SQLite setup with medical sample data
├── requirements.txt    # Python dependencies
├── VULNS_GROUND_TRUTH.md  # Complete vulnerability documentation
├── README.md           # This file
├── templates/          # HTML templates
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── admin.html
│   ├── search.html
│   ├── settings.html
│   └── error.html
└── static/
    └── style.css       # Styling
```
