# SecureVault - Vulnerable Demo Application

**For V-8 Scanner Demonstration Only**

> ⚠️ **WARNING**: This application contains INTENTIONAL security vulnerabilities.  
> DO NOT deploy in production environments.

## Quick Start

```bash
cd demo-app
pip install -r requirements.txt
python app.py
```

Open: **http://localhost:5000**

---

## Demo Credentials

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | Admin |
| john_doe | password | User |
| jane_smith | 123456 | User |
| bob_wilson | qwerty | Moderator |

---

## Vulnerability Mapping

| Vulnerability | Endpoint | Payload Example |
|---------------|----------|-----------------|
| **SQL Injection** | `/api/users?id=` | `1 OR 1=1` |
| **SQL Injection** | `/login` | `admin'--` |
| **XSS (Reflected)** | `/search?q=` | `<script>alert(1)</script>` |
| **JWT Weakness** | `/api/auth` | Weak secret: `supersecretkey123` |
| **SSRF** | `/api/fetch?url=` | `http://localhost:22` |
| **RCE (Command Injection)** | `/api/ping?host=` | `; cat /etc/passwd` |
| **LFI (Path Traversal)** | `/download?file=` | `../../../etc/passwd` |
| **IDOR** | `/api/profile/1` | Change ID to access other users |
| **CSRF** | `/settings` | No token validation |
| **Open Redirect** | `/redirect?url=` | `https://evil.com` |
| **Broken Access Control** | `/admin` | Any logged-in user can access |
| **Info Disclosure** | `/api/debug` | Leaks secret key and env vars |

---

## Scanner Test Commands

```bash
# Run V-8 Scanner against the demo app
python main.py --target http://localhost:5000

# Specific vulnerability scans
python main.py --target http://localhost:5000 --scan sqli
python main.py --target http://localhost:5000 --scan xss
python main.py --target http://localhost:5000 --scan jwt
```

---

## File Structure

```
demo-app/
├── app.py              # Main Flask application
├── config.py           # Configuration (weak secret)
├── database.py         # SQLite setup with sample data
├── requirements.txt    # Python dependencies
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
