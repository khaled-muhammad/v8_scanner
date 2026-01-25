import sqlite3
import config

def get_db():
    """Get database connection."""
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize the database with sample data."""
    conn = get_db()
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user',
            api_key TEXT,
            credit_card TEXT,
            ssn TEXT
        )
    ''')
    
    # Create files table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            filename TEXT NOT NULL,
            filepath TEXT NOT NULL,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    # Create logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT,
            user_id INTEGER,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Insert sample users (INTENTIONALLY WEAK PASSWORDS)
    sample_users = [
        ('admin', 'admin123', 'admin@securevault.com', 'admin', 'sk_live_abc123xyz', '4111-1111-1111-1111', '123-45-6789'),
        ('john_doe', 'password', 'john@example.com', 'user', 'sk_live_john456', '4222-2222-2222-2222', '234-56-7890'),
        ('jane_smith', '123456', 'jane@example.com', 'user', 'sk_live_jane789', '4333-3333-3333-3333', '345-67-8901'),
        ('bob_wilson', 'qwerty', 'bob@example.com', 'moderator', 'sk_live_bob012', '4444-4444-4444-4444', '456-78-9012'),
    ]
    
    for user in sample_users:
        try:
            cursor.execute(
                'INSERT INTO users (username, password, email, role, api_key, credit_card, ssn) VALUES (?, ?, ?, ?, ?, ?, ?)',
                user
            )
        except sqlite3.IntegrityError:
            pass  # User already exists
    
    # Insert sample files
    sample_files = [
        (1, 'budget_2024.xlsx', '/files/admin/budget_2024.xlsx'),
        (1, 'passwords.txt', '/files/admin/passwords.txt'),
        (2, 'resume.pdf', '/files/john/resume.pdf'),
        (3, 'photo.jpg', '/files/jane/photo.jpg'),
    ]
    
    for file in sample_files:
        try:
            cursor.execute(
                'INSERT INTO files (user_id, filename, filepath) VALUES (?, ?, ?)',
                file
            )
        except:
            pass
    
    conn.commit()
    conn.close()
    print("[+] Database initialized with sample data")

if __name__ == "__main__":
    init_db()
