import sqlite3
import hashlib
import config


def get_db():
    """Get database connection."""
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the database with sample medical data."""
    conn = get_db()
    cursor = conn.cursor()

    # Patients table (replaces users)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT,
            full_name TEXT,
            role TEXT DEFAULT 'patient',
            department TEXT DEFAULT 'general',
            phone TEXT,
            insurance_id TEXT,
            ssn TEXT,
            medical_record TEXT
        )
    ''')

    # Doctors table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS doctors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            specialty TEXT,
            email TEXT,
            phone TEXT,
            license_number TEXT,
            bio TEXT
        )
    ''')

    # Appointments table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER,
            doctor_id INTEGER,
            appointment_date TEXT,
            reason TEXT,
            status TEXT DEFAULT 'pending',
            FOREIGN KEY (patient_id) REFERENCES patients(id),
            FOREIGN KEY (doctor_id) REFERENCES doctors(id)
        )
    ''')

    # Lab results table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS lab_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER,
            test_name TEXT,
            result_value TEXT,
            result_date TEXT,
            notes TEXT,
            FOREIGN KEY (patient_id) REFERENCES patients(id)
        )
    ''')

    # Messages table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER,
            recipient_id INTEGER,
            body TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # ----- Sample patients (INTENTIONALLY WEAK PASSWORDS stored as MD5) -----
    sample_patients = [
        ('dr_admin', hashlib.md5(b'admin2024').hexdigest(),
         'admin@medportal.local', 'Dr. Sarah Admin', 'admin', 'administration',
         '555-0100', 'INS-ADMIN-001', '111-22-3333', 'MRN-0001'),
        ('patient_jones', hashlib.md5(b'jones123').hexdigest(),
         'jones@gmail.com', 'Michael Jones', 'patient', 'cardiology',
         '555-0201', 'INS-BCB-44821', '222-33-4444', 'MRN-0042'),
        ('patient_lee', hashlib.md5(b'password1').hexdigest(),
         'lee.maria@yahoo.com', 'Maria Lee', 'patient', 'neurology',
         '555-0302', 'INS-UHC-77102', '333-44-5555', 'MRN-0083'),
        ('nurse_chen', hashlib.md5(b'nurse2024').hexdigest(),
         'chen@medportal.local', 'Linda Chen', 'nurse', 'emergency',
         '555-0403', 'INS-MED-99201', '444-55-6666', 'MRN-0124'),
        ('dr_patel', hashlib.md5(b'patel!doc').hexdigest(),
         'patel@medportal.local', 'Dr. Raj Patel', 'doctor', 'orthopedics',
         '555-0504', 'INS-AET-33009', '555-66-7777', 'MRN-0165'),
    ]

    for p in sample_patients:
        try:
            cursor.execute(
                '''INSERT INTO patients
                   (username, password_hash, email, full_name, role, department,
                    phone, insurance_id, ssn, medical_record)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                p
            )
        except sqlite3.IntegrityError:
            pass

    # ----- Sample doctors -----
    sample_doctors = [
        ('Dr. Sarah Admin', 'General Medicine', 'admin@medportal.local',
         '555-0100', 'LIC-GM-001', 'Board certified in general medicine.'),
        ('Dr. Raj Patel', 'Orthopedics', 'patel@medportal.local',
         '555-0504', 'LIC-OR-042', 'Fellowship-trained orthopedic surgeon.'),
        ('Dr. Emily Zhao', 'Cardiology', 'zhao@medportal.local',
         '555-0605', 'LIC-CA-078', 'Specializes in interventional cardiology.'),
        ('Dr. James Okafor', 'Neurology', 'okafor@medportal.local',
         '555-0706', 'LIC-NE-115', 'Expert in movement disorders and epilepsy.'),
    ]

    for d in sample_doctors:
        try:
            cursor.execute(
                '''INSERT INTO doctors (full_name, specialty, email, phone, license_number, bio)
                   VALUES (?, ?, ?, ?, ?, ?)''',
                d
            )
        except Exception:
            pass

    # ----- Sample appointments -----
    sample_appointments = [
        (2, 3, '2026-12-01 09:00', 'Chest pain follow-up', 'confirmed'),
        (2, 3, '2026-12-15 14:30', 'ECG review', 'pending'),
        (3, 4, '2026-12-03 10:00', 'Migraine evaluation', 'confirmed'),
        (4, 1, '2026-12-05 08:00', 'Annual physical', 'pending'),
    ]

    for a in sample_appointments:
        try:
            cursor.execute(
                '''INSERT INTO appointments (patient_id, doctor_id, appointment_date, reason, status)
                   VALUES (?, ?, ?, ?, ?)''',
                a
            )
        except Exception:
            pass

    # ----- Sample lab results -----
    sample_labs = [
        (2, 'Complete Blood Count', 'WBC: 7.2, RBC: 4.8, Hgb: 14.1', '2026-11-20', 'Within normal limits'),
        (2, 'Lipid Panel', 'LDL: 142, HDL: 45, Triglycerides: 180', '2026-11-20', 'LDL elevated'),
        (3, 'MRI Brain', 'No acute intracranial abnormality', '2026-11-18', 'Follow-up in 6 months'),
        (3, 'Thyroid Panel', 'TSH: 2.1, Free T4: 1.3', '2026-11-19', 'Normal'),
    ]

    for l in sample_labs:
        try:
            cursor.execute(
                '''INSERT INTO lab_results (patient_id, test_name, result_value, result_date, notes)
                   VALUES (?, ?, ?, ?, ?)''',
                l
            )
        except Exception:
            pass

    conn.commit()
    conn.close()
    print("[+] MedPortal database initialized with sample data")


if __name__ == "__main__":
    init_db()
