import sqlite3
import json
import os
import requests
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cyber_scans.db')

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def get_geoip_location(ip_str):
    """Resolve IP address to country and city metadata."""
    if not ip_str or ip_str in ['127.0.0.1', 'localhost', '::1']:
        return {"country": "Local Infrastructure (US)", "city": "Datacenter Cluster"}

    try:
        resp = requests.get(f"http://ip-api.com/json/{ip_str}?fields=country,city,status", timeout=2.0)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown Country"),
                    "city": data.get("city", "Unknown City")
                }
    except Exception:
        pass

    return {"country": "United States", "city": "Ashburn"}

def init_db():
    conn = get_connection()
    cursor = conn.cursor()
    
    # 1. Main Scans Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            threat_factors TEXT,
            content_hash TEXT,
            ml_confidence REAL,
            client_ip TEXT,
            whois_age_days INTEGER DEFAULT 365,
            geoip_country TEXT DEFAULT 'United States',
            geoip_city TEXT DEFAULT 'Ashburn',
            spf_status TEXT DEFAULT 'PASS',
            dkim_status TEXT DEFAULT 'PASS',
            dmarc_status TEXT DEFAULT 'PASS',
            html_threats_found TEXT DEFAULT ''
        )
    ''')

    # SQLite schema migrations for existing databases
    existing_cols = [r['name'] for r in cursor.execute("PRAGMA table_info(scans)").fetchall()]
    new_cols = [
        ("whois_age_days", "INTEGER DEFAULT 365"),
        ("geoip_country", "TEXT DEFAULT 'United States'"),
        ("geoip_city", "TEXT DEFAULT 'Ashburn'"),
        ("spf_status", "TEXT DEFAULT 'PASS'"),
        ("dkim_status", "TEXT DEFAULT 'PASS'"),
        ("dmarc_status", "TEXT DEFAULT 'PASS'"),
        ("html_threats_found", "TEXT DEFAULT ''")
    ]
    for col_name, col_type in new_cols:
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_type}")

    # 2. Feedbacks Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS feedbacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            scan_id INTEGER,
            target TEXT NOT NULL,
            user_label TEXT NOT NULL,
            comments TEXT
        )
    ''')

    # 3. Security Alerts Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            scan_id INTEGER,
            threat_level TEXT NOT NULL,
            message TEXT NOT NULL
        )
    ''')

    conn.commit()

    # Seed initial dummy data if empty
    cursor.execute('SELECT COUNT(*) as count FROM scans')
    row = cursor.fetchone()
    if row['count'] == 0:
        dummy_scans = [
            ("url", "https://google.com", 0, "Safe", json.dumps([{"label": "Protocol Safety", "text": "HTTPS Protocol detected.", "safe": True}]), "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3", 98.5, "127.0.0.1", 4500, "United States", "Mountain View", "PASS", "PASS", ""),
            ("url", "http://bankofamerica-update-login-security.net/verify", 85, "Dangerous", json.dumps([{"label": "Typosquatting Check", "text": "Brand imitation pattern detected.", "safe": False}]), "3f9c6d120a84e3118b857790119e831201948301129384918239012391023901", 92.1, "127.0.0.1", 12, "Russian Federation", "Moscow", "NONE", "FAIL", "Password input detected"),
            ("email", "URGENT: Your bank account is suspended! Click http://bit.ly/fake-bank to verify immediately.", 78, "Dangerous", json.dumps([{"label": "Linguistic Sentiment", "text": "High-urgency language detected.", "safe": False}]), "7d9b23b194819a82e91238491029384910239481920391823901293819203912", 89.4, "127.0.0.1", 365, "Germany", "Frankfurt", "FAIL", "FAIL", ""),
            ("url", "https://github.com/phishguard", 5, "Safe", json.dumps([{"label": "Protocol Safety", "text": "HTTPS Protocol detected.", "safe": True}]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 99.1, "127.0.0.1", 3200, "United States", "San Francisco", "PASS", "PASS", ""),
            ("email", "Hi Team, please find attached the meeting minutes for today.", 10, "Safe", json.dumps([{"label": "Linguistic Sentiment", "text": "Standard email tone.", "safe": True}]), "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", 96.0, "127.0.0.1", 365, "United States", "New York", "PASS", "PASS", ""),
            ("eml", "Notice of Account Lock - Attached Invoice.exe", 95, "Dangerous", json.dumps([{"label": "Attachment Check", "text": "Executable file attachment detected (.exe).", "safe": False}]), "1b4f0e9851971998e732078544c96b36c3d01cedf7caa332359d6f1d83567014", 94.2, "127.0.0.1", 5, "Romania", "Bucharest", "FAIL", "FAIL", "Double Extension Executable")
        ]
        now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        for s in dummy_scans:
            cursor.execute('''
                INSERT INTO scans (timestamp, scan_type, target, risk_score, verdict, threat_factors, content_hash, ml_confidence, client_ip, whois_age_days, geoip_country, geoip_city, spf_status, dmarc_status, html_threats_found)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (now_str, s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11], s[12], s[13]))
        conn.commit()

    conn.close()

def log_scan(scan_type, target, risk_score, verdict, threat_factors, content_hash, ml_confidence, client_ip="127.0.0.1", whois_age_days=365, geoip_country="United States", geoip_city="Ashburn", spf_status="PASS", dmarc_status="PASS", html_threats_found="", dkim_status="PASS"):
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    factors_json = json.dumps(threat_factors) if isinstance(threat_factors, (list, dict)) else str(threat_factors)
    
    cursor.execute('''
        INSERT INTO scans (timestamp, scan_type, target, risk_score, verdict, threat_factors, content_hash, ml_confidence, client_ip, whois_age_days, geoip_country, geoip_city, spf_status, dkim_status, dmarc_status, html_threats_found)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (now_str, scan_type, target, risk_score, verdict, factors_json, content_hash, ml_confidence, client_ip, whois_age_days, geoip_country, geoip_city, spf_status, dkim_status, dmarc_status, html_threats_found))
    conn.commit()
    scan_id = cursor.lastrowid

    # If scan is high risk (>85%), automatically create a security alert
    if risk_score > 85:
        log_alert(scan_id, "CRITICAL", f"High Risk Threat Flagged: '{target[:50]}' evaluated at {risk_score}% threat index.")

    conn.close()
    return scan_id

def log_feedback(scan_id, target, user_label, comments=""):
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute('''
        INSERT INTO feedbacks (timestamp, scan_id, target, user_label, comments)
        VALUES (?, ?, ?, ?, ?)
    ''', (now_str, scan_id, target, user_label, comments))
    conn.commit()
    conn.close()

def log_alert(scan_id, threat_level, message):
    conn = get_connection()
    cursor = conn.cursor()
    now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute('''
        INSERT INTO alerts (timestamp, scan_id, threat_level, message)
        VALUES (?, ?, ?, ?)
    ''', (now_str, scan_id, threat_level, message))
    conn.commit()
    conn.close()

def get_alerts(limit=20):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_recent_scans(limit=50):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scans ORDER BY id DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    
    results = []
    for r in rows:
        results.append({
            "id": r["id"],
            "timestamp": r["timestamp"],
            "scan_type": r["scan_type"],
            "target": r["target"],
            "risk_score": r["risk_score"],
            "verdict": r["verdict"],
            "threat_factors": json.loads(r["threat_factors"]) if r["threat_factors"] else [],
            "content_hash": r["content_hash"],
            "ml_confidence": r["ml_confidence"],
            "client_ip": r["client_ip"],
            "whois_age_days": r["whois_age_days"] if "whois_age_days" in r.keys() else 365,
            "geoip_country": r["geoip_country"] if "geoip_country" in r.keys() else "United States",
            "geoip_city": r["geoip_city"] if "geoip_city" in r.keys() else "Ashburn",
            "spf_status": r["spf_status"] if "spf_status" in r.keys() else "PASS",
            "dkim_status": r["dkim_status"] if "dkim_status" in r.keys() else "PASS",
            "dmarc_status": r["dmarc_status"] if "dmarc_status" in r.keys() else "PASS",
            "html_threats_found": r["html_threats_found"] if "html_threats_found" in r.keys() else ""
        })
    return results

def get_scan_by_id(scan_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
    r = cursor.fetchone()
    conn.close()
    if not r:
        return None
    return {
        "id": r["id"],
        "timestamp": r["timestamp"],
        "scan_type": r["scan_type"],
        "target": r["target"],
        "risk_score": r["risk_score"],
        "verdict": r["verdict"],
        "threat_factors": json.loads(r["threat_factors"]) if r["threat_factors"] else [],
        "content_hash": r["content_hash"],
        "ml_confidence": r["ml_confidence"],
        "client_ip": r["client_ip"],
        "whois_age_days": r["whois_age_days"] if "whois_age_days" in r.keys() else 365,
        "geoip_country": r["geoip_country"] if "geoip_country" in r.keys() else "United States",
        "geoip_city": r["geoip_city"] if "geoip_city" in r.keys() else "Ashburn",
        "spf_status": r["spf_status"] if "spf_status" in r.keys() else "PASS",
        "dkim_status": r["dkim_status"] if "dkim_status" in r.keys() else "PASS",
        "dmarc_status": r["dmarc_status"] if "dmarc_status" in r.keys() else "PASS",
        "html_threats_found": r["html_threats_found"] if "html_threats_found" in r.keys() else ""
    }

def get_analytics_summary():
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) as total FROM scans')
    total = cursor.fetchone()['total'] or 0
    
    cursor.execute("SELECT COUNT(*) as count FROM scans WHERE verdict = 'Safe'")
    safe_count = cursor.fetchone()['count'] or 0
    
    cursor.execute("SELECT COUNT(*) as count FROM scans WHERE verdict = 'Suspicious'")
    suspicious_count = cursor.fetchone()['count'] or 0
    
    cursor.execute("SELECT COUNT(*) as count FROM scans WHERE verdict = 'Dangerous'")
    dangerous_count = cursor.fetchone()['count'] or 0
    
    cursor.execute('SELECT AVG(risk_score) as avg_score FROM scans')
    avg_score = round(cursor.fetchone()['avg_score'] or 0, 1)

    # Category counts by scan type
    cursor.execute('SELECT scan_type, COUNT(*) as count FROM scans GROUP BY scan_type')
    by_type = {r['scan_type']: r['count'] for r in cursor.fetchall()}

    # Distribution by risk range
    cursor.execute('''
        SELECT 
            SUM(CASE WHEN risk_score <= 20 THEN 1 ELSE 0 END) as bucket_low,
            SUM(CASE WHEN risk_score > 20 AND risk_score <= 50 THEN 1 ELSE 0 END) as bucket_med,
            SUM(CASE WHEN risk_score > 50 AND risk_score <= 80 THEN 1 ELSE 0 END) as bucket_high,
            SUM(CASE WHEN risk_score > 80 THEN 1 ELSE 0 END) as bucket_critical
        FROM scans
    ''')
    buckets = cursor.fetchone()

    cursor.execute('SELECT COUNT(*) as cnt FROM feedbacks')
    feedback_cnt = cursor.fetchone()['cnt'] or 0

    cursor.execute('SELECT COUNT(*) as cnt FROM alerts')
    alert_cnt = cursor.fetchone()['cnt'] or 0

    alerts = get_alerts(10)
    recent = get_recent_scans(15)

    conn.close()
    return {
        "total_scans": total,
        "safe_count": safe_count,
        "suspicious_count": suspicious_count,
        "dangerous_count": dangerous_count,
        "avg_risk_score": avg_score,
        "feedback_count": feedback_cnt,
        "alert_count": alert_cnt,
        "alerts": alerts,
        "scan_types": by_type,
        "risk_distribution": [
            buckets['bucket_low'] or 0,
            buckets['bucket_med'] or 0,
            buckets['bucket_high'] or 0,
            buckets['bucket_critical'] or 0
        ],
        "recent_scans": recent
    }

# Initialize database on module load
init_db()

