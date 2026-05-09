import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path("biometricguard.db")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS auth_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            similarity_score REAL NOT NULL,
            attempt_number INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            location TEXT NOT NULL,
            modality TEXT NOT NULL,
            verdict TEXT DEFAULT 'pending',
            risk_score REAL DEFAULT 0.0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_profiles (
            user_id TEXT PRIMARY KEY,
            usual_score_min REAL DEFAULT 0.0,
            usual_score_max REAL DEFAULT 1.0,
            usual_devices TEXT DEFAULT '[]',
            usual_locations TEXT DEFAULT '[]',
            risk_score REAL DEFAULT 0.0,
            total_attempts INTEGER DEFAULT 0,
            flagged_attempts INTEGER DEFAULT 0,
            last_seen TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incident_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER,
            user_id TEXT NOT NULL,
            anomaly_type TEXT,
            verdict TEXT,
            risk_score REAL,
            action_taken TEXT,
            decided_by TEXT,
            reasoning TEXT,
            rag_context TEXT,
            full_report TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (event_id) REFERENCES auth_events(id)
        )
    """)

    conn.commit()
    conn.close()
    print("[DB] Database initialized.")

def insert_auth_event(event: dict) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO auth_events 
        (user_id, timestamp, similarity_score, attempt_number, device_id, location, modality)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        event["user_id"],
        event["timestamp"],
        event["similarity_score"],
        event["attempt_number"],
        event["device_id"],
        event["location"],
        event["modality"]
    ))
    event_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return event_id

def update_event_verdict(event_id: int, verdict: str, risk_score: float):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE auth_events SET verdict = ?, risk_score = ? WHERE id = ?
    """, (verdict, risk_score, event_id))
    conn.commit()
    conn.close()

def get_user_history(user_id: str, limit: int = 10) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM auth_events 
        WHERE user_id = ? 
        ORDER BY timestamp DESC 
        LIMIT ?
    """, (user_id, limit))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_or_create_user_profile(user_id: str) -> dict:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM user_profiles WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    if row is None:
        cursor.execute("""
            INSERT INTO user_profiles (user_id, last_seen) VALUES (?, ?)
        """, (user_id, datetime.utcnow().isoformat()))
        conn.commit()
        cursor.execute("SELECT * FROM user_profiles WHERE user_id = ?", (user_id,))
        row = cursor.fetchone()
    conn.close()
    return dict(row)

def update_user_profile(user_id: str, updates: dict):
    conn = get_connection()
    cursor = conn.cursor()
    fields = ", ".join([f"{k} = ?" for k in updates.keys()])
    values = list(updates.values()) + [user_id]
    cursor.execute(f"UPDATE user_profiles SET {fields} WHERE user_id = ?", values)
    conn.commit()
    conn.close()

def insert_incident_report(report: dict) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO incident_reports
        (event_id, user_id, anomaly_type, verdict, risk_score, action_taken,
         decided_by, reasoning, rag_context, full_report)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        report.get("event_id"),
        report.get("user_id"),
        report.get("anomaly_type"),
        report.get("verdict"),
        report.get("risk_score"),
        report.get("action_taken"),
        report.get("decided_by"),
        report.get("reasoning"),
        report.get("rag_context"),
        report.get("full_report")
    ))
    report_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return report_id

def get_recent_incidents(limit: int = 20) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM incident_reports ORDER BY created_at DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_all_events(limit: int = 50) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM auth_events ORDER BY created_at DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]