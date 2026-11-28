import sqlite3
from datetime import datetime

DB_NAME = "smartshield.db"


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_text TEXT,
            category TEXT,
            risk_score INTEGER,
            reasons TEXT,
            recommendation TEXT,
            created_at TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_analysis(result, input_text):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO analysis_history
        (input_text, category, risk_score, reasons,
         recommendation, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        input_text,
        result["category"],
        result["risk_score"],
        "; ".join(result["reasons"]),
        result["recommendation"],
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_history():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM analysis_history
        ORDER BY id DESC
    """)

    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return rows