import sys
sys.path.append(".")

import sqlite3
from parser.log_parser import parse_logs

def store_logs():
    conn = sqlite3.connect("logs/logs.db")
    cur = conn.cursor()

    cur.execute("""
        DROP TABLE IF EXISTS logs
    """)

    cur.execute("""
        CREATE TABLE logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            raw TEXT,
            action TEXT,
            ip TEXT,
            severity INTEGER
        )
    """)

    logs = parse_logs()
    for log in logs:
        cur.execute(
            "INSERT INTO logs (raw, action, ip, severity) VALUES (?, ?, ?, ?)",
            (log["raw"], log["action"], log["ip"], log["severity"])
        )

    conn.commit()
    conn.close()

if __name__ == "__main__":
    store_logs()
    print("Structured logs stored")