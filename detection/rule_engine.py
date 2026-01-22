import json
import sqlite3


def run_detection():
    conn = sqlite3.connect("logs/logs.db")
    cur = conn.cursor()

    # Load MITRE ATT&CK rules
    with open("rules/rules.json") as f:
        rules = json.load(f)

    for rule in rules:
        cur.execute("""
            SELECT raw, ip, severity
            FROM logs
            WHERE action = ? AND severity >= ?
        """, (rule["action"], rule["min_severity"]))

        results = cur.fetchall()
        for raw, ip, severity in results:
            print(
                f"[ATT&CK ALERT] {rule['id']} | {rule['technique']} | "
                f"IP={ip} | severity={severity} | event='{raw}'"
            )

    conn.close()


def run_behavioral_detection():
    conn = sqlite3.connect("logs/logs.db")
    cur = conn.cursor()

    # Behavioral rule: multiple failed logins from same IP
    cur.execute("""
        SELECT ip, COUNT(*) as attempts
        FROM logs
        WHERE action = 'login_failed'
          AND ip != 'unknown'
          AND raw LIKE '%from%'
        GROUP BY ip
        HAVING attempts >= 3
    """)

    results = cur.fetchall()
    for ip, attempts in results:
        print(
            f"[BEHAVIOR ALERT] Possible brute force from IP={ip} "
            f"({attempts} failed attempts)"
        )

    conn.close()


def run_ioc_detection():
    conn = sqlite3.connect("logs/logs.db")
    cur = conn.cursor()

    # Load offline IOC feed
    with open("rules/ioc.json") as f:
        iocs = json.load(f)

    malicious_ips = iocs.get("malicious_ips", [])

    for ip in malicious_ips:
        cur.execute("""
            SELECT raw FROM logs
            WHERE ip = ?
        """, (ip,))

        results = cur.fetchall()
        for (raw,) in results:
            print(
                f"[IOC ALERT] Known malicious IP detected | "
                f"IP={ip} | event='{raw}'"
            )

    conn.close()


if __name__ == "__main__":
    run_detection()
    run_behavioral_detection()
    run_ioc_detection()
