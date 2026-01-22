from flask import Flask
import sqlite3

app = Flask(__name__)

def get_db():
    return sqlite3.connect("logs/logs.db")

@app.route("/")
def dashboard():
    conn = get_db()
    cur = conn.cursor()

    # Total events
    cur.execute("SELECT COUNT(*) FROM logs")
    total_events = cur.fetchone()[0]

    # Failed logins
    cur.execute("""
        SELECT raw, ip, severity 
        FROM logs 
        WHERE action='login_failed'
    """)
    failed_logs = cur.fetchall()

    # Unique attacking IPs
    cur.execute("""
        SELECT ip, COUNT(*) 
        FROM logs 
        WHERE action='login_failed' AND ip!='unknown'
        GROUP BY ip
    """)
    attackers = cur.fetchall()

    conn.close()

    html = f"""
    <html>
    <head>
        <title>Offline SOC Dashboard</title>
        <style>
            body {{
                font-family: 'Segoe UI', Arial;
                background: linear-gradient(135deg, #0f2027, #203a43, #2c5364);
                color: #ffffff;
                padding: 30px;
            }}
            h1 {{
                color: #00e5ff;
                margin-bottom: 10px;
            }}
            .subtitle {{
                color: #b0bec5;
                margin-bottom: 30px;
            }}
            .cards {{
                display: flex;
                gap: 20px;
                margin-bottom: 30px;
            }}
            .card {{
                background: #1e2a38;
                padding: 20px;
                border-radius: 10px;
                flex: 1;
                box-shadow: 0 4px 15px rgba(0,0,0,0.4);
            }}
            .card h2 {{
                color: #00e676;
                margin: 0;
            }}
            .card p {{
                font-size: 28px;
                margin: 10px 0 0 0;
            }}
            .section {{
                background: #1e2a38;
                padding: 20px;
                border-radius: 10px;
                margin-bottom: 30px;
                box-shadow: 0 4px 15px rgba(0,0,0,0.4);
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
            }}
            th, td {{
                padding: 10px;
                border-bottom: 1px solid #37474f;
                text-align: left;
            }}
            th {{
                color: #ffab40;
            }}
            .tag {{
                padding: 4px 8px;
                border-radius: 6px;
                background: #b71c1c;
                color: white;
                font-size: 12px;
            }}
            footer {{
                text-align: center;
                color: #90a4ae;
                margin-top: 40px;
                font-size: 13px;
            }}
        </style>
    </head>
    <body>

        <h1>Offline SOC Dashboard</h1>
        <div class="subtitle">
            Portable Log Analysis Tool for Isolated Networks
        </div>

        <div class="cards">
            <div class="card">
                <h2>Total Events</h2>
                <p>{total_events}</p>
            </div>
            <div class="card">
                <h2>Failed Logins</h2>
                <p>{len(failed_logs)}</p>
            </div>
            <div class="card">
                <h2>Attacking IPs</h2>
                <p>{len(attackers)}</p>
            </div>
        </div>

        <div class="section">
            <h2>MITRE ATT&CK Alerts (T1110 – Brute Force)</h2>
            <table>
                <tr>
                    <th>Event</th>
                    <th>IP Address</th>
                    <th>Severity</th>
                    <th>Tag</th>
                </tr>
    """

    for raw, ip, severity in failed_logs:
        html += f"""
            <tr>
                <td>{raw}</td>
                <td>{ip}</td>
                <td>{severity}</td>
                <td><span class="tag">ATTACK</span></td>
            </tr>
        """

    html += """
            </table>
        </div>

        <div class="section">
            <h2>Behavioral Analysis (Repeated Attempts)</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Attempts</th>
                </tr>
    """

    for ip, count in attackers:
        html += f"""
            <tr>
                <td>{ip}</td>
                <td>{count}</td>
            </tr>
        """

    html += """
            </table>
        </div>

        <footer>
            Offline • No Cloud • Air-Gapped SOC Tool
        </footer>

    </body>
    </html>
    """

    return html


if __name__ == "__main__":
    app.run(debug=False)
