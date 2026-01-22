import re

def parse_logs():
    parsed = []

    with open("logs/raw_logs.log", "r", encoding="utf-16") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            event = {
                "raw": line,
                "action": "unknown",
                "ip": "unknown",
                "severity": 1
            }

            # Detect failed login
            if "login failed" in line.lower():
                event["action"] = "login_failed"
                event["severity"] = 3

            # Extract IP address
            ip_match = re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", line)
            if ip_match:
                event["ip"] = ip_match.group()

            parsed.append(event)

    return parsed


if __name__ == "__main__":
    logs = parse_logs()
    for log in logs:
        print(log)
