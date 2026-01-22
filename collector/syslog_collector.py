import socket

def start_syslog_server(host="0.0.0.0", port=514):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print("Syslog server started...")

    while True:
        data, addr = sock.recvfrom(4096)
        message = data.decode(errors="ignore")
        with open("logs/raw_logs.log", "a") as f:
            f.write(message + "\n")

if __name__ == "__main__":
    start_syslog_server()
