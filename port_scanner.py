import socket
from datetime import datetime

def port_scanner(target, start_port, end_port):
    print("="*60)
    print(f"Scanning Target: {target}")
    print(f"Scanning Ports: {start_port} to {end_port}")
    print(f"Start Time: {datetime.now()}")
    print("="*60)

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("❌ Hostname could not be resolved.")
        return

    socket.setdefaulttimeout(0.5)

    open_ports = []

    for port in range(start_port, end_port + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        result = s.connect_ex((target_ip, port))  # 0 = open
        if result == 0:
            try:
                banner = s.recv(1024).decode().strip()
            except:
                banner = "No banner"
            print(f"✅ Port {port} is OPEN  |  {banner}")
            open_ports.append(port)
        s.close()

    print("\n--- Scan Complete ---")
    if open_ports:
        print("Open Ports:", open_ports)
    else:
        print("No open ports found.")

# ---------- RUN ----------
if __name__ == "__main__":
    target = input("Enter target IP / domain: ")
    start_port = int(input("Start port: "))
    end_port = int(input("End port: "))
    port_scanner(target, start_port, end_port)
