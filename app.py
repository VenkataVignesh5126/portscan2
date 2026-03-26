#!/usr/bin/env python3
"""
🚀 PRO PORT SCANNER - Web Edition v2.6
Fixed: Same ports shown for all targets
Improved: Cleaner socket handling, better error isolation
"""

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Tuple, Optional, Dict

from flask import Flask, render_template, request

app = Flask(__name__)
app.secret_key = "portscan-pro-v2.6-secure-key"

# ====================== CORE SCANNER ======================

def get_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan_single_port(target_ip: str, port: int, timeout: float = 1.3, grab_banner: bool = True) -> Tuple[int, bool, Optional[str]]:
    banner = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            
            # Clean connect attempt
            result = s.connect_ex((target_ip, port))
            
            if result != 0:
                return port, False, None   # Closed or filtered

            # Port is open
            if not grab_banner:
                return port, True, "Banner grab disabled"

            # Try to grab banner safely
            try:
                s.settimeout(1.0)  # Shorter timeout for banner

                if port in (80, 8080, 8000, 443):
                    s.sendall(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                elif port == 21:
                    s.sendall(b"HELP\r\n")
                elif port == 22:
                    s.sendall(b"SSH-2.0-Probe\r\n")
                elif port in (25, 110, 143, 587):
                    s.sendall(b"NOOP\r\n")
                else:
                    s.sendall(b"\r\n")

                time.sleep(0.35)
                banner_data = s.recv(2048)
                banner = banner_data.decode("utf-8", errors="ignore").strip()[:180]

            except Exception:
                banner = "Banner grab failed / No response"

            return port, True, banner or "No banner received"

    except Exception:
        # In case of any socket error (timeout, reset, etc.)
        return port, False, None


def parse_ports(port_spec: str) -> List[int]:
    ports: List[int] = []
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                start, end = map(int, part.split("-"))
                start = max(1, start)
                end = min(65535, end)
                if start <= end:
                    ports.extend(range(start, end + 1))
            except ValueError:
                continue
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.append(p)
            except ValueError:
                continue
    return sorted(set(ports))


def get_risk_level(port: int, banner: str = "") -> str:
    critical = {21, 23, 25, 3306, 5432, 6379, 27017}
    high = {22, 445, 3389, 5900, 5985, 139}
    
    if port in critical:
        return "Critical"
    if port in high or any(x in (banner or "").lower() for x in ["root", "admin", "password"]):
        return "High"
    if port in (80, 443, 8080):
        return "Medium"
    return "Low"


# ====================== FLASK ROUTES ======================

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        
        if not target:
            return render_template("index.html", error="Target IP or hostname is required!")

        # Resolve target every time (important!)
        try:
            target_ip = socket.gethostbyname(target)
        except socket.gaierror:
            return render_template("index.html", error=f"Cannot resolve '{target}'. Check spelling or try IP address.")

        port_spec = request.form.get("ports", "21,22,23,25,53,80,110,139,143,443,445,3306,3389,5432,5900,6379,8080")
        ports = parse_ports(port_spec)

        if not ports:
            return render_template("index.html", error="No valid ports specified.")

        timeout = float(request.form.get("timeout", 1.3))
        threads = int(request.form.get("threads", 250))
        grab_banner = request.form.get("banner", "on") == "on"

        start_time = time.time()
        open_ports: List[Dict] = []

        try:
            with ThreadPoolExecutor(max_workers=min(threads, 400)) as executor:
                future_to_port = {
                    executor.submit(scan_single_port, target_ip, port, timeout, grab_banner): port 
                    for port in ports
                }

                for future in as_completed(future_to_port):
                    port, is_open, banner = future.result()
                    
                    if is_open:
                        service = get_service_name(port)
                        risk = get_risk_level(port, banner)
                        
                        open_ports.append({
                            "port": port,
                            "service": service,
                            "banner": banner or "No banner",
                            "risk": risk
                        })

        except Exception as e:
            print(f"Scan error for {target}: {e}")

        duration = time.time() - start_time
        open_ports.sort(key=lambda x: x["port"])

        return render_template(
            "index.html",
            result=open_ports,
            target=target,
            target_ip=target_ip,
            duration=round(duration, 2),
            total_scanned=len(ports),
            open_count=len(open_ports)
        )

    # GET request → show clean form
    return render_template("index.html")


if __name__ == "__main__":
    print("🚀 PRO PORT SCANNER v2.6 started")
    print("   → Visit: http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
