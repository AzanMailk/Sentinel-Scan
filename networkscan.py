import asyncio
import socket
import ssl
import subprocess
import platform
import json
import re
import time
from datetime import datetime


class NetProbe:

    def __init__(self, target):
        self.target = target
        self.results = {
            "target": target,
            "scan_time": str(datetime.now()),
            "dns": {},
            "host_status": None,
            "latency_ms": None,
            "os_guess": None,
            "open_ports": [],
            "port_details": {},
            "ssl_info": {},
            "traceroute": []
        }

    # ---------------- DNS ----------------

    def dns_lookup(self):
        try:
            ip = socket.gethostbyname(self.target)
            self.results["dns"]["ip"] = ip
            try:
                reverse = socket.gethostbyaddr(ip)[0]
                self.results["dns"]["reverse"] = reverse
            except:
                pass
        except:
            pass

    # ---------------- Host Check ----------------

    def check_host(self):
        param = "-n" if platform.system().lower() == "windows" else "-c"
        command = ["ping", param, "1", self.target]

        start = time.time()
        result = subprocess.run(command, stdout=subprocess.PIPE)
        end = time.time()

        self.results["host_status"] = result.returncode == 0
        self.results["latency_ms"] = round((end - start) * 1000, 2)

    # ---------------- OS Guess (TTL) ----------------

    def detect_os(self):
        param = "-n" if platform.system().lower() == "windows" else "-c"
        output = subprocess.getoutput(f"ping {param} 1 {self.target}")

        ttl_match = re.search(r"ttl[=\s](\d+)", output, re.IGNORECASE)

        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl >= 120:
                self.results["os_guess"] = "Windows (Likely)"
            elif ttl >= 60:
                self.results["os_guess"] = "Linux/Unix (Likely)"
            else:
                self.results["os_guess"] = "Unknown"
        else:
            self.results["os_guess"] = "Unknown"

    # ---------------- Async Port Scan ----------------

    async def scan_port(self, port):
        try:
            reader, writer = await asyncio.open_connection(self.target, port)
            writer.close()
            await writer.wait_closed()
            return port
        except:
            return None

    async def run_port_scan(self, ports):
        tasks = [self.scan_port(p) for p in ports]
        results = await asyncio.gather(*tasks)
        return [p for p in results if p]

    def port_scan(self, start=1, end=1024):
        ports = range(start, end + 1)
        open_ports = asyncio.run(self.run_port_scan(ports))
        self.results["open_ports"] = open_ports

    # ---------------- Banner Grab ----------------

    def grab_banner(self, port):
        try:
            s = socket.socket()
            s.settimeout(2)
            s.connect((self.target, port))

            try:
                s.send(b"HEAD / HTTP/1.1\r\nHost: test\r\n\r\n")
            except:
                pass

            banner = s.recv(1024).decode(errors="ignore")
            s.close()

            return banner.strip().split("\n")[0] if banner else "Open (No Banner)"
        except:
            return "Unknown"

    # ---------------- SSL Info ----------------

    def ssl_scan(self):
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, 443)) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert()
                    self.results["ssl_info"] = {
                        "issuer": cert.get("issuer"),
                        "expires": cert.get("notAfter")
                    }
        except:
            pass

    # ---------------- Traceroute ----------------

    def traceroute(self):
        command = "tracert" if platform.system().lower() == "windows" else "traceroute"
        output = subprocess.getoutput(f"{command} {self.target}")
        self.results["traceroute"] = output.split("\n")

    # ---------------- Full Scan ----------------

    def run(self):

        print("\n[+] DNS Lookup")
        self.dns_lookup()

        print("[+] Checking Host Status")
        self.check_host()

        if not self.results["host_status"]:
            print("[-] Host appears down.")
            return self.results

        print("[+] Detecting OS")
        self.detect_os()

        print("[+] Scanning Ports (1–1024)")
        self.port_scan()

        print("[+] Grabbing Banners")
        for port in self.results["open_ports"]:
            self.results["port_details"][port] = {
                "state": "open",
                "banner": self.grab_banner(port)
            }

        if 443 in self.results["open_ports"]:
            print("[+] Inspecting SSL")
            self.ssl_scan()

        print("[+] Running Traceroute")
        self.traceroute()

        return self.results


# ---------------- Runner ----------------

if __name__ == "__main__":

    print("NetProbe - Defensive Network Scanner")
    print("Use only on systems you own or have permission to test.\n")

    target = input("Enter target (IP or domain): ").strip()

    scanner = NetProbe(target)
    results = scanner.run()

    filename = f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    with open(filename, "w") as f:
        json.dump(results, f, indent=4)

    print("\nScan Complete.")
    print(f"Report saved as: {filename}")
