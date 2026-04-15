#!/usr/bin/env python3

import socket
import threading
import sys
import time
import argparse
import ipaddress
from queue import Queue
from datetime import datetime

# colors
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"

    GHOST   = "\033[38;5;159m"
    ACID    = "\033[38;5;118m"
    WARN    = "\033[38;5;220m"
    DEAD    = "\033[38;5;240m"
    DANGER  = "\033[38;5;196m"
    HEADER  = "\033[38;5;141m"
    MUTED   = "\033[38;5;244m"

BANNER = f"""
{C.GHOST}{C.BOLD}
  ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██║  ███╗███████║██║   ██║███████╗   ██║   ███████╗██║     ███████║██╔██╗ ██║
 ██║   ██║██╔══██║██║   ██║╚════██║   ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
 ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{C.RESET}{C.MUTED}                         TCP Port Scanner  ·  Banner Grabber  ·  ASCII Map{C.RESET}
"""

# standard port names
KNOWN_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 5900: "VNC",
    1433: "MSSQL", 11211: "Memcached",
}

#  Spinny thing
class Spinner:
    FRAMES = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    def __init__(self, message="Scanning"):
        self.message = message
        self._stop  = threading.Event()
        self._thread = threading.Thread(target=self._spin, daemon=True)

    def _spin(self):
        idx = 0
        while not self._stop.is_set():
            frame = self.FRAMES[idx % len(self.FRAMES)]
            sys.stdout.write(f"\r  {C.GHOST}{frame}{C.RESET}  {C.MUTED}{self.message}…{C.RESET}   ")
            sys.stdout.flush()
            idx += 1
            time.sleep(0.08)

    def start(self): self._thread.start()
    def stop(self):
        self._stop.set()
        self._thread.join()
        sys.stdout.write("\r" + " " * 60 + "\r")
        sys.stdout.flush()

#  Banner grabbing
def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            
            if port in (80, 8080, 8000):
                s.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            elif port == 22:
                pass  # SSH sends banner automatically
            else:
                s.send(b"\r\n")
            data = s.recv(1024)
            banner = data.decode("utf-8", errors="replace").strip()
            
            first_line = banner.splitlines()[0][:80] if banner else ""
            return first_line
    except Exception:
        return ""

#  Port scanner core
class Scanner:
    def __init__(self, host: str, ports: list[int], threads: int = 100,
                 timeout: float = 1.0, banners: bool = True):
        self.host    = host
        self.ports   = ports
        self.threads = threads
        self.timeout = timeout
        self.banners = banners
        self.open_ports: dict[int, str] = {}   # port → banner
        self._queue  = Queue()
        self._lock   = threading.Lock()
        self._scanned = 0

    def _worker(self):
        while True:
            port = self._queue.get()
            if port is None:
                self._queue.task_done()
                break
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(self.timeout)
                    result = s.connect_ex((self.host, port))
                if result == 0:
                    banner = grab_banner(self.host, port, self.timeout) if self.banners else ""
                    with self._lock:
                        self.open_ports[port] = banner
            except Exception:
                pass
            finally:
                with self._lock:
                    self._scanned += 1
                self._queue.task_done()

    def run(self) -> dict[int, str]:
        for port in self.ports:
            self._queue.put(port)

        workers = []
        count = min(self.threads, len(self.ports))
        for _ in range(count):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()
            workers.append(t)

        for _ in range(count):
            self._queue.put(None)

        self._queue.join()
        return dict(sorted(self.open_ports.items()))

#  ASCII Map
def render_ascii_map(host: str, open_ports: dict[int, str]):
    if not open_ports:
        print(f"\n  {C.DEAD}No open ports to visualize.{C.RESET}\n")
        return

    ports = sorted(open_ports.keys())
    mid   = len(ports) // 2

    host_label = f"[ {host} ]"
    host_pad   = " " * 6

    print(f"\n{C.HEADER}{'─'*64}")
    print(f"  ASCII TOPOLOGY MAP")
    print(f"{'─'*64}{C.RESET}\n")

    print(f"  {C.GHOST}╔══════════════╗{C.RESET}")
    print(f"  {C.GHOST}║  YOU / SCAN  ║{C.RESET}")
    print(f"  {C.GHOST}╚══════╤═══════╝{C.RESET}")
    print(f"         {C.MUTED}│{C.RESET}")
    print(f"         {C.MUTED}│  TCP{C.RESET}")
    print(f"         {C.MUTED}▼{C.RESET}")

    host_box_top    = f"  ┌{'─'*(len(host_label)+2)}┐"
    host_box_mid    = f"  │ {host_label} │"
    host_box_bot    = f"  └{'─'*(len(host_label)+2)}┘"
    print(f"  {C.WARN}{host_box_top}{C.RESET}")
    print(f"  {C.WARN}{host_box_mid}{C.RESET}")
    print(f"  {C.WARN}{host_box_bot}{C.RESET}")

    stem_indent = " " * (2 + (len(host_label) + 4) // 2)
    print(f"{stem_indent}{C.MUTED}│{C.RESET}")

    branch_count = len(ports)
    if branch_count == 1:
        connector = f"{stem_indent}{C.MUTED}│{C.RESET}"
    else:
        connector = f"{stem_indent}{C.MUTED}├{'─'*3}┬" + "─"*4 * (branch_count - 2) + ("┐" if branch_count > 1 else "") + f"{C.RESET}"

    spacer = "    "
    branch_parts = []
    for i, port in enumerate(ports):
        svc   = KNOWN_PORTS.get(port, "???")
        label = f":{port}/{svc}"
        if i == 0 and branch_count > 1:
            arm = f"┌{label}┐"
        elif i == branch_count - 1 and branch_count > 1:
            arm = f"┐"
        else:
            arm = f"┬{label}"
        branch_parts.append(arm)

    indent = " " * (2 + (len(host_label) + 4) // 2)

    for i, port in enumerate(ports):
        svc    = KNOWN_PORTS.get(port, "???")
        banner = open_ports[port]
        is_last = (i == len(ports) - 1)
        pipe   = "└" if is_last else "├"
        banner_str = f"  {C.WARN}↳ {banner[:60]}{C.RESET}" if banner else ""

        port_label  = f"{C.ACID}:{port}{C.RESET}"
        svc_label   = f"{C.GHOST}[{svc}]{C.RESET}"
        node_art    = f"{C.MUTED}{'◉'}{C.RESET}"

        print(f"{indent}{C.MUTED}{pipe}──── {C.RESET}{node_art} {port_label} {svc_label}")
        if banner_str:
            cont = " " if is_last else "│"
            print(f"{indent}{C.MUTED}{cont}         {C.RESET}{banner_str}")

    print()

#  RESULTS
def print_results(host: str, open_ports: dict[int, str], elapsed: float, total: int):
    if not open_ports:
        print(f"\n  {C.DEAD}No open ports found.{C.RESET}\n")
        return

    print(f"\n{C.HEADER}{'─'*64}")
    print(f"  OPEN PORTS  ({len(open_ports)} found / {total} scanned)")
    print(f"{'─'*64}{C.RESET}")
    print(f"  {C.MUTED}{'PORT':<8} {'SERVICE':<14} {'BANNER'}{C.RESET}")
    print(f"  {C.MUTED}{'─'*6}   {'─'*12}   {'─'*36}{C.RESET}")

    for port, banner in open_ports.items():
        svc   = KNOWN_PORTS.get(port, "unknown")
        bnr   = (banner[:48] + "…") if len(banner) > 48 else banner
        print(f"  {C.ACID}{port:<8}{C.RESET}{C.GHOST}{svc:<16}{C.RESET}{C.WARN}{bnr}{C.RESET}")

    print(f"\n  {C.MUTED}Elapsed: {elapsed:.2f}s   Threads used: up to {min(100,total)}{C.RESET}\n")

#  CLI argument parser
def parse_args():
    p = argparse.ArgumentParser(
        prog="ghostscan",
        description="GhostScan – TCP port scanner with ASCII topology mapping",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=f"""
{C.MUTED}Examples:
  python ghostscan.py 192.168.1.1
  python ghostscan.py scanme.nmap.org -p 1-1000
  python ghostscan.py 10.0.0.1 -p 22,80,443,8080 -t 200
  python ghostscan.py 192.168.1.1 --no-banner --threads 50{C.RESET}
"""
    )
    p.add_argument("host",               help="Target host (IP or hostname)")
    p.add_argument("-p","--ports",        default="1-1024",
                   help="Port range: '1-1024', '22,80,443', or 'top100'  (default: 1-1024)")
    p.add_argument("-t","--threads",      type=int, default=100,
                   help="Number of threads (default: 100)")
    p.add_argument("--timeout",           type=float, default=1.0,
                   help="Connection timeout in seconds (default: 1.0)")
    p.add_argument("--no-banner",         action="store_true",
                   help="Skip banner grabbing (faster)")
    p.add_argument("--no-map",            action="store_true",
                   help="Skip ASCII topology map")
    return p.parse_args()

#  Port range parser
TOP_100 = [
    21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,
    1723,3306,3389,5900,8080,8443,8888,
    20,69,79,88,106,119,143,194,389,427,444,465,543,544,548,
    554,587,631,646,873,990,993,1080,1194,1433,1521,1720,1900,
    2049,2082,2083,2086,2087,2095,2096,2222,3000,3128,3268,3269,
    4444,4899,5000,5060,5432,5631,5666,5800,5801,5802,6000,6001,
    6379,6665,6666,6667,6668,6669,7000,8000,8008,8009,8080,8443,
    8888,9090,9100,9999,10000,27017,49152,49153,
]

def parse_ports(spec: str) -> list[int]:
    if spec.lower() == "top100":
        return sorted(set(TOP_100))
    if "-" in spec and "," not in spec:
        start, end = spec.split("-", 1)
        return list(range(int(start), int(end) + 1))
    return [int(p.strip()) for p in spec.split(",")]

def main():
    print(BANNER)

    args = parse_args()

    # Resolve host
    try:
        ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"  {C.DANGER}✗  Could not resolve host: {args.host}{C.RESET}\n")
        sys.exit(1)

    ports = parse_ports(args.ports)

    print(f"  {C.MUTED}Target  : {C.GHOST}{args.host}{C.MUTED}  ({ip}){C.RESET}")
    print(f"  {C.MUTED}Ports   : {len(ports)} ports  [{ports[0]}–{ports[-1]}]{C.RESET}")
    print(f"  {C.MUTED}Threads : {args.threads}   Timeout: {args.timeout}s{C.RESET}")
    print(f"  {C.MUTED}Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{C.RESET}\n")

    spinner = Spinner(f"Scanning {args.host}")
    spinner.start()
    t0 = time.time()

    scanner = Scanner(
        host    = ip,
        ports   = ports,
        threads = args.threads,
        timeout = args.timeout,
        banners = not args.no_banner,
    )
    open_ports = scanner.run()

    spinner.stop()
    elapsed = time.time() - t0

    print_results(args.host, open_ports, elapsed, len(ports))

    if not args.no_map:
        render_ascii_map(args.host, open_ports)

    print(f"  {C.GHOST}Scan complete.{C.RESET}  {C.MUTED}Stay ghost.{C.RESET}\n")

if __name__ == "__main__":
    main()