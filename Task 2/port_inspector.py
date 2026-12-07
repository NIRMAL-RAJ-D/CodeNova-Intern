"""A defensive TCP port inspector restricted to 127.0.0.1."""
import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 3306: "MySQL",
    5432: "PostgreSQL", 6379: "Redis", 8000: "HTTP-alt",
    8080: "HTTP-proxy", 8443: "HTTPS-alt",
}
ALLOWED_HOST = "127.0.0.1"


def service_name(port: int) -> str:
    return SERVICES.get(port, "Unknown")


def inspect_port(host: str, port: int, timeout: float) -> tuple[int, bool]:
    """Return (port, is_open); socket errors are treated as not open."""
    if host != ALLOWED_HOST:
        raise ValueError("Safety restriction: only 127.0.0.1 is allowed.")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return port, sock.connect_ex((ALLOWED_HOST, port)) == 0
    except OSError:
        return port, False


def build_parser():
    parser = argparse.ArgumentParser(
        description="Inspect TCP ports on localhost (127.0.0.1) only."
    )
    parser.add_argument("--host", default=ALLOWED_HOST, help="Must be 127.0.0.1.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--port", type=int, help="Check one port.")
    group.add_argument("--start-port", type=int, default=1)
    parser.add_argument("--end-port", type=int, default=1024)
    parser.add_argument("--timeout", type=float, default=0.5)
    parser.add_argument("--workers", type=int, default=50)
    return parser


def main():
    args = build_parser().parse_args()
    if args.host != ALLOWED_HOST:
        print("Blocked: this tool only scans 127.0.0.1.")
        return 2
    start = args.port if args.port is not None else args.start_port
    end = args.port if args.port is not None else args.end_port
    if not (1 <= start <= end <= 65535):
        print("Error: ports must be in the range 1-65535, with start <= end.")
        return 2
    if not (0.05 <= args.timeout <= 5):
        print("Error: timeout must be between 0.05 and 5 seconds.")
        return 2
    if not (1 <= args.workers <= 100):
        print("Error: workers must be between 1 and 100.")
        return 2

    ports = range(start, end + 1)
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = [executor.submit(inspect_port, ALLOWED_HOST, port, args.timeout) for port in ports]
        for future in as_completed(futures):
            results.append(future.result())

    results.sort()
    print(f"\nLocal TCP inspection: {ALLOWED_HOST}")
    print(f"{'PORT':<8}{'STATUS':<18}SERVICE")
    print("-" * 42)
    open_count = 0
    for port, is_open in results:
        if is_open:
            open_count += 1
            print(f"{port:<8}{'OPEN':<18}{service_name(port)}")
    print("-" * 42)
    print(f"Checked {len(results)} port(s); {open_count} open.")
    if not open_count:
        print("No open ports found in the selected range.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
