"""Analyze sanitized SSH authentication logs and create an incident report."""
import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

FAILED_LOGIN = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}).*?sshd.*?: Failed password for "
    r"(?:(?:invalid user)\s+)?(?P<username>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
MONTHS = {name: number for number, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
)}


def parse_line(line: str, year: int = 2026):
    match = FAILED_LOGIN.search(line)
    if not match:
        return None
    try:
        timestamp = datetime(
            year, MONTHS[match.group("month")], int(match.group("day")),
            *map(int, match.group("time").split(":")), tzinfo=timezone.utc
        )
    except (ValueError, KeyError):
        return None
    return {
        "timestamp": timestamp,
        "username": match.group("username"),
        "ip": match.group("ip"),
    }


def analyze_events(events, threshold=5, rapid_window_seconds=60, rapid_count=3):
    by_ip = Counter()
    by_ip_user = Counter()
    events_by_ip = defaultdict(list)
    off_hours = []
    for event in events:
        ip, username, timestamp = event["ip"], event["username"], event["timestamp"]
        by_ip[ip] += 1
        by_ip_user[(ip, username)] += 1
        events_by_ip[ip].append(event)
        if timestamp.hour < 6 or timestamp.hour >= 22:
            off_hours.append(event)

    findings = []
    for ip, count in sorted(by_ip.items()):
        ip_events = sorted(events_by_ip[ip], key=lambda item: item["timestamp"])
        rapid = False
        for index, event in enumerate(ip_events):
            window_end = event["timestamp"].timestamp() + rapid_window_seconds
            count_in_window = sum(
                other["timestamp"].timestamp() <= window_end
                for other in ip_events[index:]
            )
            if count_in_window >= rapid_count:
                rapid = True
                break
        if count >= threshold or rapid:
            severity = "HIGH" if count >= threshold * 2 or (rapid and count >= threshold) else "MEDIUM"
            users = sorted({event["username"] for event in ip_events})
            findings.append({
                "ip": ip, "attempts": count, "usernames": users,
                "rapid": rapid, "severity": severity,
            })

    return {
        "total_failures": len(events),
        "by_ip": by_ip,
        "by_ip_user": by_ip_user,
        "findings": findings,
        "off_hours": off_hours,
    }


def create_report(result, source_name, threshold):
    lines = [
        "# Authentication Failure & Brute-Force Monitoring Report",
        "",
        f"- Dataset: `{source_name}`",
        "- Data type: synthetic / sanitized demonstration data",
        f"- Failed login events parsed: **{result['total_failures']}**",
        f"- Repeated-failure threshold: **{threshold} per source IP**",
        "",
        "## Failed attempts by source IP",
        "",
        "| Source IP | Failed attempts |",
        "|---|---:|",
    ]
    for ip, count in sorted(result["by_ip"].items()):
        lines.append(f"| {ip} | {count} |")
    lines += [
        "", "## Failed attempts by IP and username", "",
        "| Source IP | Username | Attempts |", "|---|---|---:|",
    ]
    for (ip, username), count in sorted(result["by_ip_user"].items()):
        lines.append(f"| {ip} | {username} | {count} |")
    lines += ["", "## Anomaly findings", ""]
    if result["findings"]:
        lines += ["| Severity | Source IP | Attempts | Usernames | Rapid sequence |", "|---|---|---:|---|---|"]
        for finding in result["findings"]:
            lines.append(
                f"| {finding['severity']} | {finding['ip']} | {finding['attempts']} | "
                f"{', '.join(finding['usernames'])} | {'Yes' if finding['rapid'] else 'No'} |"
            )
    else:
        lines.append("No source IP crossed the configured detection rules.")
    lines += ["", "## Off-hours events", ""]
    if result["off_hours"]:
        for event in result["off_hours"]:
            lines.append(
                f"- {event['timestamp'].isoformat()} — {event['ip']} attempted username `{event['username']}`."
            )
    else:
        lines.append("No off-hours failed login events were detected.")
    lines += [
        "", "## Analyst notes",
        "- A failed login is not proof of compromise. Correlate with successful logins, endpoint events and application context.",
        "- Repeated failures and rapid sequences may indicate password guessing, but can also result from legitimate user or service errors.",
        "- This report uses a small educational rule set and synthetic data. Tune thresholds for the environment before operational use.",
        "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Analyze sanitized SSH authentication logs.")
    parser.add_argument("--input", default="sample_auth.log", help="Sanitized log file.")
    parser.add_argument("--output", default="incident_report.md", help="Markdown report path.")
    parser.add_argument("--threshold", type=int, default=5, help="Repeated failures per IP.")
    args = parser.parse_args()
    if args.threshold < 2:
        parser.error("--threshold must be at least 2.")
    try:
        events = []
        with open(args.input, encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                event = parse_line(line)
                if event:
                    events.append(event)
        result = analyze_events(events, threshold=args.threshold)
        report = create_report(result, args.input, args.threshold)
        with open(args.output, "w", encoding="utf-8") as report_file:
            report_file.write(report)
        print(f"Parsed failed login events: {result['total_failures']}")
        print(f"Anomaly sources flagged: {len(result['findings'])}")
        print(f"Off-hours events: {len(result['off_hours'])}")
        print(f"Report saved to: {args.output}")
        return 0
    except OSError as error:
        print(f"Could not read or write a file: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
