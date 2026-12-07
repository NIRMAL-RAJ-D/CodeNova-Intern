# Task 4 — Authentication Log Failure & Brute-Force Monitor

## What this project does

This project reads a sample authentication log and looks for repeated failed login attempts. It groups failures by source IP address and username, checks for bursts of attempts, and flags activity that happens outside the configured normal hours.

The included log is synthetic: the addresses are reserved documentation IPs and the usernames are made up. No real user or server data is included.

## Features

- Parses common Linux SSH authentication failure messages.
- Groups failed attempts by source IP and targeted username.
- Flags repeated failures above a configurable threshold.
- Detects rapid sequences of failures.
- Flags attempts outside the configured working hours.
- Creates a Markdown incident report with severity labels.
- Uses only the supplied synthetic dataset by default.

## Requirements

- Python 3.10+
- No third-party dependencies

## Run it

From the `CodeNova Intern` folder:

```bash
python "Task 4/log_monitor.py" --input "Task 4/sample_auth.log" --output "Task 4/incident_report.md"
```

The terminal prints a short summary and saves a full report. Open `Task 4/incident_report.md` in VS Code or a Markdown viewer.

### Change the failure threshold

```bash
python "Task 4/log_monitor.py" --input "Task 4/sample_auth.log" --threshold 3 --output "Task 4/incident_report.md"
```

A lower threshold makes the detector more sensitive and may increase false positives.

## Detection logic

- **Repeated failures:** a source IP with at least the configured number of failed attempts is flagged.
- **Rapid attempts:** several failures from the same IP occur within a short time window.
- **Off-hours activity:** a failed login occurs before 06:00 or at/after 22:00 UTC.
- **Severity:** the report uses the number of failures and rapid activity to label findings. This is a simple learning rule, not a complete intrusion-detection system.

The script does not claim that a failed login proves an attack. Users mistyping passwords, automated health checks and misconfigured services can also create failed-login events.

## Project files

- `log_monitor.py` — parser, detection logic and report generator.
- `sample_auth.log` — synthetic SSH authentication events.
- `test_log_monitor.py` — tests for parsing, grouping and anomaly detection.

## Run tests

```bash
cd "Task 4"
python -m unittest -v
```

## Privacy and data handling

Use synthetic or sanitized logs. Real logs can contain personal data, internal addresses and usernames. Do not upload unredacted production logs to a public repository. This project intentionally uses the included sample dataset for demonstration.
