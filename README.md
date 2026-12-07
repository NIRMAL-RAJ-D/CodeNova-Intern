# CodeNova Intern — Cybersecurity Portfolio

A beginner-friendly collection of the four projects assigned in the CodeNova Cybersecurity Batch 02 internship.

## Projects

| Folder | Project | What it demonstrates |
|---|---|---|
| `Task 1` | Cryptographic Hash & Key Derivation Utility | SHA-256/SHA-512, secure salts, PBKDF2, HMAC and file integrity |
| `Task 2` | Authorized Local Port & Service Inspector | Safe TCP socket checks on `127.0.0.1` only |
| `Task 3` | HTTP Security Headers & TLS Auditor | Defensive HTTP header review, TLS certificate details and remediation |
| `Task 4` | Authentication Log Failure & Brute-Force Monitor | Analysis of synthetic authentication logs and anomaly reporting |

## Requirements

- Python 3.10 or newer
- Windows, Linux or macOS
- Internet access only for Task 3 when auditing a website you are authorized to assess
- No paid tools, API keys or hosting are required

Task 1, Task 2 and Task 4 use Python's standard library. Task 3 uses the free `requests` package.

## Quick setup

Open a terminal in this folder. On Windows PowerShell:

```powershell
py --version
```

On Linux/macOS:

```bash
python3 --version
```

For Task 3, install its dependency:

```bash
python -m pip install -r "Task 3/requirements.txt"
```

Each task has its own README with exact run commands and examples. Run commands from the project root unless the task README says otherwise.

## Safety and responsible use

- Task 2 refuses every target except the IPv4 loopback address `127.0.0.1`. It is designed for services running on your own computer.
- Task 3 makes ordinary HTTP requests to the URL you provide. Only audit systems you own or have permission to assess. It does not send exploit payloads, perform injection tests or flood a server.
- Task 4 is configured around the included synthetic log file. Use sanitized logs and remove personal data before sharing reports.
- Never commit passwords, API keys, private logs or other secrets.

## Suggested GitHub screenshots

Capture genuine screenshots from your own computer after running each project. The root README's [Screenshot checklist](#screenshot-checklist) can help you track them.

### Screenshot checklist

1. Task 1: successful SHA-256/SHA-512 output, PBKDF2 output and HMAC verification.
2. Task 2: scan output showing the open local test service and the table of results.
3. Task 3: generated audit summary showing the score, header checks and TLS details.
4. Task 4: incident report showing grouped failed attempts and severity.
5. Optional: GitHub repository page showing the four task folders.

Save screenshots in a folder named `screenshots/` at the repository root. Use clear names such as `task-1-hashing.png`. Do not use screenshots containing real passwords, tokens or private information.

## Running the tests

Run each task's tests from its folder:

```bash
python -m unittest -v
```

Task 3 tests use mocked HTTP responses and do not need to contact a website.

## Submission reminder

The CodeNova handbook says interns must complete at least **2 of the 4 tasks** to meet the minimum completion requirement. It also asks for public GitHub source code, a descriptive README, and screenshots or a demo where applicable. This portfolio includes all four tasks, but you should run them yourself, review the output, and submit only links and screenshots you have personally verified.

The handbook lists **08 December 2026, 23:59 IST** as the final deadline. Follow the official submission instructions supplied by the program.
