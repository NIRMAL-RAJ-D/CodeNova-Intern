# Task 2 — Authorized Local Port & Service Inspector

## What this project does

This project checks whether selected TCP ports accept connections on your own computer. It is intentionally locked to `127.0.0.1` (localhost), so it cannot be used to scan another computer or public website.

A port is like a numbered doorway through which a network service communicates. If a local web server is listening on port 8000, this tool can report that the port is open.

## Features

- Scans a selected port or range of ports on `127.0.0.1` only.
- Uses TCP socket connections.
- Labels common ports such as 22/SSH, 80/HTTP, 443/HTTPS and 8000/HTTP-alt.
- Uses a configurable connection timeout.
- Uses a small thread pool to check ports efficiently.
- Handles closed ports and timeouts without crashing.
- Prints a readable table.

## Requirements

- Python 3.10+
- No third-party dependencies

## Run it

Open a terminal in the `CodeNova Intern` folder.

### 1. Start a local test service

Open a second terminal and run:

```bash
python -m http.server 8000 --bind 127.0.0.1
```

Keep this terminal open. It starts a simple web server on your own computer.

### 2. Scan the test port

In the first terminal:

```bash
python "Task 2/port_inspector.py" --start-port 7998 --end-port 8002
```

You should see port `8000` reported as open while the test server is running. Other ports may be closed.

### 3. Scan one port

```bash
python "Task 2/port_inspector.py" --port 8000
```

### 4. Try the safety guardrail

```bash
python "Task 2/port_inspector.py" --host example.com --port 80
```

The program should reject this target. It only permits `127.0.0.1`.

### 5. Stop the test service

Return to the terminal running the web server and press `Ctrl+C`.

## Understanding the output

- **OPEN** means the TCP connection succeeded.
- **CLOSED/FILTERED** means the connection was refused or did not complete before the timeout.
- **Service** is a conventional label for a port number. It is a hint, not proof of the exact software running there.

## Socket programming in simple words

A socket is an endpoint used by programs to communicate over a network. This script creates a TCP socket, sets a timeout, and attempts a connection to the local machine and a port. A successful connection indicates that something is accepting TCP connections there.

## Project files

- `port_inspector.py` — scanner with a strict localhost guardrail.
- `test_port_inspector.py` — tests for the safety rule and service labels.

## Run tests

```bash
cd "Task 2"
python -m unittest -v
```

## Responsible-use boundary

Do not remove the localhost restriction or use this project against systems you do not own or have explicit permission to test. The CodeNova assignment specifically requires a loopback-only safety constraint.
