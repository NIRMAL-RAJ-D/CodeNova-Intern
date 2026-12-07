# Task 3 — HTTP Security Headers & TLS Auditor

## What this project does

This tool makes a normal HTTP GET request to a URL you provide and checks for several defensive response headers. For HTTPS websites, it also reads the TLS certificate details, including the issuer and expiry date.

It produces a Markdown report with a simple security posture score and practical remediation notes. It does not exploit vulnerabilities, submit injection payloads or generate high-volume traffic.

## Features

- Checks Content-Security-Policy (CSP), Strict-Transport-Security (HSTS), X-Frame-Options and X-Content-Type-Options.
- Checks Referrer-Policy and Permissions-Policy as additional hardening headers.
- Reads TLS certificate issuer and validity dates for HTTPS URLs.
- Calculates a transparent score based on the four core headers.
- Creates a Markdown report with findings and remediation suggestions.
- Uses a request timeout and normal certificate verification.

## Requirements

- Python 3.10+
- `requests` package

Install the dependency from the project root:

```bash
python -m pip install -r "Task 3/requirements.txt"
```

## Run it

Only audit websites you own or are explicitly authorized to assess.

```bash
python "Task 3/security_auditor.py" --url https://example.com --output "Task 3/audit_report.md"
```

You can use your own permitted test website in place of `https://example.com`.

For a local HTTP test service, start a server in another terminal:

```bash
python -m http.server 8000 --bind 127.0.0.1
```

Then run:

```bash
python "Task 3/security_auditor.py" --url http://127.0.0.1:8000 --output "Task 3/local_audit_report.md"
```

An HTTP URL has no TLS certificate to inspect. Use HTTPS when you want to see the certificate section.

## How the score works

The score is deliberately simple and educational. Each of the four core headers is worth 25 points:

- Content-Security-Policy
- Strict-Transport-Security
- X-Frame-Options
- X-Content-Type-Options

A present header earns 25 points. The report explains that presence alone does not prove a header is correctly configured. For example, a very broad CSP may provide limited protection. HSTS is relevant to HTTPS websites; the tool does not award HSTS points for a plain HTTP URL.

The score is not a formal penetration-test result or a guarantee that a website is secure.

## Why these headers matter

- **CSP:** helps control which sources a browser may load content from and can reduce the impact of some content-injection issues.
- **HSTS:** tells browsers to use HTTPS for future visits to the site.
- **X-Frame-Options:** helps control whether a page may be displayed in a frame, reducing some clickjacking risks.
- **X-Content-Type-Options:** with `nosniff`, helps prevent browsers from guessing a different content type.
- **Referrer-Policy:** controls how much referrer information browsers send.
- **Permissions-Policy:** controls access to selected browser features.

## Project files

- `security_auditor.py` — auditor and Markdown report generator.
- `requirements.txt` — one free Python dependency.
- `test_security_auditor.py` — unit tests using mocked responses; no live website is contacted by the tests.

## Run tests

```bash
cd "Task 3"
python -m unittest -v
```

## Important limitations

- The result reflects the response received at the time of the check.
- A header can exist but still be weakly configured.
- TLS certificate inspection requires an HTTPS URL and a reachable server.
- Network failures, proxies and redirects can affect results.
- This is a basic defensive configuration review, not a complete web security assessment.
