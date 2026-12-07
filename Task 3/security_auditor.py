"""Defensive HTTP security-header and TLS certificate auditor."""
import argparse
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

CORE_HEADERS = {
    "Content-Security-Policy": "Helps control which sources browsers may load.",
    "Strict-Transport-Security": "Tells browsers to prefer HTTPS for future visits.",
    "X-Frame-Options": "Helps restrict framing and reduce clickjacking risk.",
    "X-Content-Type-Options": "Use nosniff to reduce MIME-type confusion.",
}
EXTRA_HEADERS = {
    "Referrer-Policy": "Controls referrer information sent by the browser.",
    "Permissions-Policy": "Restricts selected browser features.",
}


def get_tls_details(hostname: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Validate a TLS certificate using the system trust store and return details."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
            cert = tls_socket.getpeercert()
    issuer_parts = []
    for group in cert.get("issuer", ()):
        for key, value in group:
            issuer_parts.append(f"{key}={value}")
    not_after = cert.get("notAfter")
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) if not_after else None
    return {
        "issuer": ", ".join(issuer_parts) or "Not provided",
        "expires": expiry.isoformat() if expiry else "Not provided",
        "expired": bool(expiry and expiry < datetime.now(timezone.utc)),
        "subject": str(cert.get("subject", "Not provided")),
    }


def audit_url(url: str, timeout: float = 8.0) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a complete http:// or https:// URL.")
    response = requests.get(
        url, timeout=timeout, allow_redirects=True,
        headers={"User-Agent": "CodeNova-Defensive-Header-Auditor/1.0"},
    )
    headers = {key.lower(): value.strip() for key, value in response.headers.items()}
    checks = {}
    score = 0
    for name in CORE_HEADERS:
        present = name.lower() in headers
        if name == "Strict-Transport-Security" and parsed.scheme != "https":
            present = False
        checks[name] = {"present": present, "value": headers.get(name.lower(), "")}
        if present:
            score += 25
    for name in EXTRA_HEADERS:
        checks[name] = {
            "present": name.lower() in headers,
            "value": headers.get(name.lower(), ""),
        }

    tls = None
    tls_error = None
    if parsed.scheme == "https":
        port = parsed.port or 443
        try:
            tls = get_tls_details(parsed.hostname, port, timeout)
        except (OSError, ssl.SSLError, ValueError) as error:
            tls_error = str(error)

    return {
        "requested_url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "score": score,
        "checks": checks,
        "tls": tls,
        "tls_error": tls_error,
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


def build_report(result: dict) -> str:
    lines = [
        "# HTTP Security Headers & TLS Audit",
        "",
        f"- Requested URL: {result['requested_url']}",
        f"- Final URL: {result['final_url']}",
        f"- HTTP status: {result['status_code']}",
        f"- Audit time (UTC): {result['audited_at']}",
        f"- Core-header score: **{result['score']}/100**",
        "",
        "> This is a basic configuration check, not a guarantee that the website is secure.",
        "",
        "## Header results",
        "",
        "| Header | Result | Observed value |",
        "|---|---|---|",
    ]
    for name, data in result["checks"].items():
        status = "Present" if data["present"] else "Missing"
        value = data["value"].replace("|", "\\|") or "—"
        lines.append(f"| {name} | {status} | {value} |")
    lines += ["", "## Remediation notes", ""]
    for name, description in CORE_HEADERS.items():
        data = result["checks"][name]
        if not data["present"]:
            lines.append(f"- **{name}:** Consider configuring this header. {description}")
    if result["tls"]:
        tls = result["tls"]
        lines += [
            "", "## TLS certificate",
            f"- Issuer: {tls['issuer']}",
            f"- Subject: {tls['subject']}",
            f"- Expires: {tls['expires']}",
            f"- Expired: {'Yes' if tls['expired'] else 'No'}",
        ]
    elif result["tls_error"]:
        lines += ["", "## TLS certificate", f"- Could not inspect certificate: {result['tls_error']}"]
    else:
        lines += ["", "## TLS certificate", "- Not checked because the URL uses HTTP."]
    lines += [
        "", "## Interpretation",
        "The score gives 25 points for each present core header. Header presence alone does not confirm that its value is strong or appropriate for the application.",
        "Review the observed values and test changes in a staging environment before deploying them.",
        "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Review HTTP security headers and HTTPS certificate details.")
    parser.add_argument("--url", required=True, help="Authorized http:// or https:// website.")
    parser.add_argument("--output", default="audit_report.md", help="Markdown report path.")
    parser.add_argument("--timeout", type=float, default=8.0)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 30:
        parser.error("--timeout must be between 1 and 30 seconds.")
    try:
        result = audit_url(args.url, args.timeout)
        report = build_report(result)
        with open(args.output, "w", encoding="utf-8") as file:
            file.write(report)
        print(f"Audit completed: HTTP {result['status_code']}")
        print(f"Core-header score: {result['score']}/100")
        print(f"Report saved to: {args.output}")
        for name, data in result["checks"].items():
            print(f"{name}: {'Present' if data['present'] else 'Missing'}")
        return 0
    except (requests.RequestException, OSError, ValueError) as error:
        print(f"Audit could not be completed: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
