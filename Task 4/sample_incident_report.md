# Authentication Failure & Brute-Force Monitoring Report

- Dataset: `sample_auth.log`
- Data type: synthetic / sanitized demonstration data
- Failed login events parsed: **9**
- Repeated-failure threshold: **5 per source IP**

## Failed attempts by source IP

| Source IP | Failed attempts |
|---|---:|
| 192.0.2.10 | 5 |
| 198.51.100.23 | 2 |
| 203.0.113.7 | 2 |

## Failed attempts by IP and username

| Source IP | Username | Attempts |
|---|---|---:|
| 192.0.2.10 | admin | 3 |
| 192.0.2.10 | root | 2 |
| 198.51.100.23 | nirmal | 2 |
| 203.0.113.7 | guest | 2 |

## Anomaly findings

| Severity | Source IP | Attempts | Usernames | Rapid sequence |
|---|---|---:|---|---|
| HIGH | 192.0.2.10 | 5 | admin, root | Yes |

## Off-hours events

- 2026-12-07T02:10:01+00:00 — 192.0.2.10 attempted username `admin`.
- 2026-12-07T02:10:08+00:00 — 192.0.2.10 attempted username `admin`.
- 2026-12-07T02:10:15+00:00 — 192.0.2.10 attempted username `admin`.
- 2026-12-07T02:10:22+00:00 — 192.0.2.10 attempted username `root`.
- 2026-12-07T02:10:29+00:00 — 192.0.2.10 attempted username `root`.
- 2026-12-07T23:40:02+00:00 — 203.0.113.7 attempted username `guest`.
- 2026-12-07T23:40:09+00:00 — 203.0.113.7 attempted username `guest`.

## Analyst notes
- A failed login is not proof of compromise. Correlate with successful logins, endpoint events and application context.
- Repeated failures and rapid sequences may indicate password guessing, but can also result from legitimate user or service errors.
- This report uses a small educational rule set and synthetic data. Tune thresholds for the environment before operational use.
