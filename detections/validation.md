Detection objective: Detect repeated SSH authentication failures.

Data source: Synthetic normalized SSH events.

Logic: ≥15 failures / 10 min / src_ip + host.

Observed result: Insert the measured number of groups, not assumptions.

False-positive considerations: An administrator mistyping a password, a misconfigured automated job, corporate NAT, a test scanner.

False-negative considerations: Low-and-slow attacks, distributed sources, incorrectly parsed fields, missing telemetry, control bypass through another service.

Improvement proposal: Additional check on username, correlation with a successful login within a given window, an allowlist only for a confirmed test IP, and a check of the IP/ASN and access context.