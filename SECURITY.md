# Security policy

## Safe operation

Run the auditor only against systems for which you have explicit administrative authorization. Inspect downloaded code before execution. Use a dedicated management host and scoped administrative access. Do not disable UAC, Windows Firewall, Kerberos, WinRM security or DCOM restrictions to make a scan pass.

The script is designed for evidence collection, not remediation. Online WUA scans may generate network traffic and refresh update metadata. Threat triage is opt-in and bounded; pilot it on low-risk targets first.

## Reporting vulnerabilities in this project

Prefer GitHub private vulnerability reporting if enabled on this repository. If it is unavailable, contact the repository owner privately through an established channel and request a secure reporting method. Do not post secrets, exploit payloads, real audit reports or customer infrastructure details in public issues.

Include affected script version, a minimal sanitized reproduction, expected/actual behavior, relevant error text and security impact.

## Data handling

Reports can reveal hostnames, installed software, application paths, patch gaps and forensic indicators. Store them in access-controlled locations. Never commit real reports, raw logs, credentials, actual MachineKeys or customer configuration files.

## Status

2.1 is a preview. Findings and PASS labels must be validated against authoritative vendor guidance and incident-response evidence.
