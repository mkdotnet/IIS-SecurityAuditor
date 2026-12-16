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

2.3 is a preview. Findings and PASS labels must be validated against authoritative vendor guidance and incident-response evidence.

## Optional local WUA probe

The default audit does not register tasks. The explicitly selected -LocalWuaCollector option does register/start a temporary Local SYSTEM task on a remote target using existing administrative authorization, only to read the WUA reboot flag. It attempts cleanup and reports the result; forced termination can leave an on-demand task. Use only under approved change control. Do not change DCOM/UAC/firewall policies to force COM access. This option never authorizes update installation or a reboot.

Version 2.3 HTML embeds all detailed JSON for offline downloads. Hiding columns or filtering the report does not remove data. Treat HTML, downloaded JSON and CSV as confidential. Do not upload unredacted reports to public issues. Report rendering uses text-only DOM construction and base64-encoded data.

## Optional network discovery

Use NetworkDiscovery only for authorized networks. Explicit DiscoveryCidr is strongly recommended on multi-interface/VPN controllers. Automatic scope is limited to private configured adapter subnets and a bounded address budget; routing tables do not expand scope. Discovery makes ordinary network probes and may generate logs, but does not authenticate to discovered devices, run NSE/exploit scripts, alter target configuration or install tools. Verify trusted Nmap executable and optional DHCP authorization. NetworkDiscovery JSON/CSV and embedded report metadata (including route/IP/MAC data) are confidential.

## v2.7 preview metadata

MSRC assessment is opt-in. Only fixed official HTTPS endpoints for validated month identifiers and the Microsoft release index are requested by the controller. No audit inventory is uploaded. Offline input is untrusted data; DTD/external entity resolution is disabled and no advisory content is executed. Campaign hunting reads bounded evidence only; it does not remediate. Protect all extended reports as sensitive.
