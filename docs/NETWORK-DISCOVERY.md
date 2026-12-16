# Network Discovery (v2.6)

## Purpose and authorization

Network discovery is an **optional, separate inventory stage**. It finds IPv4 addresses with observation evidence, attempts to resolve names, correlates them with the queried Active Directory catalog and existing audit results, and lists devices requiring manual review. It does not automatically add devices to the security audit or try to log in to unknown devices.

Enable this feature only on networks you administer and are authorized to probe. In environments with VPNs, multiple interfaces, overlapping networks or third-party connections, explicitly specify the permitted CIDRs. Without explicit CIDRs, the tool uses the RFC1918 IPv4 subnets configured on IP-enabled local adapters, including virtual/VPN adapters. It does not expand routed or default routes automatically. An IP-enabled adapter does not prove that its subnet is authorized. The default 4,096-address limit applies to the combined unique usable addresses. Oversized automatic scopes are skipped and recorded; invalid or oversized explicit scopes fail the discovery stage before active probing. Network/broadcast addresses of /30 and larger networks are excluded; /31 and /32 are supported. Scope applies to probe destinations and imported observations; queries to DNS, AD and explicitly requested DHCP services are necessary for enrichment.

## Quick start

```powershell
# Only if all automatically selected private subnets are authorized:
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -OpenReport

# Explicit authorized VLANs/routed networks (replace examples):
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24','10.20.2.0/24' -DiscoveryThrottleLimit 24 -DiscoveryTimeoutSeconds 300 -OpenReport

# Standalone/workgroup server: audit only this computer; inventory the approved subnet:
.\Audit-IISSecurity.ps1 -Local -FastOnly -NetworkDiscovery -DiscoveryCidr '192.168.10.0/24' -OpenReport

# Optional authorized Windows DHCP server (RSAT DhcpServer module and permissions):
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24' -DiscoveryDhcpServer 'dhcp.example.test' -OpenReport

# Optional exported inventory from an authorized router, virtualization or Linux management system:
.\Audit-IISSecurity.ps1 -Local -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24' -DiscoveryInventoryCsv '.\authorized-inventory.csv' -OpenReport
```

The discovery switch is independent of FastOnly, LocalWuaCollector and ThreatHunt. The audit still runs with the selected target mode. If an AD target query fails and discovery was explicitly enabled, the discovery stage continues; audit selection failure is recorded. Do not interpret that as a successful audit.

## Parameters

| Option | Default / behavior |
| --- | --- |
| NetworkDiscovery | Off; opt in |
| DiscoveryCidr | Automatic private adapter subnets if omitted; explicit numeric IPv4 CIDRs replace auto scope |
| DiscoveryMaxAddresses | 4096; range 1–16384; no silent truncation of explicit scope |
| DiscoveryThrottleLimit | 24; range 1–64; limits built-in host/name jobs and requests Nmap parallelism |
| DiscoveryProbeTimeoutMs | 750; range 100–10000; built-in per-probe wait, not Nmap timing |
| DiscoveryTimeoutSeconds | 300; range 30–3600; active probe and name resolution budget; inventory-provider queries/cleanup may take additional time |
| DiscoveryAdDnsMaxNames | 1024; range 0–4096; max AD FQDN forward lookups for enriching unnamed observed IPs; 0 disables |
| DiscoveryDhcpServer | Explicit authorized Windows DHCP server(s); no automatic login to configured DHCP servers |
| DiscoveryInventoryCsv | One or more locally exported management inventories |

## Evidence pipeline and method assessment

| Method | Speed/accuracy | v2.5 use and limits |
| --- | --- | --- |
| Local CIM adapters and routing table | Fast; direct local settings | Reads interfaces, IPs, masks, gateway, DNS/DHCP addresses, local domain and IPv4 routes. Routes are displayed, not automatically probed. |
| AD computer objects | Fast in small domains; records may be stale | Reads all computer objects in one queried domain, including workstations and disabled accounts; capped at 50,001 records with partial coverage. Name correlation is not membership. |
| Nmap host discovery | Generally effective, especially on local Ethernet; depends on privileges/Npcap/firewall | Detects installed nmap.exe via PATH or normal install paths. Runs host discovery only (-sn -n), XML output, numeric bounded input and a time limit. No NSE, OS/version or full port scans. Does not install Nmap/Npcap. Falls back if unavailable, failed or timed out. |
| ICMP + TCP connect | Parallel, no additional software; false negatives possible | Built-in fallback uses a bounded ICMP attempt and a small fixed set of common infrastructure TCP endpoints. Connection success or refusal is response evidence, not proof of service identity. No credentials or application payloads. |
| ARP / neighbor cache | Fast; good local MAC evidence | Reads existing cache before and after probes; caches can be stale. Routed networks generally cannot expose target MACs. Proxy ARP can mislead. |
| Reverse and forward DNS | Fast when records exist; stale/alias records possible | Uses the system resolver on observed IPs and checks whether returned addresses include the original IP; records source and confidence. Bounded AD FQDN forward resolution may fill unnamed observed IPs. Does not enumerate arbitrary DNS zones. |
| NetBIOS node status | Useful for some older Windows environments; frequently filtered | Bounded nbtstat query for observed devices without a usable resolver name. Output parsing depends on localized output; no authentication. |
| DHCP leases | Useful for dynamic clients and absent PTR records; not live status | Optional explicit Windows DHCP server via installed management module and authorized account; active leases only, filtered to scoped IPs. Static IPs or other DHCP providers may not appear. |
| LLMNR / mDNS | Link-local discovery; resolver support and policy vary | OS resolver may use its configured mechanisms; no separate multicast enumeration or policy changes. Use authorized exported inventories where needed. |
| RDP, SMB, SSH, WinRM | Response can indicate reachability; name/OS authentication may require credentials | TCP response evidence only in fallback; no RDP/SMB/SSH banner scraping, logins or password trials. Existing security audit uses its normal authorized WinRM sessions. |
| WMI/CIM/authorized WinRM | Strong evidence if access is granted | Reuses existing audit's IP, computer name, OS/build and actual ComputerSystem domain data. No new remote sessions to unknown discovered systems. |
| SNMP | Useful for network devices with authorized credentials | No default community guesses, SNMP sweeps or automatic login; import approved inventories. |
| MikroTik RouterOS REST/SSH, Linux DHCP/management, VMware ESXi/vCenter | Often high inventory coverage; can be stale and needs approved access | No direct API/SSH connector in this version. Export relevant IP/name/MAC/OS records to CSV and import them locally. |
| IPv6 | Large address spaces cannot be swept like IPv4 | Existing audited server IP inventory still includes IPv6; active discovery is IPv4 only in v2.5. |

An observed IP may be online or offline, and a response may come from a proxy or firewall. A host that blocks all probes and has no cache/lease/inventory evidence may not be discovered. No technique can guarantee all hosts or their real names without access to authoritative sources.

## CSV enrichment

A local CSV can contain IPAddress (required) and optional HostName, FQDN, NetBIOSName, MACAddress, OperatingSystem, OSBuild, DomainName. Only rows with an in-scope IPv4 address are included. Imported names are lower-confidence candidates, and imported domain/OS values are labeled with their source; imported data does not establish current domain membership or liveness. Example synthetic schema:

```csv
IPAddress,HostName,FQDN,NetBIOSName,MACAddress,OperatingSystem,OSBuild,DomainName
192.0.2.10,example-linux,example-linux.example.test,,02:00:00:00:00:10,Linux,,
```

## Outputs

NetworkDiscovery.csv contains observed IP records; NetworkDiscovery.json contains Metadata (scope, skipped scopes, adapter/route inventory, method, coverage, AD/DHCP/import diagnostics and counts) and Hosts. The HTML report has a separate Network discovery section, with search, filters for no IP-matched audit result/no AD match/unresolved/all, per-device details, bilingual English/Persian column and state help, and a separate JSON download. Existing Details.json and Servers.csv retain their own audit meaning; they do not contain unaudited devices as CVE results. No discovered host is marked PASS or MISSING for a vulnerability merely because it was found.

- HostName is the best available short name, not necessarily the authenticated computer name. FQDN and FQDNSource, NetBIOSName, DNSAliases and NameCandidates are separate; ADComputerFQDN is a directory-record candidate. Aliases may be empty depending on resolver output.
- HostNameConfidence: HIGH for local/authorized audit name without recorded conflict; MEDIUM for reverse/forward resolver or NetBIOS; LOW for DHCP/import/AD forward candidates or conflicts; UNKNOWN when no usable name was obtained. These are qualitative levels, not probabilities.
- OnlineStatus: RESPONDED if a discovery response was observed; OBSERVED_ONLY for cache, lease, imported or audit evidence without an active response in this discovery run. Unobserved IPs are not listed as offline.
- ADMatchStatus: AD_FQDN_MATCH / AD_SHORT_NAME_MATCH (candidate name match); NO_AD_MATCH (no matching known name in the queried catalog); NAME_UNKNOWN (no name); AMBIGUOUS_AD_MATCH; AD_UNAVAILABLE; AD_LOOKUP_INCOMPLETE. An unmatched qualified name is never replaced with a short-name match to another domain.
- DomainMembership: DOMAIN_JOINED or NOT_DOMAIN_JOINED only from actual local/audited ComputerSystem data; otherwise UNKNOWN. DomainNameSource distinguishes local/audit from imports.
- AuditStatus: AUDIT_RESULT_AVAILABLE means an existing result is matched by reported IP, not that it passed; AUDIT_INCOMPLETE, IP_IDENTITY_REVIEW, AUDIT_NAME_MATCH_ONLY, AUDIT_ATTEMPT_FAILED_NAME_MATCH and NOT_AUDITED require separate review. No new login is attempted.
- IdentityConflict and NameCandidates preserve conflicting identity observations, and downgrade name confidence. The inventory is keyed by IP, not a unique asset identifier; multi-homed devices can occupy multiple rows.
- OperatingSystem/OSBuild may be absent, read from an audit, or unverified AD/imported metadata as indicated by OSSource.
- COMPLETED means planned active probe/name work completed for selected scopes, not guaranteed complete discovery or authoritative AD coverage. Read per-source coverage, skipped scopes and notes. DNS timeouts/no answers can leave names blank even after all lookup jobs finish.

## Operational notes

The controller is Windows PowerShell 5.1 or PowerShell 7 on Windows. The same script remains single-file. Optional AD/DHCP cmdlets depend on installed Windows modules and their permissions/compatibility. Verify Nmap installation and trust the executable found in PATH. On an isolated controller the fallback works without Nmap, but DNS/DHCP/AD provider access must already exist for enrichment. Active probes can generate network/IDS logs and normal neighbor-cache updates; obtain approval and choose conservative concurrency. No security setting or target configuration is changed. Provider calls and DNS requests already issued to the OS may outlast the active probe wait budget; this is not a hard end-to-end deadline.

Protect discovery CSV/JSON and embedded HTML as sensitive infrastructure data. Never publish real IPs, internal domains, routes, MACs or inventories in GitHub issues.

## References

- Nmap host discovery: https://nmap.org/book/man-host-discovery.html
- NetTCPIP / neighbor and route inventory: https://learn.microsoft.com/en-us/powershell/module/nettcpip/
- Windows DHCP lease query: https://learn.microsoft.com/en-us/powershell/module/dhcpserver/get-dhcpserverv4lease
- DNS client: https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname
- AD computer query: https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adcomputer

## Optional operating-system detection (v2.6)

```powershell
# Replace the example CIDR with an authorized organizational network.
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24' -DiscoveryOSDetection -DiscoveryWindowsOnly -OpenReport
```

`-DiscoveryOSDetection` enables a separate, optional Nmap OS fingerprinting pass on responsive, scoped devices without authenticated OS evidence or recorded identity conflicts. It requires `-NetworkDiscovery`. It needs an installed Nmap, suitable Npcap/raw-packet access and usually elevated execution on Windows. The pass uses a bounded TCP port sample and OS detection, not NSE or application authentication; it may generate IDS/network logs. It processes at most 256 eligible IPs per run, with parallelism capped at 16 and its own time budget of DiscoveryTimeoutSeconds. Use smaller authorized CIDRs when necessary.

Without Nmap, classification still uses existing audit, AD and imported inventory evidence; no unsupported OS guess is made based solely on a port or TTL. AD/import data can be stale. Nmap match accuracy is a fingerprint similarity score, not a probability or confirmed OS version. Results with accuracy below 85 do not establish a family; matches within five points from different families or conflicts with existing family evidence are classified Unknown. An authenticated identity without recorded conflict is VERIFIED; strong Nmap matches are HIGH, other accepted matches MEDIUM, AD MEDIUM, imported inventory LOW.

`-DiscoveryWindowsOnly` sets the initial operating-system filter in the HTML and limits the discovery console table to Windows. It also requires `-NetworkDiscovery`, but does not require active OS fingerprinting. It never removes Linux, Unknown or other devices from NetworkDiscovery.csv or NetworkDiscovery.json and does not change security audit targets. Use All operating systems / Unknown OS / Other operating systems to recover the full view. The existing AD/audit-coverage filter remains independent.

Additional fields: OSFamily, OperatingSystem, OSConfidence, OSDetectionSource, OSIdentityConflict, OSDetectionStatus, NmapMatchAccuracy and OSCandidates. Exact OS build is not inferred from fingerprints. Review Unknown devices separately; they may include Windows systems.

Recommended optional tools: [Nmap — official download](https://nmap.org/download.html), [Npcap — official download](https://npcap.com/#download). Nmap is not bundled or installed automatically. [OS detection reference](https://nmap.org/book/man-os-detection.html).
