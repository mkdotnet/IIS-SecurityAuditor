# MSRC assessment engine — v2.7 preview

This is a side-by-side preview on a dedicated branch. It does not replace the legacy three-CVE Overall calculation yet. Never treat no catalog, no mapping, an inventory-only record, or a zero row count as PASS.

## Quick start (authorized test server)

```powershell
git clone --branch msrc-cve-engine-v2.7 --single-branch https://github.com/mkdotnet/IIS-SecurityAuditor.git
cd IIS-SecurityAuditor
# Review the source before elevated execution.
Unblock-File .\Audit-IISSecurity.ps1
.\Audit-IISSecurity.ps1 -Local -FastOnly -MsrcAssessment -MsrcMonth '2026-Dec' -OpenReport
```

For this PR, download the exact preview branch, not main: [script](https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/msrc-cve-engine-v2.7/Audit-IISSecurity.ps1) · [ZIP](https://github.com/mkdotnet/IIS-SecurityAuditor/archive/refs/heads/msrc-cve-engine-v2.7.zip). The script is still self-contained.

## Data flow

1. Existing authenticated local/remote audit: installed KBs, Windows caption/edition/build/installation type, Framework family, .NET shared-runtime directories, Hosting Bundle registry records and ANCM files.
2. Controller only: fetch public MSRC CVRF XML by month and Microsoft .NET release index, or read operator-supplied offline copies. Default audit makes no new advisory requests.
3. Normalize web-stack advisory titles, affected product IDs, per-product vendor fixes, KBs and exact FixedBuild strings. Preserve document identity, revision and source coverage. No fixed CVE ID list in the new selection/evaluation logic.
4. Match exact supported Windows Server, Framework and explicit/runtime-channel product names; compare exact KB evidence or a comparable fixed version. SDK, multi-file Framework builds and uncertain servicing branches must not be compared as OS/runtime versions.
5. Export separate extended assessments without silently changing existing Overall; display evidence and bilingual help in the offline dashboard.

## Source selection

| Option | Behavior |
| --- | --- |
| MsrcAssessment | Opt-in advisory evaluation; if no document selected, current UTC month |
| MsrcMonth | One or more monthly IDs, e.g. 2026-Nov,2026-Dec |
| MsrcCvrfPath | One or more local CVRF XML files |
| DotNetReleaseIndexPath | Optional local official .NET release-index JSON |
| AdvisoryTimeoutSeconds | Per-request timeout, default 45 s |

Maximum 12 source documents. Offline CVRF file mode makes no advisory requests unless online months are also specified. Supply the release index separately for offline support checks. HTTP redirects are not followed. Document XML DTD and external entity resolution are disabled. The SHA256 in source metadata hashes decoded text encoded as UTF-8, not the original transfer bytes. Operator-supplied data is not authenticated by the tool. Obtain it from a trusted source, preserve revision and verify freshness.

```powershell
# Public vendor metadata only; download on an authorized connected management machine.
Invoke-WebRequest -UseBasicParsing -Uri 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec' -Headers @{Accept='application/xml'} -OutFile '.\2026-Dec.xml'
Invoke-WebRequest -UseBasicParsing -Uri 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json' -OutFile '.\release-index.json'
.\Audit-IISSecurity.ps1 -Local -FastOnly -MsrcAssessment -MsrcCvrfPath '.\2026-Dec.xml' -DotNetReleaseIndexPath '.\release-index.json' -OpenReport
```

No server inventory is submitted to the vendor. Normal WUA, network discovery or ThreatHunt options retain their existing behavior; source offline mode refers only to the extended advisory fetch.

## Interpretation

- Catalog selection includes IIS/Internet Information Services, HTTP.sys/HTTP Protocol Stack, ASP.NET/.NET and QUIC titles. The selected month(s) are not an exhaustive vulnerability database; new naming schemes and titles may need refinement.
- Windows Server 2016, 2019, 2022 and 2025 Standard/Datacenter, full/Core installation, are matched conservatively by explicit product name and local build/edition evidence. Other editions/client/ESU/Azure variants are reviewed, not guessed. Server 2025 does not receive a build-based pass because Hotpatch and regular servicing require separate evidence.
- Each vendor-fix row is independent, not a whole-CVE aggregate across alternatives. KB_PRESENT means matching installed QFE evidence; UPDATE_OFFERED means the configured WUA source offered that KB. A missing QFE does not prove a missing patch. FIX_BUILD_MET / BELOW_FIXED_BUILD compare an explicit single Windows build within the supported matching branch, not activation. Conflicting KB observations stay reviewable.
- Framework product names must match the installed Framework and required 3.5 feature on the same OS. The engine does not split compound FixedBuild strings into assumed file mappings. The existing three-CVE file baselines remain unchanged.
- Shared modern .NET runtimes are inventoried side by side from standard/registered roots; no discovered runtime executable is launched. The index supplies latest-runtime and support/EOL metadata. UPDATE_AVAILABLE is a channel update recommendation, not proof of vulnerability. An explicit runtime product fixed version is compared only when corroborated by the channel's latest-runtime metadata; generic .NET/SDK or platform-specific product rows require applicability review. Older fixed versions not corroborated by the selected index remain review.
- Hosting Bundle and ANCM versions are inventoried, not assigned a blanket PASS. Custom/self-contained/container deployments, NuGet package trees, application-specific roll-forward, active module memory and exact ANCM CVE thresholds are not fully assessed.
- ThreatHunt includes Microsoft December 15 worm-related SHA256 matches of bounded current-process files, scheduled-task executable-name leads and Defender recorded detections. No task arguments, secrets or payloads are exported. Filename-only matches are review leads; a historical detection is not proof of current compromise. No automatic isolation, deletion, key rotation, exclusion changes or restart.

## Reports

- ExtendedAssessment.json: metadata, complete normalized CVRF catalog, assessment rows, runtime and hosting inventory.
- CVEAssessment.csv: target/product/CVE/fix/evidence rows.
- MsrcCatalog.csv: normalized vendor product/fix records with source and revision.
- ModernRuntimes.csv: per installed shared-runtime version, channel, latest recorded version, support status.
- HostingInventory.csv: bundle registry entries and ANCM file versions.
- Report.html: separate searchable tables, English titles and bilingual help, source coverage, full extended JSON download. Browser rendering limited to first 2,000 matching rows per table; exports are complete.

## Acceptance tests before merge

```powershell
.\tests\Test-MsrcAssessment.ps1
.\tests\Test-MsrcLive.ps1 -Month '2026-Dec' -ExpectedCve @('CVE-2026-142748','CVE-2026-105519','CVE-2026-145705')
```

Deterministic tests are synthetic and never access real hosts or vendor APIs. The live smoke test separately checks official public metadata and expected IDs. Neither is a real server integration test.

Pilot locally on patched/unpatched Windows Server 2022 and 2025 (including a known Hotpatch system if available); compare against exact Microsoft product/KB details, original baseline columns, WUA results and reboot state. Test a host with multiple shared runtime versions, an unsupported runtime, Hosting Bundle/ANCM, a self-contained app, inaccessible sources, and offline XML/JSON. Compare CSV/JSON to the HTML. Review worm-related findings against EDR before any remediation. Do not merge until the operator explicitly approves the pilot.

## Official sources

- MSRC CVRF API contract: https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API
- Microsoft release index: https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json
- .NET support: https://dotnet.microsoft.com/en-us/platform/support/policy
- .NET installation discovery: https://learn.microsoft.com/en-us/dotnet/core/runtime-discovery/troubleshoot-app-launch
- ANCM/Hosting Bundle: https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/iis/hosting-bundle
- Microsoft December 15 threat guidance: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
