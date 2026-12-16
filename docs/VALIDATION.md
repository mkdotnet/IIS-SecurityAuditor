# Validation checklist

## Automated syntax check

```powershell
.\tests\Test-Syntax.ps1
```

This uses the PowerShell AST parser without executing the auditor. A clean parse does not validate remote COM, permissions, report content or patch logic.

## Windows lab acceptance matrix

Use authorized disposable or snapshotted systems. Record exact OS build, edition, Framework release, KB state, boot time and expected results independently of the auditor.

| Case | Expected observation |
| --- | --- |
| Server 2022 with 4.8 and 4.8.1 | Correct runtime family and branch evidence |
| Server 2025 standard and relevant Hotpatch variant | Branch-specific Windows evidence, no unjustified PASS |
| Older or unknown Windows build | General inventory proceeds; baseline remains reviewable |
| IIS absent | Inventory retained; IIS-specific checks not applicable |
| IIS with inactive worker | No active worker status |
| 32-bit and 64-bit IIS worker | Module evidence or explicit partial coverage |
| Baseline missing / installed / superseded | Compare verdict to vendor data and file manifests |
| Pending restart | Evidence surfaced; no automatic restart |
| WinRM unreachable or access denied | Failed target retained |
| WUA COM denied or offline | Error or incomplete status, not clean scan |
| Hidden security update | Included if offered by configured source |
| Mixed findings and pending reboot | Review detailed findings regardless of Overall priority |
| Large host set / batch timeout | Each target accounted for; snapshots retained |
| Long notes and paths | HTML usable with horizontal scroll and expanded notes |

## Acceptance steps

1. Run syntax checks on Windows PowerShell 5.1.
2. Execute local FastOnly on a test host, compare to independent Get-HotFix, Registry Release, file versions and system build.
3. Run local full scan; compare update source and WUA results with administrative tooling.
4. Run remote pilot; compare local vs remote evidence and record differences.
5. Check every report file, target count, redaction behavior and HTML usability.
6. Test low privileges and network failure. Confirm no privileged changes, update installs or restart occur.
7. Record results with sanitized evidence and the exact Git commit.

The repository does not claim that these tests have already passed.

## Restart evidence regression suite (v2.2)

```powershell
powershell.exe -NoProfile -File .\tests\Test-Syntax.ps1
powershell.exe -NoProfile -File .\tests\Test-RestartEvidence.ps1
```

The second script extracts and invokes pure helpers from the auditor AST and uses synthetic fixtures. It covers parent mapping and corroboration, latest exact evidence, stale parent events, KB number boundaries, QFE date-only and same-day evidence, CBS installed versus pending, Hotpatch unknown chronology, and partial/complete reboot evidence.

Additional Windows integration cases (not covered by the pure test):
- Local versus WinRM access to Microsoft.Update.SystemInfo; no changes to security policy.
- System Event 19 available while Operational has no matching records; both logs absent, disabled or denied.
- WUA Search and QueryHistory still work independently when reboot COM access fails.
- CBS PackagesPending, missing/unreadable registry probes, reboot after patch versus unrelated later driver updates.
- Explicit local WUA task success, timeout, failure, cleanup, interruption and no task created on default execution.
- Confirm CSV, JSON, HTML and console expose independent restart states; never infer False from inaccessible evidence.

The workflow checks parsing and pure helper assertions; it does not run remote infrastructure scans.

## v2.3 report validation

- Verify timestamp formatting with the pure regression suite: exact target-local minute display, raw UTC retained, date-only evidence unchanged.
- Verify every CSV summary field has column help and the default set has 13 fields.
- Parse the embedded dashboard JavaScript using Node.js --check (CI; no server audit).
- Manual browser pilot: open Report.html offline; sort, filter, search hidden fields, toggle columns, restore presets, open/close header and status help; verify no matching-row state.
- Download full JSON and compare with Details.json. Filtered download must retain all summary properties for matching rows. Check both downloads with Unicode and hostile markup-like text in synthetic data; no text should execute.
- Compare target-local times to Get-Date and LastBootUpTime on the target. For cross-zone comparisons inspect raw UTC fields.
- Verify successful local WUA fallback removes the obsolete direct COM note but retains WuaDirectStatus; unsuccessful fallback is still reported.

## v2.4 validation

- Dashboard contract test verifies that every English column and enumerated state has a Persian explanation and recommended action, and IPv4 is in the 13-column default preset.
- Browser pilot: open column and status help, switch languages within the dialog, check right-to-left prose and unchanged English titles/codes; close and open another dialog to verify the preference remains active.
- Windows pilot: compare IP inventory to local Win32_NetworkAdapterConfiguration IPEnabled=True; test multiple IPv4 addresses, IPv6, loopback/unspecified exclusion, and collection failure. Confirm IP fields in CSV/full and filtered JSON. No IP inferred for REMOTE_FAILED targets.

## v2.5 network discovery validation

Run `./tests/Test-NetworkDiscovery.ps1` in Windows PowerShell 5.1 and PowerShell 7. Synthetic tests validate CIDR arithmetic, overlap/caps, AD name matching, Nmap XML success/error parsing and the runspace scheduler. Mocked provider fixtures also exercise the inventory pipeline, Nmap priority/failure fallback, AD unavailability, scoped DHCP/cache observations, identity conflicts and audit correlation; no actual network scans occur in CI. Pilot only authorized small subnets. Validate Nmap present/absent/failing, blocked ICMP, multiple interfaces, VPN explicit scope, stale cache/lease, no PTR, AD unavailable/partial, duplicate identity, DHCP/import errors, timeout, CSV/JSON and browser filters. No integration test of a real network has been performed by the CI workflow.

## v2.6 OS classification

Synthetic discovery tests exercise OS-family classification, Nmap OS XML, weak and competing matches, conflict handling and the mocked optional pass. Verify on an authorized small subnet with Nmap/Npcap present, absent and unprivileged; check that a Windows-only view never removes unknown hosts from exports. Real fingerprinting/browser integration is not exercised by synthetic CI.

## v2.7 preview

`tests/Test-MsrcAssessment.ps1` exercises synthetic CVRF normalization, product mapping, KB conflicts, explicit same-branch build comparison, Framework component matching, SDK/runtime separation, EOL and offline pipeline. `tests/Test-MsrcLive.ps1` separately retrieves official public metadata. Follow [manual acceptance tests](MSRC-ASSESSMENT.md#acceptance-tests-before-merge); neither suite substitutes for a real Windows pilot.
