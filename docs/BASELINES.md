# Baseline maintenance

The imported v2.1 script embeds a baseline dated 2026-12-16. The values in this document describe the implementation, not a fresh independent certification of every threshold.

The script has separate Windows build/UBR, .NET KB and System.Web file-version comparisons. It uses a special evidence path for Server 2025 Hotpatch and reports unknown or unsupported combinations for review. A cumulative build comparison must be interpreted within the correct servicing branch.

Selected server baseline entries currently embedded:

| Windows Server | Build floor | Windows KB |
| --- | --- | --- |
| 2016 | 14393.9784 | KB5143581 |
| 2019 | 17763.9625 | KB5143582 |
| 2022 | 20348.6019 | KB5143584 |
| 2025 | 26100.34034 | KB5143580 |
| 2025 Hotpatch | 26100.33922 | KB5143588 (QFE evidence required by current code) |

The Windows table concerns CVE-2026-105519; CVE-2026-145705 has separate logic, including a not-listed/review state for Server 2016. CVE-2026-142748 uses Framework files and NetFx3 evidence. For exact client, legacy and Framework branches consult the script. Do not assume thresholds cover every edition, architecture or servicing channel.

## Sources referenced by the imported script

- [Microsoft MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft MSRC: CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
- [Microsoft MSRC: CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Microsoft .NET December 2026 update notes](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)
- [Microsoft IIS out-of-band guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519/)
- [NemesIIS-Scan](https://github.com/peterschmidtdk/NemesIIS-Scan) — third-party file-version matrix referenced by the script; not a substitute for vendor validation.
- [Windows Update Agent](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/portal-client)
- [.NET Framework release detection](https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/how-to-determine-which-versions-are-installed)

## Maintenance procedure

For each change, obtain the applicable product list and current vendor fix data, check OS edition/servicing branch/architecture, validate KB and file manifests, test below/at/above thresholds and reboot scenarios, and record source URL plus verification date. If evidence is insufficient, preserve UNKNOWN/REVIEW rather than inferring PASS.

External JSON baselines are planned, not implemented in v2.1. Editing a documentation table does not change the engine.
