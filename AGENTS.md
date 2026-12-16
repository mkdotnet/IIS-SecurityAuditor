# Repository guidance

This is a defensive, read-only Windows/IIS audit project. Preserve Windows PowerShell 5.1 compatibility and the existing CLI unless an explicit migration is requested.

- Never introduce update installation, restart, configuration modification, credential collection or exploit probes into the audit path.
- Keep baseline source provenance, servicing-branch applicability and unknown states explicit. Do not equate missing evidence with a safe system.
- Keep the remote worker self-contained or provide a tested distribution mechanism.
- Do not commit generated audit folders, real server lists, reports, secrets or customer data. Use synthetic examples only.
- Review status precedence, error paths, coverage, output escaping and compatibility when changing code.
- Run tests/Test-Syntax.ps1; distinguish syntax checks from actual Windows integration testing.
- Update README, relevant docs and CHANGELOG for user-visible changes.

Preserve v2.2 default non-mutating operation. The opt-in local WUA collector is a narrow exception for temporary task registration/cleanup to read the reboot flag; do not broaden it to arbitrary execution, installation, or permanent persistence. Run Test-RestartEvidence.ps1 when modifying evidence helpers. Keep partial coverage and parent KB corroboration explicit.

For report changes, preserve all detailed export fields, use safe DOM text construction, and never execute target-provided text. Keep raw UTC chronology separate from target-local minute presentation. Hidden columns are not redaction. Maintain the field/status help catalog and run the dashboard contract check.

Network discovery remains opt-in, bounded and separate from audit results. Preserve numeric CIDR validation, explicit authorized scope, no automatic remote login to discovered devices, no negative liveness inference from silence, and no AD membership inference from name matching. Run synthetic discovery tests in both PowerShell versions; never scan real networks in CI.
