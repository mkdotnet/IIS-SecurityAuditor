# Contributing

1. Open a focused issue or pull request with a sanitized description.
2. Keep changes compatible with Windows PowerShell 5.1 unless a documented compatibility decision is made.
3. Avoid privileged writes, automatic remediation, credential collection and remote exploit probes.
4. For baseline changes, cite the vendor advisory, OS build/servicing branch, KB, architecture, component file version and verification date. Unknowns must remain reviewable.
5. Keep evidence and conclusions separate. Preserve failed, partial and unobserved checks.
6. Run `tests/Test-Syntax.ps1` and follow [the validation checklist](docs/VALIDATION.md). Never use production as the initial test environment.
7. Update documentation and CHANGELOG.md when behavior or output changes.

Do not submit private customer data or unredacted logs. Use synthetic fixtures. A syntax check is not an integration test.

For changes to restart evidence, run both tests/Test-Syntax.ps1 and tests/Test-RestartEvidence.ps1. Do not publish real server logs or test against production without authorization. Scheduled-task changes require a separate Windows integration pilot.
