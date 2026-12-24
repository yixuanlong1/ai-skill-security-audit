# Test Report

Last updated: 2026-12-25

## Environment

- Windows PowerShell 5.1.26100.8655
- Windows PowerShell edition: Desktop

## Manual test results

| Test | Result | Observed behavior |
|---|---|---|
| PowerShell script execution | PASS | Script executed and generated all three reports. |
| Directory scan | PASS | Four fixture files inventoried; five findings reported. |
| ZIP archive scan | PASS | ZIP archive scanned; HIGH=4, MEDIUM=1, LOW=0. |
| ZIP-based `.skill` archive | PASS | Archive accepted; its four internal Markdown files appeared in the inventory with SHA-256 hashes. |
| Chinese input and output paths | PASS | Scan completed using Chinese directory and report paths. |
| Non-ZIP file named `.skill` | PASS | Rejected with a clear ZIP-signature error. |
| Empty directory | PASS | Scan completed with zero findings and generated reports. |
| Basic heuristic fixtures | PASS | Benign fixture produced no finding; prompt-injection, dynamic-execution, credential-like assignment, scheduled-task persistence, and recursive-deletion fixtures produced the expected five findings. |

## Scope and limitations

These are manual tests on the stated Windows PowerShell 5.1 environment using controlled fixtures. They do not establish comprehensive detection accuracy or prove that a skill is safe.

Not yet verified:
- PowerShell 7 compatibility.
- Automated regression tests or CI.
- Malformed ZIP structures that have a ZIP signature.
- ZIP bombs, archive path traversal, symlinks, and unusually large inputs.
- Broad false-positive and false-negative rates against real-world skills.
- Runtime behavior, encrypted or obfuscated payloads, and publisher identity.

The scanner is heuristic static inspection only. Review findings manually before installing or running any skill.
