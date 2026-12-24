# AI Skill Security Audit

A PowerShell utility for **static, read-only inspection** of AI skill folders and ZIP packages.

> **Status:** initial public source release. The script has not yet been validated on a clean Windows PowerShell 5.1 / PowerShell 7 test matrix. Findings are triage signals, not a security verdict.

## Features

- Recursively scans a skill directory or reads files in a ZIP archive.
- Does not execute scanned files.
- Inventories files and calculates SHA-256 hashes.
- Heuristic indicators: hidden Unicode/bidirectional controls, prompt-injection language, dynamic/remote execution, possible hard-coded credentials, sensitive local paths, persistence, destructive commands, security-control modification, external URLs, and possible data-transfer instructions.
- Exports `inventory.csv`, `findings.csv`, and `summary.txt`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 (compatibility still requires independent verification).
- Read access to the target folder or ZIP file.

## Usage

```powershell
# Scan a folder
.\Audit-Skills.ps1 -Path "C:\Path\To\MySkill"

# Scan a ZIP package
.\Audit-Skills.ps1 -Path "C:\Downloads\skill-package.zip"

# Choose a report directory
.\Audit-Skills.ps1 -Path "C:\Downloads\skill-package.zip" -OutputDirectory ".\reports\skill-01"
```

Do not weaken system-wide execution policy just to run this utility. Follow your organization's approved script-execution process.

## Output

| File | Contents |
|---|---|
| `inventory.csv` | File path, byte size, extension, SHA-256 |
| `findings.csv` | Severity, category, evidence, suggested review |
| `summary.txt` | Scan totals and limitations |

Severity is a triage label, not a probability of maliciousness. A URL is not automatically malicious, and a credential-like string is not automatically a real secret.

## Safety and limitations

- This is **not antivirus**, sandboxing, malware analysis, or a guarantee that a skill is safe.
- Pattern matching can produce false positives and miss novel, obfuscated, encrypted, or runtime-only behavior.
- It does not verify publisher identity or execute-time network behavior.
- A clean report does not establish that a package is trustworthy.
- Inspect source, publisher, requested permissions, scripts, and network behavior before installation.
- Do not publish private skills or reports containing secrets in public issues.

## Development

Contributions and reproducible test cases are welcome. Before calling a release production-ready, test on clean Windows PowerShell 5.1 and PowerShell 7 environments with benign and suspicious fixtures.

## License

MIT. See [LICENSE](LICENSE).
