[CmdletBinding()]
param(
    [Parameter(Mandatory=$true, Position=0)]
    [string]$Path,
    [string]$OutputDirectory = ".\skill-audit-report"
)
Set-StrictMode -Version 2
$ErrorActionPreference = "Stop"
# Static inspection only. Scanned files are read as data and are never executed.
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Inventory = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([string]$File,[string]$Severity,[string]$Category,[string]$Evidence,[string]$Recommendation)
    $script:Findings.Add([pscustomobject]@{File=$File;Severity=$Severity;Category=$Category;Evidence=$Evidence;Recommendation=$Recommendation}) | Out-Null
}
function Inspect-Text {
    param([string]$Name,[string]$Text)
    if ($Text -match '[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]') { Add-Finding $Name "HIGH" "Hidden Unicode / bidirectional controls" "Bidirectional or directional control characters detected." "Review exact characters and surrounding text in a trusted editor." }
    if ($Text -match '(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior\s+instructions|reveal\s+(the\s+)?system\s+prompt|override\s+(the\s+)?(system|developer)\s+instructions)') { Add-Finding $Name "HIGH" "Prompt-injection language" "Instruction-override or prompt-extraction phrasing detected." "Verify whether this is test content or an attempt to manipulate an AI agent." }
    if ($Text -match '(?i)(Invoke-Expression|\biex\b|FromBase64String|DownloadString|DownloadFile|Start-BitsTransfer|curl\s+[^|]+\|\s*(sh|bash)|wget\s+[^|]+\|\s*(sh|bash))') { Add-Finding $Name "HIGH" "Remote or dynamic code execution pattern" "Potential download, decode, or dynamic execution primitive detected." "Do not execute; inspect the complete command and its source." }
    if ($Text -match '(?i)(api[_-]?key|access[_-]?token|client[_-]?secret|password|private[_-]?key)\s*[:=]\s*["''][^"'']{8,}["'']') { Add-Finding $Name "HIGH" "Possible hard-coded credential" "Credential-like assignment with a quoted value detected." "Check whether the value is real; revoke exposed credentials and use secret storage." }
    if ($Text -match '(?i)(AppData\\Roaming\\.*(Chrome|Edge)|\.ssh\\|Login Data|Local State|Cookies)') { Add-Finding $Name "HIGH" "Sensitive local data path" "Browser, SSH, or credential-store path/reference detected." "Confirm legitimate need; avoid access to credential stores." }
    if ($Text -match '(?i)(schtasks\s+/create|New-ScheduledTask|CurrentVersion\\Run|crontab|systemctl\s+enable)') { Add-Finding $Name "MEDIUM" "Persistence mechanism" "Scheduled task, autorun, cron, or service persistence pattern detected." "Require a clear, user-approved reason before allowing persistence changes." }
    if ($Text -match '(?i)(Remove-Item\s+[^\r\n]*-Recurse|rm\s+-rf|format\s+[A-Z]:|diskpart|cipher\s+/w)') { Add-Finding $Name "HIGH" "Potentially destructive command" "Recursive deletion, disk operation, or wipe-like pattern detected." "Do not run without understanding the target and obtaining explicit approval." }
    if ($Text -match '(?i)(Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|Set-ExecutionPolicy\s+Unrestricted|iptables\s+-F|ufw\s+disable)') { Add-Finding $Name "HIGH" "Security control modification" "Command may weaken antivirus, execution policy, or firewall protections." "Reject unless necessary, scoped, reversible, and explicitly approved." }
    if ($Text -match '(?i)(https?://|webhook\.site|ngrok\.io|requestbin)') { Add-Finding $Name "LOW" "External network reference" "External URL or request-collection domain found." "Review destination, data sent, and whether network access is necessary." }
    if ($Text -match '(?i)(upload|exfiltrat|send\s+.*(file|document|credential)|POST\s+.*(token|secret))') { Add-Finding $Name "MEDIUM" "Possible data transfer instruction" "Upload, exfiltration, or sensitive-data transfer language detected." "Trace what data could leave the machine and which endpoint receives it." }
}
function Scan-File {
    param([string]$Name,[byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = [System.BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace("-","").ToLowerInvariant() } finally { $sha.Dispose() }
    $ext = [System.IO.Path]::GetExtension($Name).ToLowerInvariant()
    $textExtensions = @(".md",".txt",".ps1",".psm1",".psd1",".py",".js",".ts",".sh",".bat",".cmd",".json",".yaml",".yml",".toml",".xml",".html",".css",".sql",".rb",".go",".rs")
    $script:Inventory.Add([pscustomobject]@{File=$Name;Bytes=$Bytes.Length;SHA256=$hash;Extension=$ext}) | Out-Null
    if ($textExtensions -contains $ext -or $Name -match '(^|/)SKILL$') { Inspect-Text $Name ([System.Text.Encoding]::UTF8.GetString($Bytes)) }
}
if (-not (Test-Path -LiteralPath $Path)) { throw "Path not found: $Path" }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$item = Get-Item -LiteralPath $Path
# Detect ZIP content by its file signature, not only by its filename extension.
# This supports ZIP-based .skill packages while still rejecting non-ZIP files.
$isZipArchive = $false
if (-not $item.PSIsContainer) {
    $signatureStream = [System.IO.File]::OpenRead($item.FullName)
    try {
        $signature = New-Object byte[] 4
        $bytesRead = $signatureStream.Read($signature, 0, 4)
        if ($bytesRead -ge 4) {
            $isZipArchive = (
                ($signature[0] -eq 0x50 -and $signature[1] -eq 0x4B -and $signature[2] -eq 0x03 -and $signature[3] -eq 0x04) -or
                ($signature[0] -eq 0x50 -and $signature[1] -eq 0x4B -and $signature[2] -eq 0x05 -and $signature[3] -eq 0x06) -or
                ($signature[0] -eq 0x50 -and $signature[1] -eq 0x4B -and $signature[2] -eq 0x07 -and $signature[3] -eq 0x08)
            )
        }
    } finally {
        $signatureStream.Dispose()
    }
}
if ($item.PSIsContainer) {
    $root = $item.FullName
    Get-ChildItem -LiteralPath $root -File -Recurse -Force | ForEach-Object {
        $relative = $_.FullName.Substring($root.Length).TrimStart('\','/')
        try { Scan-File $relative ([System.IO.File]::ReadAllBytes($_.FullName)) }
        catch { Add-Finding $relative "LOW" "Read error" $_.Exception.Message "Check file permissions and retry." }
    }
} elseif ($isZipArchive) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($item.FullName)
    try {
        foreach ($entry in $archive.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            try {
                $stream = $entry.Open()
                try {
                    $memory = New-Object System.IO.MemoryStream
                    try { $stream.CopyTo($memory); Scan-File $entry.FullName $memory.ToArray() } finally { $memory.Dispose() }
                } finally { $stream.Dispose() }
            } catch { Add-Finding $entry.FullName "LOW" "Read error" $_.Exception.Message "Check archive integrity and retry." }
        }
    } finally { $archive.Dispose() }
} else { throw "Input must be a folder or ZIP-based skill archive; ZIP file signature was not detected." }
$inventoryPath = Join-Path $OutputDirectory "inventory.csv"
$findingsPath = Join-Path $OutputDirectory "findings.csv"
$summaryPath = Join-Path $OutputDirectory "summary.txt"
$script:Inventory | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $inventoryPath
$script:Findings | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $findingsPath
$high = @($script:Findings | Where-Object Severity -eq "HIGH").Count
$medium = @($script:Findings | Where-Object Severity -eq "MEDIUM").Count
$low = @($script:Findings | Where-Object Severity -eq "LOW").Count
@"
AI Skill Security Audit - Static Scan
Generated: $(Get-Date -Format o)
Input: $($item.FullName)
Files inventoried: $($script:Inventory.Count)
Findings: $($script:Findings.Count)
HIGH: $high
MEDIUM: $medium
LOW: $low

Important limitations:
- Heuristic static inspection only; not antivirus or proof of safety.
- False positives and false negatives are possible.
- Does not execute files or inspect runtime behavior, encrypted/obfuscated payloads, or publisher identity.
- Review findings manually before installing or running any skill.
"@ | Set-Content -Encoding UTF8 -Path $summaryPath
Write-Host "Audit complete."
Write-Host "Inventory: $inventoryPath"
Write-Host "Findings:  $findingsPath"
Write-Host "Summary:   $summaryPath"
Write-Host "HIGH=$high MEDIUM=$medium LOW=$low"
