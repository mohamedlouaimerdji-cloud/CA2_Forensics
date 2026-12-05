# hash_evidence.ps1 - written by an AI assistant (Claude) for the analyst; declared in the CA2 report, Appendix A.
# Hashes a file (SHA-256 + MD5), optionally compares it with another file, and appends a row to custody_log.csv.
param(
    [Parameter(Mandatory = $true)][string]$File,
    [Parameter(Mandatory = $true)][string]$Action,
    [string]$Analyst = $env:USERNAME,
    [string]$CompareTo = "",
    [string]$Log = ".\custody_log.csv"
)

if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
    Write-Error "Not a file (missing, or it is a folder): $File"; exit 1
}

$item   = Get-Item -LiteralPath $File
$sha256 = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
$md5    = (Get-FileHash -LiteralPath $File -Algorithm MD5).Hash
if ([string]::IsNullOrEmpty($sha256)) { Write-Error "Hashing failed for $File - nothing logged."; exit 1 }
$utc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") + " UTC"
$tool   = "PowerShell $($PSVersionTable.PSVersion) Get-FileHash"

$match = ""
if ($CompareTo -ne "") {
    if (-not (Test-Path -LiteralPath $CompareTo -PathType Leaf)) { Write-Error "Comparison target is not a file: $CompareTo"; exit 1 }
    $refHash = (Get-FileHash -LiteralPath $CompareTo -Algorithm SHA256).Hash
    if ([string]::IsNullOrEmpty($refHash)) { Write-Error "Hashing failed for $CompareTo - nothing logged."; exit 1 }
    if ($refHash -eq $sha256) { $match = "MATCH with $CompareTo" } else { $match = "MISMATCH with $CompareTo ($refHash)" }
}

$row = [PSCustomObject]@{
    Timestamp_UTC = $utc
    Analyst       = $Analyst
    Action        = $Action
    File          = $item.Name
    Size_Bytes    = $item.Length
    SHA256        = $sha256
    MD5           = $md5
    Tool          = $tool
    Integrity     = $match
}

$row | Export-Csv -LiteralPath $Log -NoTypeInformation -Append -Encoding UTF8
$row | Format-List
Write-Host "Logged to $Log - take a screenshot of this window for your appendix." -ForegroundColor Green
