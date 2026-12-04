param([string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot))

$ErrorActionPreference = "Stop"
$stateFile = Join-Path $ProjectRoot "runtime\processes.json"
if (-not (Test-Path -LiteralPath $stateFile)) {
    Write-Host "SOCRA AI process state was not found; no managed processes were stopped."
    exit 0
}

$records = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
foreach ($property in $records.PSObject.Properties) {
    $processId = [int]$property.Value
    try {
        $process = Get-Process -Id $processId -ErrorAction Stop
        Stop-Process -Id $process.Id -ErrorAction Stop
        Write-Host "Stopped $($property.Name) process $processId."
    } catch {
        Write-Host "$($property.Name) process $processId was already stopped."
    }
}
Remove-Item -LiteralPath $stateFile -Force
Write-Host "SOCRA AI stopped. User data and the database were preserved."
