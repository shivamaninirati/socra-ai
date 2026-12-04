param(
    [string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot),
    [switch]$SkipFrontend
)

$ErrorActionPreference = "Stop"
$stateDir = Join-Path $ProjectRoot "runtime"
$stateFile = Join-Path $stateDir "processes.json"
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

function Find-CommandPath([string[]]$Names) {
    foreach ($name in $Names) {
        $command = Get-Command $name -ErrorAction SilentlyContinue
        if ($command) { return $command.Source }
    }
    return $null
}

function Test-Ollama {
    $ollama = Find-CommandPath @("ollama.exe", "ollama")
    if (-not $ollama) {
        Write-Warning "Ollama was not found. Install Ollama separately, then run: ollama pull llama3:latest"
        return
    }
    try {
        $tags = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 3
        $models = @($tags.models | ForEach-Object { $_.name })
        if ($models -notcontains "llama3:latest") {
            Write-Warning "Ollama is running, but llama3:latest is not installed. Run: ollama pull llama3:latest"
        } else {
            Write-Host "Ollama is ready with llama3:latest."
        }
    } catch {
        Write-Warning "Ollama is installed but not reachable at http://127.0.0.1:11434. Start Ollama before using AI features."
    }
}

function Start-ManagedProcess([string]$FilePath, [string[]]$Arguments, [string]$WorkingDirectory) {
    $process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -WorkingDirectory $WorkingDirectory -PassThru
    return $process.Id
}

$backendDir = Join-Path $ProjectRoot "backend"
$frontendDir = Join-Path $ProjectRoot "frontend"
$python = Find-CommandPath @((Join-Path $backendDir "venv\Scripts\python.exe"), "python.exe", "python")
$npm = Find-CommandPath @("npm.cmd", "npm")
if (-not $python) { throw "Python was not found. Create backend\venv or install Python." }
if (-not $SkipFrontend -and -not $npm) { throw "Node.js/npm was not found. Install Node.js before starting the frontend." }

Test-Ollama

$records = @{}
$backendPid = Start-ManagedProcess $python @("-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8000") $backendDir
$records.backend = $backendPid
if (-not $SkipFrontend) {
    $frontendPid = Start-ManagedProcess $npm @("run", "dev", "--", "--host", "127.0.0.1") $frontendDir
    $records.frontend = $frontendPid
}
$records | ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
Write-Host "SOCRA AI started. Backend: http://127.0.0.1:8000; Frontend: http://127.0.0.1:5173"
Write-Host "Process state: $stateFile"
