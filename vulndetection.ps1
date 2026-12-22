# VulnDetection command line for Windows (PowerShell 5.1 or newer).
#
#   .\vulndetection.ps1 --help
#   .\vulndetection.ps1 kev list --search fortinet
#
# The first run creates a virtualenv in .venv and installs the dependencies.
# Set VULNDETECTION_PYTHON to choose the Python interpreter (3.12 or newer).
# If scripts are blocked on your machine, use vulndetection.cmd instead.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Venv = Join-Path $Root ".venv"
$Stamp = Join-Path $Venv ".deps-installed"
$Requirements = Join-Path $Root "requirements.txt"

function Find-BasePython {
    if ($env:VULNDETECTION_PYTHON) { return , @($env:VULNDETECTION_PYTHON) }
    $candidates = @(@("py", "-3"), @("python"), @("python3"))
    foreach ($candidate in $candidates) {
        $exe = $candidate[0]
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        $rest = @($candidate | Select-Object -Skip 1)
        try {
            & $exe @rest -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return , $candidate }
        } catch { }
    }
    return $null
}

$Py = Join-Path $Venv "Scripts\python.exe"
if (-not (Test-Path $Py)) { $Py = Join-Path $Venv "bin/python" }

if (-not (Test-Path $Py)) {
    $base = Find-BasePython
    if (-not $base) {
        [Console]::Error.WriteLine("error: Python 3.12 or newer was not found. Install it from python.org, or set VULNDETECTION_PYTHON.")
        exit 1
    }
    [Console]::Error.WriteLine("First run: creating the virtualenv in .venv ...")
    $exe = $base[0]
    $rest = @($base | Select-Object -Skip 1)
    & $exe @rest -m venv $Venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $Py = Join-Path $Venv "Scripts\python.exe"
    if (-not (Test-Path $Py)) { $Py = Join-Path $Venv "bin/python" }
}

$needInstall = -not (Test-Path $Stamp)
if (-not $needInstall) {
    $needInstall = (Get-Item $Requirements).LastWriteTimeUtc -gt (Get-Item $Stamp).LastWriteTimeUtc
}
if ($needInstall) {
    [Console]::Error.WriteLine("Installing dependencies (once) ...")
    & $Py -m pip install --quiet --disable-pip-version-check -r $Requirements
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Set-Content -Path $Stamp -Value (Get-Date -Format o)
}

$env:PYTHONPATH = $Root
& $Py -m app.cli @args
exit $LASTEXITCODE
