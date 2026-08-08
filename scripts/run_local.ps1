$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot/..
$python = Join-Path $PWD '.venv/Scripts/python.exe'
$frontend = Join-Path $PWD 'web'
if (-not (Test-Path $python)) {
    throw "Virtual environment not found at $python"
}
Write-Host 'Starting backend...'
Start-Process -FilePath $python -ArgumentList '-m','uvicorn','kimi.main:app','--host','127.0.0.1','--port','8000' -WorkingDirectory $PWD
Write-Host 'Starting frontend...'
Start-Process -FilePath 'npm.cmd' -ArgumentList 'run','dev','--','--host','127.0.0.1','--port','5173' -WorkingDirectory $frontend
Write-Host 'Backend: http://127.0.0.1:8000'
Write-Host 'Frontend: http://127.0.0.1:5173'
