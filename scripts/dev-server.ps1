param([int]$Port = 8000)
# Local dev server: keeps temp/caches on D: and points the sandbox at the VigilLab WSL docker.
$root = Split-Path -Parent $PSScriptRoot
$env:PYTHONIOENCODING = "utf-8"
if (-not $env:TEMP_OVERRIDE) { $env:TEMP = "D:\DevCache\temp"; $env:TMP = "D:\DevCache\temp" }
if (-not $env:VIGIL_DOCKER) { $env:VIGIL_DOCKER = "wsl -d VigilLab -u root -- docker" }
& "$root\.venv\Scripts\vigil.exe" serve --port $Port
