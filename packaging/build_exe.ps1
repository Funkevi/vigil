# Builds dist\Vigil\Vigil.exe (a folder app) and dist\Vigil-0.1.0-windows-x64.zip.
# Needs the project's virtualenv (.venv) with Vigil installed, and Node.js to build the UI.
# All build output, caches and temp files stay inside the repository's drive.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$cache = if ($env:VIGIL_BUILD_CACHE) { $env:VIGIL_BUILD_CACHE } else { Join-Path $root ".build-cache" }
New-Item -ItemType Directory -Force "$cache\temp" | Out-Null
$env:TEMP = "$cache\temp"; $env:TMP = "$cache\temp"
$env:PIP_CACHE_DIR = "$cache\pip"; $env:PYINSTALLER_CONFIG_DIR = "$cache\pyinstaller"

Push-Location web
if (-not (Test-Path node_modules)) { npm ci }
npm run build
if ($LASTEXITCODE) { throw "web build failed" }
Pop-Location

.\.venv\Scripts\python -m pip install -q pyinstaller
.\.venv\Scripts\pyinstaller packaging\vigil.spec --noconfirm --clean --distpath dist --workpath "$cache\work"
if ($LASTEXITCODE -or -not (Test-Path dist\Vigil\Vigil.exe)) { throw "PyInstaller failed" }

Copy-Item packaging\README-windows.txt dist\Vigil\README.txt -Force
$zip = "dist\Vigil-0.1.0-windows-x64.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path dist\Vigil -DestinationPath $zip
Write-Host "Built dist\Vigil\Vigil.exe and $zip"
