$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$env:UV_CACHE_DIR = Join-Path $repo ".cache/uv"
$env:HF_HOME = Join-Path $repo ".cache/hf"
$env:HF_HUB_CACHE = Join-Path $repo ".cache/hf/hub"
$env:HF_HUB_DISABLE_TELEMETRY = "1"
$env:DO_NOT_TRACK = "1"
$env:UV_PYTHON_DOWNLOADS = "never"

$hostPython = "C:\Users\rotci\AppData\Roaming\uv\python\cpython-3.12.12-windows-x86_64-none\python.exe"
if (Test-Path -LiteralPath $hostPython) {
    $env:UV_PYTHON = $hostPython
}

$hostUv = "C:\Users\rotci\.local\bin\uv.exe"
$uvCommand = if (Test-Path -LiteralPath $hostUv) { $hostUv } else { "uv" }
$version = (& $uvCommand --version)
if ($version -notmatch '^uv (\d+)\.(\d+)\.(\d+)\b') {
    throw "No se pudo interpretar la versión de uv: $version"
}
if (([int]$Matches[1] -eq 0) -and ([int]$Matches[2] -lt 10)) {
    throw "Se requiere uv >= 0.10; encontrado: $version"
}

Push-Location $repo
try {
    & $uvCommand sync --frozen
    & $uvCommand run --frozen ruff check .
    & $uvCommand run --frozen pytest -m "not live and not heavy"
    & $uvCommand run --frozen python scripts/check_repeated_sentences.py
    & $uvCommand run --frozen python scripts/lint_sets.py
    & $uvCommand run --frozen python scripts/validate_artifacts.py
}
finally {
    Pop-Location
}

