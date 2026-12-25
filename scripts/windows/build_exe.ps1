<#
.SYNOPSIS
  构建「轻云签 · CloudCheck」Windows 64 位单文件无黑框托盘版 (.exe)，生成 SHA256SUMS.txt 并可选执行真机烟测。
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\windows\build_exe.ps1 -TagName win-v1.0.0 -PipIndexUrl https://mirrors.aliyun.com/pypi/simple/
#>
[CmdletBinding()]
param(
    [string]$Version = "1.1.10",
    [string]$TagName = "win-v1.1.10",
    [string]$VenvPath = ".venv-winbuild",
    [string]$PipIndexUrl = "",
    [switch]$SkipSmokeTest,
    [switch]$SkipIconGen
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $RepoRoot
try {
    $ResolvedVenv = if ([System.IO.Path]::IsPathRooted($VenvPath)) { $VenvPath } else { Join-Path $RepoRoot $VenvPath }
    $VenvPython = Join-Path $ResolvedVenv "Scripts\python.exe"
    $ExeName = "CloudCheck-$TagName-win64"
    $DistDir = Join-Path $RepoRoot "dist"
    $ExePath = Join-Path $DistDir "$ExeName.exe"

    Write-Host "== [1/5] Preparing isolated Python 3.12 build env: $ResolvedVenv =="
    $UvCmd = Get-Command uv -ErrorAction SilentlyContinue
    if (-not (Test-Path $VenvPython)) {
        if ($UvCmd) {
            & $UvCmd.Source venv --python 3.12 $ResolvedVenv
            if ($LASTEXITCODE -ne 0) { throw "uv venv failed ($LASTEXITCODE)" }
        } else {
            $PyCmd = Get-Command python -ErrorAction SilentlyContinue
            if (-not $PyCmd) { throw "Neither uv nor python found in PATH" }
            & $PyCmd.Source -m venv $ResolvedVenv
            if ($LASTEXITCODE -ne 0) { throw "python -m venv failed ($LASTEXITCODE)" }
        }
    }

    Write-Host "== [2/5] Installing Windows desktop build dependencies =="
    if ($UvCmd) {
        if ($PipIndexUrl) {
            & $UvCmd.Source pip install --python $VenvPython --index-url $PipIndexUrl -r requirements-windows-desktop.txt
        } else {
            & $UvCmd.Source pip install --python $VenvPython -r requirements-windows-desktop.txt
        }
        if ($LASTEXITCODE -ne 0) { throw "uv pip install failed ($LASTEXITCODE)" }
    } else {
        if ($PipIndexUrl) {
            & $VenvPython -m pip install -i $PipIndexUrl -r requirements-windows-desktop.txt
        } else {
            & $VenvPython -m pip install -r requirements-windows-desktop.txt
        }
        if ($LASTEXITCODE -ne 0) { throw "pip install failed ($LASTEXITCODE)" }
    }

    if (-not $SkipIconGen) {
        Write-Host "== [3/5] Generating CloudCheck ICO & tray PNG =="
        & $VenvPython scripts/windows/generate_icon.py
        if ($LASTEXITCODE -ne 0) { throw "generate_icon.py failed ($LASTEXITCODE)" }
    } else {
        Write-Host "== [3/5] Skipping icon generation =="
    }

    Write-Host "== [4/5] Running PyInstaller (--onefile --noconsole) =="
    $PyInstallerArgs = @(
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--noconsole",
        "--name", $ExeName,
        "--icon", "deploy/windows/cloudcheck.ico",
        "--add-data", "server/static;server/static",
        "--add-data", "deploy/windows/cloudcheck_tray.png;deploy/windows",
        "--add-data", "deploy/windows/cloudcheck.ico;deploy/windows",
        "--collect-submodules", "cryptography",
        "--collect-all", "webview",
        "--collect-all", "pythonnet",
        "--collect-all", "clr_loader",
        "--hidden-import", "clr",
        "--hidden-import", "uvicorn.logging",
        "--hidden-import", "uvicorn.loops.auto",
        "--hidden-import", "uvicorn.loops.asyncio",
        "--hidden-import", "uvicorn.protocols.http.auto",
        "--hidden-import", "uvicorn.protocols.http.h11_impl",
        "--hidden-import", "uvicorn.lifespan.on",
        "--hidden-import", "pystray._win32",
        "--hidden-import", "src.lynkco.vehicle",
        "--hidden-import", "src.lynkco.gric_seal",
        "--hidden-import", "server.services.gric_extract",
        "server/desktop_win.py"
    )
    & $VenvPython @PyInstallerArgs
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed ($LASTEXITCODE)" }
    if (-not (Test-Path $ExePath)) { throw "Expected exe not found: $ExePath" }

    $FileInfo = Get-Item $ExePath
    $Sha256 = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $SumFile = Join-Path $DistDir "SHA256SUMS.txt"
    [System.IO.File]::WriteAllText($SumFile, "$Sha256  $($FileInfo.Name)`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "Built: $ExePath ($($FileInfo.Length) bytes)"
    Write-Host "SHA256: $Sha256"

    if (-not $SkipSmokeTest) {
        Write-Host "== [5/5] Running real .exe smoke test =="
        $VerProc = Start-Process -FilePath $ExePath -ArgumentList @("--version") -Wait -PassThru
        if ($VerProc.ExitCode -ne 0) { throw "--version failed ($($VerProc.ExitCode))" }
        Write-Host "Version check exit code: $($VerProc.ExitCode)"

        $RtProc = Start-Process -FilePath $ExePath -ArgumentList @("--check-runtime") -Wait -PassThru
        if ($RtProc.ExitCode -ne 0) { throw "--check-runtime failed ($($RtProc.ExitCode))" }
        Write-Host "Runtime check OK (exit 0)"

        $TempData = Join-Path ([System.IO.Path]::GetTempPath()) ("cloudcheck_smoke_" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $TempData -Force | Out-Null
        $SmokePort = 18199
        $Proc = $null
        try {
            $Proc = Start-Process -FilePath $ExePath -ArgumentList @("--headless", "--no-browser", "--data-dir", $TempData, "--port", "$SmokePort") -PassThru
            $HealthUrl = "http://127.0.0.1:$SmokePort/api/health"
            $Healthy = $false
            for ($i = 0; $i -lt 40; $i++) {
                if ($Proc.HasExited) {
                    throw "Smoke test exe exited prematurely with code $($Proc.ExitCode)"
                }
                try {
                    $Resp = Invoke-RestMethod -Uri $HealthUrl -TimeoutSec 2
                    if ($Resp.ok -and $Resp.db_ok -and $Resp.scheduler_running) {
                        $Healthy = $true
                        Write-Host ("Health OK: " + ($Resp | ConvertTo-Json -Compress))
                        break
                    }
                } catch {
                    Start-Sleep -Milliseconds 500
                }
            }
            if (-not $Healthy) {
                throw "Smoke test timed out waiting for $HealthUrl"
            }

            $Base = "http://127.0.0.1:$SmokePort"
            & $VenvPython -c @"
import urllib.request, urllib.error, sys
base = '$Base'
def get(path):
    try:
        r = urllib.request.urlopen(base + path, timeout=5)
        return r.status, r.headers.get('Content-Type', ''), r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get('Content-Type', ''), e.read().decode('utf-8', 'replace')
st, ct, body = get('/')
assert st == 200 and '轻云签' in body, f'/ check failed: {st}'
st, ct, body = get('/admin')
assert st == 200 and '轻云签' in body, f'/admin check failed: {st}'
st, ct, body = get('/static/favicon.svg')
assert st == 200 and 'svg' in ct.lower(), f'favicon check failed: {st} {ct}'
st, ct, body = get('/pricing')
assert st == 404, f'/pricing expected 404, got {st}'
print('SMOKE_HTTP_OK')
"@
            if ($LASTEXITCODE -ne 0) { throw "HTTP smoke assertions failed ($LASTEXITCODE)" }
            $EnvFilePath = Join-Path $TempData ".env.server"
            if (-not (Test-Path $EnvFilePath)) {
                throw "Smoke test expected auto-generated .env.server in $TempData"
            }
            $EnvRaw = Get-Content -Path $EnvFilePath -Raw -Encoding utf8
            if ($EnvRaw -notmatch "DESKTOP_START_SILENT=" -or $EnvRaw -notmatch "DESKTOP_MINIMIZE_TO_TRAY=") {
                throw "Auto-generated .env.server missing DESKTOP_START_SILENT or DESKTOP_MINIMIZE_TO_TRAY"
            }
            Write-Host "Smoke test PASSED!"
        } finally {
            if ($Proc -and -not $Proc.HasExited) {
                Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 400
            }
            Remove-Item -Path $TempData -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Host "== [5/5] Skipping smoke test =="
    }
} finally {
    Pop-Location
}
