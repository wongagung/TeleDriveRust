$ErrorActionPreference = "Stop"
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"

Write-Host "==> Building release binary (winfsp-native)..." -ForegroundColor Cyan
cargo build --release -p tele2drive-app --features winfsp-native
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$isccCandidates = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    Write-Error "Inno Setup 6 (ISCC.exe) not found. Install via: winget install JRSoftware.InnoSetup"
    exit 1
}

Write-Host "==> Compiling Windows Installer with Inno Setup..." -ForegroundColor Cyan
& $iscc "installer\Tele2Drive-rs.iss"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Done! Installer output:" -ForegroundColor Green
Get-ChildItem "dist\*.exe" | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}}, FullName
