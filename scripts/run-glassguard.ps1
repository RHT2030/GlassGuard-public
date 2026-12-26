$repoRoot = Split-Path -Parent $PSScriptRoot
$candidates = @(
  (Join-Path $repoRoot "src\GlassGuard.App\bin\Release\net10.0-windows\GlassGuard.App.exe"),
  (Join-Path $repoRoot "dist\Package\GlassGuard.App.exe"),
  (Join-Path $env:ProgramFiles "GlassGuard\GlassGuard.App.exe")
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) {
  Write-Error "GlassGuard.App.exe not found. Run 'dotnet build GlassGuard.sln -c Release' or '.\scripts\build-installer.ps1' first."
  exit 1
}
Start-Process -FilePath $exe
