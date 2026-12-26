#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:ProgramFiles 'GlassGuard\GlassGuard.App.exe'
if (-not (Test-Path -LiteralPath $app -PathType Leaf)) {
    throw 'Install GlassGuard for all users in the default Program Files folder first.'
}
$proc = Start-Process -FilePath $app -ArgumentList '--install-service','--silent' -WindowStyle Hidden -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw 'Service installation failed. Check the GlassGuard log.' }
Get-Service -Name 'GlassGuardService' | Format-Table -AutoSize
