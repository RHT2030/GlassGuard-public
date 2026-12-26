#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$existing = Get-Service -Name "GlassGuardService" -ErrorAction SilentlyContinue
if ($existing) {
  Stop-Service -Name "GlassGuardService" -Force -ErrorAction SilentlyContinue
  sc.exe delete "GlassGuardService" | Out-Null
  Write-Output "Removed GlassGuardService."
}
Get-NetFirewallRule -Group "GlassGuard Firewall" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Write-Output "Cleaned up GlassGuard Firewall rules."
