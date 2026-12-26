; Inno Setup 6 Installer Script for GlassGuard

#define MyAppName "GlassGuard"
#ifndef MyAppVersion
#define MyAppVersion "1.1.1"
#endif
#ifndef PackageDir
#define PackageDir "..\dist\Package"
#endif
#define MyAppPublisher "Rahmat Rezaei"
#define MyAppExeName "GlassGuard.App.exe"
#define MyServiceExeName "GlassGuard.Service.exe"

[Setup]
AppId={{9A6E7D1B-4F3C-4B8E-9C12-7E4A6D2F8B10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableDirPage=auto
AllowNoIcons=yes
LicenseFile=..\LICENSE
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
UsedUserAreasWarning=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
AppMutex=Local\GlassGuard.SingleInstance
CloseApplications=yes
RestartApplications=no
SetupIconFile=..\src\GlassGuard.App\Assets\GlassGuard.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
OutputDir=..\dist\installer\{#MyAppVersion}
OutputBaseFilename=GlassGuard-Setup-{#MyAppVersion}-win-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start GlassGuard minimized when Windows starts"; GroupDescription: "Windows Integration:"
Name: "installservice"; Description: "Install background GlassGuardService (always-on Kernel ETW + Firewall protection)"; GroupDescription: "Windows Integration:"; Check: IsAdminInstallMode

[Files]
Source: "{#PackageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GlassGuard"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--uninstall-service --silent"; RunOnceId: "RemoveGlassGuardService"; Flags: runhidden waituntilterminated; Check: IsAdminInstallMode

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  if IsAdminInstallMode then
  begin
    if WizardIsTaskSelected('installservice') and
       (CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')), ExpandConstant('{commonpf64}\GlassGuard')) <> 0) then
    begin
      Result := 'Install in the default Program Files\GlassGuard folder to use the background service, or deselect the service task.';
      Exit;
    end;
    if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoProfile -NonInteractive -WindowStyle Hidden -Command "try { $svc = Get-Service -Name ''GlassGuardService'' -ErrorAction SilentlyContinue; if ($svc -and $svc.Status -ne ''Stopped'') { $svc.Stop(); $svc.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(20)) }; exit 0 } catch { exit 1 }"',
      ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      Result := 'Could not stop GlassGuardService safely. Close GlassGuard and retry setup.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if (CurStep = ssPostInstall) and IsAdminInstallMode and WizardIsTaskSelected('installservice') then
  begin
    if not Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--install-service --silent',
        ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      SuppressibleMsgBox('GlassGuard was installed, but the background service could not start. Check service status in Settings.', mbError, MB_OK, IDOK);
  end;
end;
