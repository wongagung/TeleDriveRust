#define MyAppName "GramDrive"
#define MyAppVersion "0.7.2"
#define MyAppPublisher "Rama Satria Wibawa"
#define MyAppURL "https://github.com/wongagung/TeleDriveRust"
#define MyAppExeName "GramDrive.exe"

[Setup]
AppId={{8D6B4F92-3E4A-4C7A-9B1F-5E2C8A1D9F04}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=GramDrive-Setup-{#MyAppVersion}
SetupIconFile=..\assets\icon.ico
WizardImageFile=..\assets\wizard-sidebar.bmp
WizardSmallImageFile=..\assets\wizard-header.bmp
WizardImageStretch=no
WizardStyle=modern
LicenseFile=..\LICENSE
InfoBeforeFile=INFO_BEFORE.txt
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup — Unlimited Encrypted Cloud Drive
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
AdditionalShortcuts=Shortcuts & Desktop:
SystemIntegration=Windows Integration:
CreateDesktopTask=Create a &Desktop shortcut
AutoStartTask=Launch GramDrive automatically when &Windows starts
ContextMenuTask=Add "Upload to GramDrive" to Windows Explorer &right-click menu

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopTask}"; GroupDescription: "{cm:AdditionalShortcuts}"
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:SystemIntegration}"; Flags: checkedonce
Name: "contextmenu"; Description: "{cm:ContextMenuTask}"; GroupDescription: "{cm:SystemIntegration}"; Flags: checkedonce

[Files]
Source: "..\target\release\tele2drive-app.exe"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "Unlimited Encrypted Cloud Drive powered by Telegram"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "Unlimited Encrypted Cloud Drive powered by Telegram"

[Registry]
; Clean up legacy Tele2Drive-rs registry entries on upgrade
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "Tele2Drive-rs"; Flags: deletevalue
Root: HKCU; Subkey: "Software\Classes\*\shell\Tele2DriveUpload"; Flags: deletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Tele2DriveUpload"; Flags: deletekey

; Windows Auto-Start (optional task)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GramDrive"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: autostart; Flags: uninsdeletevalue

; Windows Explorer right-click menu: "Upload to GramDrive" (files & folders)
Root: HKCU; Subkey: "Software\Classes\*\shell\GramDriveUpload"; ValueType: string; ValueName: ""; ValueData: "Upload to GramDrive"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\GramDriveUpload"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\GramDriveUpload\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --upload ""%1"""; Tasks: contextmenu

Root: HKCU; Subkey: "Software\Classes\Directory\shell\GramDriveUpload"; ValueType: string; ValueName: ""; ValueData: "Upload to GramDrive"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\GramDriveUpload"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\GramDriveUpload\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --upload ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
var
  PreflightPage: TWizardPage;
  WinFspStatusLabel: TNewStaticText;
  WinFspHintLabel: TNewStaticText;
  InstallWinFspCheck: TNewCheckBox;
  UpgradeInfoLabel: TNewStaticText;
  WinFspDetected: Boolean;

function IsWinFspInstalled(): Boolean;
begin
  Result :=
    FileExists(ExpandConstant('{commonpf32}\WinFsp\bin\winfsp-x64.dll')) or
    FileExists(ExpandConstant('{commonpf64}\WinFsp\bin\winfsp-x64.dll')) or
    RegKeyExists(HKLM, 'SOFTWARE\WinFsp') or
    RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\WinFsp');
end;

function HasLegacyUserData(): Boolean;
var
  LegacyDir: String;
begin
  LegacyDir := ExpandConstant('{localappdata}\Tele2Drive\tele2drive-rs\data');
  Result := FileExists(LegacyDir + '\config.json') or FileExists(LegacyDir + '\index.db');
end;

procedure InitializeWizard();
begin
  WinFspDetected := IsWinFspInstalled();

  PreflightPage := CreateCustomPage(
    wpSelectTasks,
    'System Readiness Check',
    'Checking Virtual Drive driver (WinFsp) and existing user data before installation.'
  );

  WinFspStatusLabel := TNewStaticText.Create(PreflightPage);
  WinFspStatusLabel.Parent := PreflightPage.Surface;
  WinFspStatusLabel.Left := 0;
  WinFspStatusLabel.Top := 8;
  WinFspStatusLabel.Width := PreflightPage.SurfaceWidth;
  WinFspStatusLabel.Font.Style := [fsBold];

  WinFspHintLabel := TNewStaticText.Create(PreflightPage);
  WinFspHintLabel.Parent := PreflightPage.Surface;
  WinFspHintLabel.Left := 0;
  WinFspHintLabel.Top := 30;
  WinFspHintLabel.Width := PreflightPage.SurfaceWidth;
  WinFspHintLabel.WordWrap := True;
  WinFspHintLabel.AutoSize := True;

  InstallWinFspCheck := TNewCheckBox.Create(PreflightPage);
  InstallWinFspCheck.Parent := PreflightPage.Surface;
  InstallWinFspCheck.Left := 0;
  InstallWinFspCheck.Top := 78;
  InstallWinFspCheck.Width := PreflightPage.SurfaceWidth;
  InstallWinFspCheck.Caption := 'Install WinFsp automatically via winget after setup (recommended)';

  if WinFspDetected then
  begin
    WinFspStatusLabel.Caption := '[OK] WinFsp Virtual Drive Runtime is already installed';
    WinFspStatusLabel.Font.Color := clGreen;
    WinFspHintLabel.Caption := 'GramDrive can immediately mount your Telegram cloud as a native Windows drive (T:).';
    InstallWinFspCheck.Checked := False;
    InstallWinFspCheck.Visible := False;
  end
  else
  begin
    WinFspStatusLabel.Caption := '[!] WinFsp Runtime not detected';
    WinFspStatusLabel.Font.Color := clMaroon;
    WinFspHintLabel.Caption := 'WinFsp is required to mount GramDrive as a Windows drive letter (T:). You can still use the in-app File Explorer without it, or install WinFsp automatically below.';
    InstallWinFspCheck.Checked := True;
    InstallWinFspCheck.Visible := True;
  end;

  UpgradeInfoLabel := TNewStaticText.Create(PreflightPage);
  UpgradeInfoLabel.Parent := PreflightPage.Surface;
  UpgradeInfoLabel.Left := 0;
  UpgradeInfoLabel.Top := 120;
  UpgradeInfoLabel.Width := PreflightPage.SurfaceWidth;
  UpgradeInfoLabel.WordWrap := True;
  UpgradeInfoLabel.AutoSize := True;
  if HasLegacyUserData() then
    UpgradeInfoLabel.Caption := '[OK] Existing Tele2Drive-rs data detected: your Telegram session, SQLite index, API Hash, and Master Key will be preserved automatically.'
  else
    UpgradeInfoLabel.Caption := '[OK] Fresh installation ready. Your settings and encrypted index will be stored locally in AppData\Local\GramDrive.';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Gracefully stop running GramDrive or legacy Tele2Drive-rs before replacing binaries
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM GramDrive.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM Tele2Drive-rs.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if (CurStep = ssPostInstall) and (not WinFspDetected) and InstallWinFspCheck.Checked then
  begin
    Exec(
      'winget.exe',
      'install --id WinFsp.WinFsp -e --accept-package-agreements --accept-source-agreements',
      '',
      SW_SHOWNORMAL,
      ewWaitUntilTerminated,
      ResultCode
    );
  end;
end;
