; The one-file installer. Built by tools/build_installer.py, which prepares the
; folder "Stage" (the program, its own Python, the licences) and passes:
;   /DVersion=1.2.3  /DStage=<folder>  /DOut=<folder>
;
; It copies files to Program Files and then lets the copied Python do the rest
; (ztmon/install.py). It starts no PowerShell and nothing from a temporary folder.

#ifndef Version
  #error Build this with tools/build_installer.py
#endif

[Setup]
AppId={{B0B6E0B3-3C0F-4E0B-9C55-6F1C5B7E2D41}
AppName=FirewallMate
AppVersion={#Version}
AppVerName=FirewallMate {#Version}
AppPublisher=Akanda Wahid-Ul-Ashraf
AppPublisherURL=https://github.com/AkandaAshraf/FirewallMate
AppSupportURL=https://github.com/AkandaAshraf/FirewallMate/issues
VersionInfoVersion={#Version}
DefaultDirName={commonpf64}\FirewallMate
; Always this folder: only administrators can write there
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DefaultGroupName=FirewallMate
PrivilegesRequired=admin
SetupArchitecture=x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
CloseApplications=no
RestartApplications=no
; Half an update would be a program that no longer starts
AllowCancelDuringInstall=no
LicenseFile={#Stage}\LICENSE
SetupIconFile={#Stage}\static\sentinel.ico
UninstallDisplayIcon={app}\static\sentinel.ico
UninstallDisplayName=FirewallMate
WizardStyle=modern
OutputDir={#Out}
OutputBaseFilename=FirewallMate-Setup-{#Version}
Compression=lzma2/max
SolidCompression=yes

[Tasks]
Name: advisor; Description: "Also start the optional AI helper at sign-in (it asks no AI until you choose one on the dashboard)"; Flags: unchecked

[InstallDelete]
; Nothing of an earlier version may stay behind: Python would load it
Type: filesandordirs; Name: "{app}\python"
Type: filesandordirs; Name: "{app}\ztmon"
Type: filesandordirs; Name: "{app}\static"
Type: filesandordirs; Name: "{app}\templates"
Type: filesandordirs; Name: "{app}\licenses"

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion notimestamp
Source: "notice.txt"; Flags: dontcopy notimestamp

[Icons]
Name: "{commondesktop}\FirewallMate"; Filename: "{app}\python\pythonw.exe"; Parameters: "-E -s -m ztmon.open sentinel"; WorkingDir: "{app}"; IconFilename: "{app}\static\sentinel.ico"; Comment: "Who is reaching into this PC, and what this PC connects to"
Name: "{commondesktop}\Active Sessions"; Filename: "{app}\python\pythonw.exe"; Parameters: "-E -s -m ztmon.open sessions"; WorkingDir: "{app}"; IconFilename: "{app}\static\sessions.ico"; Comment: "Every sign-in, share and network session on this PC"
Name: "{group}\FirewallMate"; Filename: "{app}\python\pythonw.exe"; Parameters: "-E -s -m ztmon.open sentinel"; WorkingDir: "{app}"; IconFilename: "{app}\static\sentinel.ico"
Name: "{group}\Active Sessions"; Filename: "{app}\python\pythonw.exe"; Parameters: "-E -s -m ztmon.open sessions"; WorkingDir: "{app}"; IconFilename: "{app}\static\sessions.ico"
Name: "{group}\Licences"; Filename: "{app}\licenses"

[Registry]
; The name and picture Windows shows on the notifications
Root: HKLM64; Subkey: "SOFTWARE\Classes\AppUserModelId\FirewallMate"; ValueType: string; ValueName: "DisplayName"; ValueData: "FirewallMate"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "SOFTWARE\Classes\AppUserModelId\FirewallMate"; ValueType: string; ValueName: "IconUri"; ValueData: "{app}\static\sentinel.ico"

[Run]
Filename: "{app}\python\pythonw.exe"; Parameters: "-E -s -m ztmon.open sentinel"; WorkingDir: "{app}"; Description: "Open FirewallMate"; Flags: postinstall nowait skipifsilent runasoriginaluser; Check: OpensHere

[UninstallDelete]
; what Python wrote beside the program, and what an install from the zip left
Type: filesandordirs; Name: "{app}"

[Code]
var
  Failed: Boolean;
  Output, Stays, Moved: String;

function OpensHere: Boolean;
begin
  Result := not Failed and (Stays = '') and (Moved = '');
end;

function SetEnvironmentVariable(Name: String; Nothing: NativeInt): BOOL;
external 'SetEnvironmentVariableW@kernel32.dll stdcall';

function Steps(const What: String): Boolean;
var
  Code, I: Integer;
  Lines: TExecOutput;
begin
  Output := '';
  // The Python started here needs nothing from the account's environment.
  SetEnvironmentVariable('__PYVENV_LAUNCHER__', 0);
  Result := ExecAndCaptureOutput(ExpandConstant('{app}\python\python.exe'), '-E -s -m ztmon.install ' + What,
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code, Lines);
  for I := 0 to GetArrayLength(Lines.StdOut) - 1 do begin
    Log(Lines.StdOut[I]);
    Output := Output + Lines.StdOut[I] + #13#10;
    // ztmon/install.py: this was an update from the desktop of another account
    if Pos('FirewallMate stays with ', Lines.StdOut[I]) = 1 then
      Stays := Lines.StdOut[I];
    // and this: what is on the dashboard now is not what was there before
    if Pos('An earlier state folder was set aside: ', Lines.StdOut[I]) = 1 then
      Moved := Lines.StdOut[I];
  end;
  for I := 0 to GetArrayLength(Lines.StdErr) - 1 do
    Log(Lines.StdErr[I]);
  Result := Result and (Code = 0);
end;

procedure InitializeWizard;
var
  Notice: AnsiString;
begin
  ExtractTemporaryFile('notice.txt');
  LoadStringFromFile(ExpandConstant('{tmp}\notice.txt'), Notice);
  // comes before the licence page
  CreateOutputMsgMemoPage(wpWelcome, 'Not a finished product', 'Please read this before you go on.',
    'You use FirewallMate at your own risk.', Notice);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{commonpf64}\FirewallMate')) <> 0 then
    Result := 'FirewallMate can only be installed in ' + ExpandConstant('{commonpf64}\FirewallMate') + '.'
  // A Python that cannot even start is what a cut-off update left: this run
  // repairs it. Only a copy that says it is still running is a reason to stop.
  else if FileExists(ExpandConstant('{app}\python\python.exe')) and not Steps('--stop') and (Pos('stopped: ', Output) > 0) then
    Result := 'The running copy of FirewallMate could not be stopped. Restart the PC and try again.' + #13#10 + Output;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  What: String;
begin
  if CurStep = ssPostInstall then begin
    WizardForm.StatusLabel.Caption := 'Registering and starting FirewallMate...';
    What := '--install';
    if WizardIsTaskSelected('advisor') then What := What + ' --advisor';
    Failed := not Steps(What);
    if Failed then
      SuppressibleMsgBox('FirewallMate was copied but could not be set up:' + #13#10#13#10 + Output + #13#10 +
        'Fix the problem and run this installer again.', mbCriticalError, MB_OK, IDOK);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID <> wpFinished then Exit;
  if Failed then
    WizardForm.FinishedLabel.Caption := 'FirewallMate could not be set up, and may not be running. Fix the problem that was shown and run this installer again.'
  else if (Stays <> '') or (Moved <> '') then begin
    if Moved <> '' then
      WizardForm.FinishedLabel.Caption := Moved + #13#10#13#10 + WizardForm.FinishedLabel.Caption;
    if Stays <> '' then
      WizardForm.FinishedLabel.Caption := Stays + #13#10#13#10 + WizardForm.FinishedLabel.Caption;
    WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if Failed then Result := 1;
end;

function PurgeAsked: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/PURGE') = 0 then Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  What: String;
begin
  if CurUninstallStep <> usUninstall then Exit;
  What := '--uninstall';
  if PurgeAsked then
    What := What + ' --purge'
  else if not UninstallSilent and (MsgBox('Also delete the alert history, the trusted list, the settings of the dashboards and the blocks you added?' + #13#10#13#10 +
      'This cannot be undone. If you choose No they are kept for a later install, and the blocks go on working in Windows Firewall without FirewallMate.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then
    What := What + ' --purge';
  if not Steps(What) then begin
    SuppressibleMsgBox('FirewallMate could not be removed:' + #13#10#13#10 + Output, mbCriticalError, MB_OK, IDOK);
    Abort;
  end;
  if (Output <> '') and not UninstallSilent then
    MsgBox('What stays on this PC:' + #13#10#13#10 + Output, mbInformation, MB_OK);
end;
