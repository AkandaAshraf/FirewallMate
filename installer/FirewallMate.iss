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
; Not what was ticked in an earlier installer: the helper may have been removed since. See HelperThere
UsePreviousTasks=no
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
; what an update left that was cut off: a part of the new version, and its uninstaller, which Inno Setup keeps
; under such a name until all the rest is done
Type: filesandordirs; Name: "{app}\new"
Type: files; Name: "{app}\is-*.tmp"

[Files]
; Beside the version that is there, which stays whole until all of the new one is on the disk: an update that is
; cut off, or finds no more room, leaves a program that still starts. PutInPlace then changes the one for the other.
Source: "{#Stage}\*"; DestDir: "{app}\new"; Flags: recursesubdirs createallsubdirs ignoreversion notimestamp
; the last one, a second time: only to know that all are there
Source: "{#Stage}\LICENSE"; DestDir: "{app}\new"; Flags: ignoreversion notimestamp; AfterInstall: PutInPlace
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
  Failed, Stopped, Placed, Whole, HelperShown: Boolean;
  Output, Stays, Moved, VersionBefore: String;

const
  // where Windows keeps the list of installed apps; the name is the AppId above
  Listed = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B0B6E0B3-3C0F-4E0B-9C55-6F1C5B7E2D41}_is1';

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

function MoveSoon(const From, Dest: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  // Windows moves no folder while a scanner has a file in it open
  for I := 1 to 40 do begin
    Result := RenameFile(From, Dest);
    if Result then Exit;
    Sleep(250);
  end;
end;

// Each part of the new version takes the place of the old one, which goes to {app}\old as a whole: nothing of it
// may stay behind, Python would load it. If one cannot be moved, all are put back as they were. Whole says whether
// that went well.
procedure PutInPlace;
var
  App: String;
  Found: TFindRec;
  Parts: TStringList;
  I, Done: Integer;
begin
  App := ExpandConstant('{app}\');
  Parts := TStringList.Create;
  try
    if FindFirst(App + 'new\*', Found) then
      try
        repeat
          if (Found.Name <> '.') and (Found.Name <> '..') then Parts.Add(Found.Name);
        until not FindNext(Found);
      finally
        FindClose(Found);
      end;
    DelTree(App + 'old', True, True, True);
    Placed := (Parts.Count > 0) and ForceDirectories(App + 'old');
    Done := 0;
    while Placed and (Done < Parts.Count) do begin
      if FileOrDirExists(App + Parts[Done]) then
        Placed := MoveSoon(App + Parts[Done], App + 'old\' + Parts[Done]);
      if Placed then
        Placed := MoveSoon(App + 'new\' + Parts[Done], App + Parts[Done]);
      Done := Done + 1;
    end;
    Whole := True;
    if not Placed then
      for I := Done - 1 downto 0 do begin
        // the last one may have gone only half of the way, or not at all
        if not FileOrDirExists(App + 'new\' + Parts[I]) then
          Whole := MoveSoon(App + Parts[I], App + 'new\' + Parts[I]) and Whole;
        // where the old one never left its place, one in {app}\old is from an update long ago
        if FileOrDirExists(App + 'old\' + Parts[I]) and not FileOrDirExists(App + Parts[I]) then
          Whole := MoveSoon(App + 'old\' + Parts[I], App + Parts[I]) and Whole;
      end;
  finally
    Parts.Free;
  end;
  if Placed then begin
    DelTree(App + 'old', True, True, True);
    // empty now, each part of it was moved
    RemoveDir(App + 'new');
  end else begin
    DelTree(App + 'new', True, True, True);
    // only if it is empty: what could not be put back is not deleted
    RemoveDir(App + 'old');
  end;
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

// The task of the AI helper, from this program or from the one with the old name. Windows keeps a file for each task
function HelperThere: Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Tasks\FirewallMate Advisor')) or
    FileExists(ExpandConstant('{sys}\Tasks\ZeroTier Sentinel Advisor'));
end;

// It was stopped for an update that then did not come about: the version that is there goes on watching. That is the
// one before, or the new one if what failed came after its files were in their place, a shortcut for example.
procedure StartAgain;
var
  Code: Integer;
begin
  if Stopped then begin
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/Run /TN "\FirewallMate"', '', SW_HIDE, ewWaitUntilTerminated, Code);
    // and the AI helper, which was stopped too; where nobody wanted it there is no such task
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/Run /TN "\FirewallMate Advisor"', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
  Stopped := False;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  VersionBefore := '';
  RegQueryStringValue(HKLM64, Listed, 'DisplayVersion', VersionBefore);
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{commonpf64}\FirewallMate')) <> 0 then
    Result := 'FirewallMate can only be installed in ' + ExpandConstant('{commonpf64}\FirewallMate') + '.'
  // A Python that cannot even start is what a cut-off update left: this run
  // repairs it. Only a copy that says it is still running is a reason to stop.
  else if FileExists(ExpandConstant('{app}\python\python.exe')) then begin
    Stopped := True;
    if not Steps('--stop') and (Pos('stopped: ', Output) > 0) then begin
      Result := 'The running copy of FirewallMate could not be stopped. Restart the PC and try again.' + #13#10 + Output;
      // a part of it may have been stopped
      StartAgain;
    end;
  end;
end;

procedure DeinitializeSetup;
begin
  // the copying itself went wrong, on a full disk for example, or what Setup does after it
  StartAgain;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  What, Problem: String;
begin
  if CurStep = ssPostInstall then begin
    Problem := 'FirewallMate was copied but could not be set up:';
    WizardForm.StatusLabel.Caption := 'Registering and starting FirewallMate...';
    What := '--install';
    if WizardIsTaskSelected('advisor') then What := What + ' --advisor'
    // only where the owner saw the tick and took it away: else the helper stays as it is, in a silent update too
    else if HelperShown then What := What + ' --no-advisor';
    if Placed then begin
      // from here on ztmon/install.py itself starts again what was stopped
      Stopped := False;
      Failed := not Steps(What);
    end else begin
      Failed := True;
      Problem := 'FirewallMate was not installed:';
      Output := 'Another program has one of its files open, so the new version could not be put in its place. ';
      if not Whole then
        Output := Output + 'Not every file of the version before could be put back, so it may not start. '
      else if Stopped then
        Output := Output + 'The version before is still there, and is started again. ';
      Output := Output + 'Restart the PC first.' + #13#10;
      // now, and not when somebody closes the last page
      StartAgain;
      // Windows was told of the new version already
      if VersionBefore <> '' then
        RegWriteStringValue(HKLM64, Listed, 'DisplayVersion', VersionBefore);
    end;
    if Failed then
      SuppressibleMsgBox(Problem + #13#10#13#10 + Output + #13#10 +
        'Fix the problem and run this installer again.', mbCriticalError, MB_OK, IDOK);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  // The box shows what is so. Inno Setup knows only what was ticked in an installer, not what came with the zip.
  // Once: whoever takes the tick away and comes back to this page finds it as they left it
  if (CurPageID = wpSelectTasks) and not WizardSilent and not HelperShown then
    if HelperThere then begin
      WizardSelectTasks('advisor');
      HelperShown := True;
    end;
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
    if Output = '' then
      Output := 'Its own Python gave no answer. Run the FirewallMate installer first, which repairs it.' + #13#10;
    // its tasks may be gone already, and then nothing starts it again
    SuppressibleMsgBox('FirewallMate could not be removed:' + #13#10#13#10 + Output + #13#10 +
      'FirewallMate may not be watching this PC now. Fix the problem and uninstall it again.', mbCriticalError, MB_OK, IDOK);
    Abort;
  end;
  if (Output <> '') and not UninstallSilent then
    MsgBox('What stays on this PC:' + #13#10#13#10 + Output, mbInformation, MB_OK);
end;
