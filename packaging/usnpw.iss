; Windows installer. Built by package.py, which passes Version, System, Files and Output.
; It installs for the current user only, so it needs no administrator rights.

[Setup]
AppId=csysp.usnpw
AppName=USnPw
AppVersion={#Version}
AppPublisher=csysp
AppPublisherURL=https://github.com/csysp/usnpw
; The Python version's installer used this folder too, so its command is replaced, not duplicated.
DefaultDirName={localappdata}\usnpw
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
#if System == "windows-arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
MinVersion=10.0
ChangesEnvironment=yes
LicenseFile={#Files}\LICENSE.txt
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\bin\usnpw-app.exe
OutputDir={#Output}
OutputBaseFilename=usnpw-{#System}-setup
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: path; Description: "Add the usnpw command to PATH"
Name: desktopicon; Description: "Add an icon to the desktop"; Flags: unchecked

[InstallDelete]
; The Python version's checksum would no longer match.
Type: files; Name: "{app}\bin\usnpw.exe.sha256"

[Files]
Source: "{#Files}\*.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "{#Files}\*"; Excludes: "*.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\USnPw"; Filename: "{app}\bin\usnpw-app.exe"
Name: "{userdesktop}\USnPw"; Filename: "{app}\bin\usnpw-app.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\bin\usnpw-app.exe"; Description: "Open USnPw"; Flags: nowait postinstall skipifsilent

[Code]
const
  Key = 'Environment';

function Without(Path, Folder: String): String;
var
  Entry: String;
  Split: Integer;
begin
  Result := '';
  while Path <> '' do begin
    Split := Pos(';', Path);
    if Split = 0 then Split := Length(Path) + 1;
    Entry := Copy(Path, 1, Split - 1);
    Delete(Path, 1, Split);
    if (Entry <> '') and (CompareText(RemoveBackslash(Entry), Folder) <> 0) then begin
      if Result <> '' then Result := Result + ';';
      Result := Result + Entry;
    end;
  end;
end;

procedure SetPath(Add: Boolean);
var
  Path, Folder, Changed: String;
begin
  Folder := ExpandConstant('{app}\bin');
  if not RegQueryStringValue(HKCU, Key, 'Path', Path) then begin
    // Stop rather than overwrite an entry that exists but cannot be read.
    if RegValueExists(HKCU, Key, 'Path') then exit;
    Path := '';
  end;
  Changed := Without(Path, Folder);
  if Add then begin
    if Changed <> '' then Changed := ';' + Changed;
    Changed := Folder + Changed;
  end;
  if Changed <> Path then RegWriteExpandStringValue(HKCU, Key, 'Path', Changed);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('path') then SetPath(True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then SetPath(False);
end;
