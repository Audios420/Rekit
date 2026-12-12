; Inno Setup 6 script for rekit on Windows (x64).
;
; Build it with installer\build.ps1, which compiles rekit first and passes the
; version from Cargo.toml. By hand:
;   cargo build --release --features disasm
;   iscc /DAppVersion=0.5.0 installer\rekit.iss
; The installer lands in installer\output\.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#define AppName "rekit"
#define RepoDir ".."

; The desktop window (desktop/, Tauri) is included when it has been built.
#define DesktopExe RepoDir + "\desktop\target\release\rekit-desktop.exe"
#if FileExists(AddBackslash(SourcePath) + DesktopExe)
  #define HaveDesktop
#endif
; The built-in decompiler (engine/): Ghidra's C++ decompiler, no Java needed.
#define EngineExe RepoDir + "\engine\target\release\rekit-decomp.exe"
#if FileExists(AddBackslash(SourcePath) + EngineExe)
  #define HaveEngine
#endif

[Setup]
; Never change AppId: Windows uses it to recognize upgrades of the same program.
AppId={{8C1E4F2A-5B7D-4E3A-9F21-6D0B7A3C9E14}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=rekit
VersionInfoVersion={#AppVersion}
VersionInfoDescription=rekit reverse engineering toolkit installer
DefaultDirName={autopf}\rekit
DefaultGroupName=rekit
DisableProgramGroupPage=yes
LicenseFile={#RepoDir}\LICENSE
OutputDir=output
OutputBaseFilename=rekit-{#AppVersion}-setup-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Installs for the current user without admin rights by default; the first
; page offers "install for all users" (needs admin).
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
SetupIconFile={#RepoDir}\desktop\icons\icon.ico
#ifdef HaveDesktop
UninstallDisplayIcon={app}\rekit-desktop.exe
#else
UninstallDisplayIcon={app}\rekit.exe
#endif
UninstallDisplayName={#AppName} {#AppVersion}

[Tasks]
#ifdef HaveDesktop
Name: "desktopicon"; Description: "Put a rekit shortcut on the desktop"; Flags: unchecked
#endif
Name: "addtopath"; Description: "Add rekit to PATH, so you can type ""rekit"" in any terminal (recommended)"

[Files]
Source: "{#RepoDir}\target\release\rekit.exe"; DestDir: "{app}"; Flags: ignoreversion
#ifdef HaveDesktop
Source: "{#DesktopExe}"; DestDir: "{app}"; Flags: ignoreversion
#endif
#ifdef HaveEngine
Source: "{#EngineExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoDir}\engine\specs\Ghidra\Processors\x86\data\languages\*"; DestDir: "{app}\specs\Ghidra\Processors\x86\data\languages"; Flags: ignoreversion
Source: "{#RepoDir}\engine\ghidra\LICENSE"; DestDir: "{app}\licenses"; DestName: "Ghidra-LICENSE.txt"; Flags: ignoreversion
Source: "{#RepoDir}\engine\ghidra\NOTICE"; DestDir: "{app}\licenses"; DestName: "Ghidra-NOTICE.txt"; Flags: ignoreversion
Source: "{#RepoDir}\THIRD-PARTY-NOTICES.md"; DestDir: "{app}\licenses"; Flags: ignoreversion
#endif
Source: "{#RepoDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoDir}\ROADMAP.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "GETTING-STARTED.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme

[Dirs]
; rekit looks here for helper tools: jadx (unzipped), apktool.jar, Vineflower, pycdc.
Name: "{app}\tools"

[Icons]
#ifdef HaveDesktop
Name: "{group}\rekit"; Filename: "{app}\rekit-desktop.exe"; WorkingDir: "{userdocs}"; Comment: "rekit: open a program and take it apart"
Name: "{autodesktop}\rekit"; Filename: "{app}\rekit-desktop.exe"; WorkingDir: "{userdocs}"; Tasks: desktopicon
#endif
; A terminal with rekit ready to use, starting in Documents.
Name: "{group}\rekit command prompt"; Filename: "{cmd}"; Parameters: "/k ""set ""PATH={app};%PATH%"" && rekit version && echo. && echo Type: rekit help"""; WorkingDir: "{userdocs}"; Comment: "Open a terminal with rekit ready"
Name: "{group}\rekit Automatic (web page)"; Filename: "{app}\rekit.exe"; Parameters: "serve --open"; WorkingDir: "{userdocs}"; Comment: "Opens the Automatic analysis page on http://localhost:8080. Close the window to stop it."
Name: "{group}\Getting started"; Filename: "{app}\GETTING-STARTED.txt"
Name: "{group}\rekit README"; Filename: "{app}\README.md"
Name: "{group}\Uninstall rekit"; Filename: "{uninstallexe}"

[Registry]
; PATH entry: per-user install -> the user's PATH; all-users install -> the system PATH.
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsUserPath(ExpandConstant('{app}'))
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsMachinePath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\rekit.exe"; Parameters: "version"; Flags: runhidden; StatusMsg: "Checking rekit runs..."
#ifdef HaveDesktop
Filename: "{app}\rekit-desktop.exe"; Description: "Open rekit now"; Flags: nowait postinstall skipifsilent
#endif

[Code]
const
  MachineEnv = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  UserEnv = 'Environment';

{ True if Dir is not already one of the ;-separated entries of Path. }
function PathLacks(Path, Dir: String): Boolean;
begin
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

function NeedsUserPath(Dir: String): Boolean;
var
  Path: String;
begin
  Result := False;
  if IsAdminInstallMode then
    Exit;
  if not RegQueryStringValue(HKEY_CURRENT_USER, UserEnv, 'Path', Path) then
    Path := '';
  Result := PathLacks(Path, Dir);
end;

function NeedsMachinePath(Dir: String): Boolean;
var
  Path: String;
begin
  Result := False;
  if not IsAdminInstallMode then
    Exit;
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, MachineEnv, 'Path', Path) then
    Path := '';
  Result := PathLacks(Path, Dir);
end;

{ Remove every occurrence of Dir from a PATH value, keeping the other entries as they were. }
procedure RemoveFromPath(RootKey: Integer; SubKey, Dir: String);
var
  Path, Padded: String;
begin
  if not RegQueryStringValue(RootKey, SubKey, 'Path', Path) then
    Exit;
  Padded := ';' + Path + ';';
  if StringChangeEx(Padded, ';' + Dir + ';', ';', True) = 0 then
    Exit;
  { trim the padding we added }
  while (Length(Padded) > 0) and (Padded[1] = ';') do
    Delete(Padded, 1, 1);
  while (Length(Padded) > 0) and (Padded[Length(Padded)] = ';') do
    Delete(Padded, Length(Padded), 1);
  RegWriteExpandStringValue(RootKey, SubKey, 'Path', Padded);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Dir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    Dir := ExpandConstant('{app}');
    RemoveFromPath(HKEY_CURRENT_USER, UserEnv, Dir);
    if IsAdminInstallMode then
      RemoveFromPath(HKEY_LOCAL_MACHINE, MachineEnv, Dir);
  end;
end;
