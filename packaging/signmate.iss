; Inno Setup: iscc /DVersion=0.1.0 /DArch=x64 /DExe=..\path\signmate.exe packaging\signmate.iss
; Yönetici hakkı istemez; yalnızca geçerli kullanıcıya kurar.
[Setup]
AppId={{6E0B7C1B-5B8E-4B0E-9E5C-5A1F0C7D3A21}
AppName=SignMate
AppVersion={#Version}
DefaultDirName={autopf}\SignMate
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=SignMate-{#Version}-windows-{#Arch}-setup
UninstallDisplayIcon={app}\signmate.exe
CloseApplications=force
WizardStyle=modern
#if Arch == "x64"
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#endif

[Languages]
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
tr.Autostart=Oturum açınca SignMate'i başlat
en.Autostart=Start SignMate when I sign in

[Tasks]
Name: "autostart"; Description: "{cm:Autostart}"

[Files]
Source: "{#Exe}"; DestDir: "{app}"; DestName: "signmate.exe"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"

[Icons]
Name: "{autoprograms}\SignMate"; Filename: "{app}\signmate.exe"

[Registry]
; Uygulamadaki "Başlangıç" ayarıyla aynı kayıt
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SignMate"; ValueData: """{app}\signmate.exe"""; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\signmate.exe"; Flags: nowait postinstall skipifsilent; Description: "{cm:LaunchProgram,SignMate}"
