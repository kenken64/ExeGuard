#ifndef MyAppVersion
#define MyAppVersion "0.6.1"
#endif
[Setup]
AppId={{A7BBDA5B-BAC0-4CDA-8842-7D0B9B4476E8}
AppName=ExeGuard
AppVersion={#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.0
DefaultDirName={autopf}\ExeGuard
DefaultGroupName=ExeGuard
OutputDir=..\dist
OutputBaseFilename=ExeGuard-Setup
SetupIconFile=..\assets\ExeGuard.ico
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\ExeGuardGui.exe
[Files]
Source: "..\publish\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\publish-gui\ExeGuardGui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\publish-hello\HelloWorld.exe"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{group}\ExeGuard"; Filename: "{app}\ExeGuardGui.exe"
Name: "{group}\ExeGuard Command Prompt"; Filename: "{cmd}"; Parameters: "/k cd /d ""{app}"""; IconFilename: "{app}\ExeGuard.exe"
Name: "{group}\Uninstall ExeGuard"; Filename: "{uninstallexe}"
[Run]
Filename: "{app}\ExeGuard.exe"; Parameters: "--refresh-startup-lock"; Flags: runhidden waituntilterminated
[UninstallRun]
Filename: "{app}\ExeGuard.exe"; Parameters: "--uninstall-startup-lock"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveStartupLock"
