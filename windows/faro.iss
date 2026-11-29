; Instalador de faro para Windows (Inno Setup 6).
; Lo compila .github/workflows/release.yml:  iscc /DAppVersion=0.2.0 windows\faro.iss
; Necesita target\release\faro.exe ya compilado.
;
; Se instala para el usuario (sin pedir permisos de administrador), en
; %LOCALAPPDATA%\Programs\faro.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
; Identificador fijo: con él Windows reconoce las actualizaciones y el desinstalador.
AppId={{72DACE61-EDCC-4F2B-A561-16090D7F13C0}
AppName=faro
AppVersion={#AppVersion}
AppVerName=faro {#AppVersion}
AppPublisher=airylp
AppPublisherURL=https://github.com/airylp/faro
AppSupportURL=https://github.com/airylp/faro/issues
AppUpdatesURL=https://github.com/airylp/faro/releases
DefaultDirName={autopf}\faro
DefaultGroupName=faro
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\target\instalador
OutputBaseFilename=faro-{#AppVersion}-setup
SetupIconFile=faro.ico
UninstallDisplayIcon={app}\faro.exe
UninstallDisplayName=faro
LicenseFile=..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Si faro está abierto, el instalador ofrece cerrarlo (Restart Manager).
CloseApplications=yes
RestartApplications=no
ShowLanguageDialog=auto

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\faro.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
; OpenGL por software (Mesa llvmpipe) para equipos sin tarjeta gráfica utilizable.
Source: "..\target\release\opengl32.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\libgallium_wgl.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "MESA.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\faro"; Filename: "{app}\faro.exe"
Name: "{autodesktop}\faro"; Filename: "{app}\faro.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\faro.exe"; Description: "{cm:LaunchProgram,faro}"; Flags: nowait postinstall skipifsilent

[Code]
// Guarda el idioma elegido en el instalador como idioma de la app (si aún no
// hay uno elegido), igual que install.sh en macOS/Linux: `idioma = "xx"` al
// principio de sesion.toml.
procedure CurStepChanged(CurStep: TSetupStep);
var
  Dir, F, Rest: String;
  Lines: TArrayOfString;
  I: Integer;
  Has: Boolean;
begin
  if CurStep <> ssPostInstall then
    Exit;
  Dir := ExpandConstant('{userappdata}\faro');
  F := Dir + '\sesion.toml';
  Has := False;
  Rest := '';
  if LoadStringsFromFile(F, Lines) then
    for I := 0 to GetArrayLength(Lines) - 1 do
    begin
      if Pos('idioma', Trim(Lines[I])) = 1 then
        Has := True;
      Rest := Rest + Lines[I] + #13#10;
    end;
  if not Has then
  begin
    ForceDirectories(Dir);
    SaveStringToFile(F, 'idioma = "' + ActiveLanguage + '"' + #13#10 + Rest, False);
  end;
end;
