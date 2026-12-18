Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
Name "Srebi"
OutFile "${OUTPUT}"
InstallDir "$LOCALAPPDATA\Programs\Srebi"
RequestExecutionLevel user
SetCompressor zlib
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "Srebi"
VIAddVersionKey FileDescription "Srebi Desktop Installer"
VIAddVersionKey LegalCopyright "© Srebi contributors"
VIAddVersionKey FileVersion "${VERSION}"
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Srebi.exe"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Korean"
!insertmacro MUI_LANGUAGE "English"

Function .onInit
 ${IfNot} ${RunningX64}
   MessageBox MB_OK|MB_ICONSTOP "Srebi requires 64-bit Windows."
   Abort
 ${EndIf}
FunctionEnd
Section "Srebi"
 SetShellVarContext current
 IfFileExists "$INSTDIR\*.*" 0 +3
   MessageBox MB_OK|MB_ICONSTOP "Srebi is already installed. Close it and remove the previous program first. Your mail profile is stored separately."
   Abort
 IfFileExists "$SMPROGRAMS\Srebi.lnk" 0 +3
   MessageBox MB_OK|MB_ICONSTOP "The Srebi shortcut already exists. Move it before installing."
   Abort
 SetOutPath "$INSTDIR"
 SetOverwrite off
 File /r "${STAGE}/*"
 WriteUninstaller "$INSTDIR\Uninstall.exe"
 CreateShortCut "$SMPROGRAMS\Srebi.lnk" "$INSTDIR\Srebi.exe" "" "$INSTDIR\Srebi.ico"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Srebi" "DisplayName" "Srebi"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Srebi" "DisplayVersion" "${VERSION}"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Srebi" "DisplayIcon" "$INSTDIR\Srebi.ico"
 WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Srebi" "UninstallString" '"$INSTDIR\Uninstall.exe"'
SectionEnd
Section "Uninstall"
 SetShellVarContext current
 StrCmp "$INSTDIR" "$LOCALAPPDATA\Programs\Srebi" +2
 Abort
 Delete "$SMPROGRAMS\Srebi.lnk"
 !include "${CLEANUP}"
 Delete "$INSTDIR\Uninstall.exe"
 RMDir "$INSTDIR"
 DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Srebi"
SectionEnd
