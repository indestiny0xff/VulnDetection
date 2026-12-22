# Additions to the Windows installer: a page that offers the command line and
# starting the app at sign-in, plus the matching clean-up in the uninstaller.
# The desktop and Start-menu shortcuts are handled by electron-builder's own
# options; this page adds what those do not cover.
#
# The command-line entry puts "<install folder>\bin" on PATH, never the install
# folder itself (it is full of DLLs that must not shadow other programs). That
# folder only holds vulndetection.cmd, which starts the app.

!define VD_PREFS "Software\VulnDetection\Installer"
!define VD_RUN "Software\Microsoft\Windows\CurrentVersion\Run"
!define VD_POWERSHELL "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"

!macro vdPath ACTION
  InitPluginsDir
  File "/oname=$PLUGINSDIR\vd-path.ps1" "${BUILD_RESOURCES_DIR}\path.ps1"
  ${if} $installMode == "all"
    nsExec::Exec '"${VD_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\vd-path.ps1" ${ACTION} machine "$INSTDIR\bin"'
  ${else}
    nsExec::Exec '"${VD_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\vd-path.ps1" ${ACTION} user "$INSTDIR\bin"'
  ${endif}
  Pop $R8
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=3000
!macroend

!ifndef BUILD_UNINSTALLER
  Var VdLoaded
  Var VdPath
  Var VdStartup
  Var VdPathBox
  Var VdStartupBox

  !macro vdLoadChoices
    ${if} $VdLoaded != "1"
      StrCpy $VdLoaded "1"
      StrCpy $VdPath "1"
      StrCpy $VdStartup "0"
      ReadRegStr $R8 HKCU "${VD_PREFS}" "Path"
      ${if} $R8 != ""
        StrCpy $VdPath $R8
      ${endif}
      ReadRegStr $R8 HKCU "${VD_PREFS}" "Startup"
      ${if} $R8 != ""
        StrCpy $VdStartup $R8
      ${endif}
    ${endif}
  !macroend

  !macro customPageAfterChangeDir
    Page custom VdOptionsShow VdOptionsLeave

    Function VdOptionsShow
      !insertmacro vdLoadChoices
      !insertmacro MUI_HEADER_TEXT "Extra options" "Choose how you want to start ${PRODUCT_NAME}."
      nsDialogs::Create 1018
      Pop $0
      ${if} $0 == error
        Abort
      ${endif}

      ${NSD_CreateLabel} 0 0 100% 12u "Command line"
      Pop $0
      ${NSD_CreateCheckbox} 8u 15u 100% 12u "Add to &PATH, so the command $\"vulndetection$\" starts the app from a terminal"
      Pop $VdPathBox
      ${NSD_CreateLabel} 20u 29u 90% 12u "Takes effect in terminals opened after the installation."
      Pop $0

      ${NSD_CreateLabel} 0 50u 100% 12u "Startup"
      Pop $0
      ${NSD_CreateCheckbox} 8u 65u 100% 12u "&Start ${PRODUCT_NAME} when I sign in to Windows"
      Pop $VdStartupBox

      ${if} $VdPath == "1"
        ${NSD_Check} $VdPathBox
      ${endif}
      ${if} $VdStartup == "1"
        ${NSD_Check} $VdStartupBox
      ${endif}
      nsDialogs::Show
    FunctionEnd

    Function VdOptionsLeave
      ${NSD_GetState} $VdPathBox $VdPath
      ${NSD_GetState} $VdStartupBox $VdStartup
    FunctionEnd
  !macroend

  !macro customInstall
    !insertmacro vdLoadChoices

    # The small launcher behind the "vulndetection" command.
    CreateDirectory "$INSTDIR\bin"
    FileOpen $R9 "$INSTDIR\bin\vulndetection.cmd" w
    FileWrite $R9 "@echo off$\r$\n"
    FileWrite $R9 "start $\"$\" $\"%~dp0..\${APP_EXECUTABLE_FILENAME}$\" %*$\r$\n"
    FileClose $R9

    ${if} $VdPath == "1"
      !insertmacro vdPath add
    ${else}
      !insertmacro vdPath remove
    ${endif}

    ${if} $VdStartup == "1"
      WriteRegStr HKCU "${VD_RUN}" "VulnDetection" "$\"$appExe$\""
    ${else}
      DeleteRegValue HKCU "${VD_RUN}" "VulnDetection"
    ${endif}

    WriteRegStr HKCU "${VD_PREFS}" "Path" "$VdPath"
    WriteRegStr HKCU "${VD_PREFS}" "Startup" "$VdStartup"
  !macroend
!endif

!macro customUnInstall
  # During an upgrade the old version is removed first: keep PATH, the startup
  # entry and the remembered choices; the new installer applies them again.
  ${ifNot} ${isUpdated}
    !insertmacro vdPath remove
    DeleteRegValue HKCU "${VD_RUN}" "VulnDetection"
    DeleteRegKey HKCU "${VD_PREFS}"
    DeleteRegKey /ifempty HKCU "Software\VulnDetection"
  ${endif}
!macroend
