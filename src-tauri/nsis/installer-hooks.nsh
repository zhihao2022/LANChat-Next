; NSIS installer hooks for LANChat-Next.
;
; These hooks are included by Tauri's generated installer.nsi and run inside
; the "Install" section. They make overwriting a previous (possibly broken)
; installation reliable, avoiding the NSIS "Error opening file for writing"
; failure reported on upgrades.

!macro NSIS_HOOK_PREINSTALL
  ; Always allow overwriting files left by a previous install attempt.
  SetOverwrite on

  ; A stale read-only or otherwise protected executable is a common cause of
  ; "Error opening file for writing". Clear its attributes and remove it
  ; before the main binary is copied. A missing file is a no-op.
  IfFileExists "$INSTDIR\${MAINBINARYNAME}.exe" 0 hook_preinstall_no_exe
    SetFileAttributes "$INSTDIR\${MAINBINARYNAME}.exe" NORMAL
    Delete "$INSTDIR\${MAINBINARYNAME}.exe"
  hook_preinstall_no_exe:

  ; Also clear a stale uninstaller so it can be rewritten cleanly.
  IfFileExists "$INSTDIR\uninstall.exe" 0 hook_preinstall_no_uninst
    SetFileAttributes "$INSTDIR\uninstall.exe" NORMAL
    Delete "$INSTDIR\uninstall.exe"
  hook_preinstall_no_uninst:
!macroend
