Option Explicit

Dim fso, shell, scriptDir, targetPs1, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
targetPs1 = fso.BuildPath(scriptDir, "watchdog_collector.ps1")
If WScript.Arguments.Count >= 1 Then
    If Trim(WScript.Arguments(0)) <> "" Then
        targetPs1 = WScript.Arguments(0)
    End If
End If

cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & targetPs1 & """"
shell.Run cmd, 0, False
