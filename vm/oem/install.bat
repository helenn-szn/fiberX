@echo off
rem Runs once inside the clean virtual machine, after Windows is installed.
set S=\\host.lan\Data
:share
if not exist %S%\ ( ping -n 3 127.0.0.1 >nul & goto share )
powershell -NoProfile -Command "[Environment]::OSVersion.Version.Build" > %S%\build.txt
powershell -NoProfile -Command "(Get-Item $env:windir\System32\ntoskrnl.exe).VersionInfo.FileBuildPart" > %S%\kernel.txt
start "" notepad.exe
start "" powershell.exe -NoExit -Command Get-Date
start "" msedge.exe --no-first-run https://www.wikipedia.org
echo ready > %S%\ready.txt
rem ClickFix story: a harmless command is on the clipboard. The host presses Win+R, Ctrl+V, Enter.
:story
if not exist %S%\story.txt ( ping -n 3 127.0.0.1 >nul & goto story )
taskkill /f /im msedge.exe >nul 2>&1
md C:\fiberx
copy /y C:\OEM\fiber_demo.exe C:\fiberx\verify.exe >nul
powershell -NoProfile -Command "Set-Clipboard -Value (Get-Content -Raw C:\OEM\command.txt).Trim()"
echo ready > %S%\pasteready.txt
:pasted
if not exist C:\fiberx\truth_clickfix.json ( ping -n 3 127.0.0.1 >nul & goto pasted )
copy /y C:\fiberx\truth_clickfix.json %S%\clickfix_truth.json >nul
:go
if not exist %S%\go.txt ( ping -n 3 127.0.0.1 >nul & goto go )
taskkill /f /im verify.exe >nul 2>&1
copy /y C:\OEM\fiber_demo.exe C:\fiberx\ >nul
for %%m in (dormant running never benign rwx nested orphan many jit) do start "" /b C:\fiberx\fiber_demo.exe %%m C:\fiberx\truth_%%m.json
ping -n 15 127.0.0.1 >nul
copy /y C:\fiberx\truth_*.json %S%\ >nul
echo done > %S%\done.txt
