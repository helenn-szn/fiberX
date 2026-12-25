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
for /l %%i in (1,1,200) do (
 copy /y C:\OEM\fiber_demo.exe C:\Users\Public\dl%%i.exe >nul
 powershell -NoProfile -Command "Set-Content C:\Users\Public\dl%%i.exe -Stream Zone.Identifier -Value '[ZoneTransfer]','ZoneId=3','HostUrl=http://example.com/a.exe'; Start-Process C:\Users\Public\dl%%i.exe; Start-Process msedge.exe https://example.com/%%i"
 ping -n 25 127.0.0.1 >nul
)
