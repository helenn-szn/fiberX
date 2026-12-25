# Runs inside the clean virtual machine: installs everyday programs, then keeps using them.
$share = '\\host.lan\Data'; $log = "$share\apps.txt"; $d = 'C:\setup'
$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
New-Item -ItemType Directory -Force $d | Out-Null
function Get-File($url, $name) { & curl.exe -fsSL --retry 5 -o "$d\$name" $url; if ($LASTEXITCODE) { "DOWNLOAD FAILED $name" | Add-Content $log } }
function Install($name, $file, $options) {
    if (-not (Test-Path "$d\$file")) { return }
    if ($file -like '*.msi') { $p = Start-Process msiexec.exe "/i `"$d\$file`" /qn /norestart $options" -Wait -PassThru }
    else { $p = Start-Process "$d\$file" $options -Wait -PassThru }
    "INSTALLED $name exit $($p.ExitCode)" | Add-Content $log
}
Get-File 'https://dl.google.com/chrome/install/googlechromestandaloneenterprise64.msi' chrome.msi
Get-File 'https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=en-US' firefox.exe
Get-File 'https://update.code.visualstudio.com/latest/win32-x64/stable' vscode.exe
Get-File 'https://api.adoptium.net/v3/installer/latest/21/ga/windows/x64/jdk/hotspot/normal/eclipse?project=jdk' java.msi
$v = [regex]::Matches((& curl.exe -fsSL https://download.documentfoundation.org/libreoffice/stable/), 'href="(\d+\.\d+\.\d+)/"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Last 1
Get-File "https://download.documentfoundation.org/libreoffice/stable/$v/win/x86_64/LibreOffice_${v}_Win_x86-64.msi" office.msi
Install Chrome chrome.msi ''
Install Firefox firefox.exe '/S'
Install VSCode vscode.exe '/VERYSILENT /NORESTART /MERGETASKS=!runcode'
Install Java java.msi 'ADDLOCAL=FeatureMain,FeatureEnvironment'
Install LibreOffice office.msi ''

$pf = $env:ProgramFiles
$code = @("$env:LOCALAPPDATA\Programs\Microsoft VS Code\Code.exe", "$pf\Microsoft VS Code\Code.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$java = Get-ChildItem "$pf\Eclipse Adoptium\*\bin\java.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
# Two small programs that keep their run-time compilers busy
Set-Content "$d\Busy.java" 'import java.util.*; public class Busy { public static void main(String[] a) throws Exception { Random r = new Random(); while (true) { Map<Integer,String> m = new HashMap<>(); for (int i = 0; i < 200000; i++) m.put(r.nextInt(), Integer.toHexString(i)); long s = m.values().stream().mapToInt(String::length).sum(); if (s == 1) System.out.println(s); Thread.sleep(200); } } }' -Encoding ascii
Set-Content "$d\busy.ps1" 'Add-Type -TypeDefinition "public class Sum { public static double Run() { double s = 0; for (int i = 1; i < 20000000; i++) s += System.Math.Sqrt(i); return s; } }"; while ($true) { [void][Sum]::Run(); Get-Process | Sort-Object CPU | Out-Null; Start-Sleep -Milliseconds 300 }' -Encoding ascii
if ($java) { Start-Process $java "$d\Busy.java" -WindowStyle Minimized }
Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File $d\busy.ps1" -WindowStyle Minimized
if ($code) { Start-Process $code "--disable-workspace-trust $d" }
Set-Content "$d\letter.txt" ("A letter. " * 2000); Set-Content "$d\table.csv" ((1..2000 | ForEach-Object { "$_,$($_ * 3)" }) -join "`n")
if (Test-Path "$pf\LibreOffice\program\soffice.exe") {
    Start-Process "$pf\LibreOffice\program\soffice.exe" "--norestore --nologo --writer $d\letter.txt"; Start-Sleep 20
    Start-Process "$pf\LibreOffice\program\soffice.exe" "--norestore --nologo --calc $d\table.csv" }
Start-Process notepad.exe "$d\letter.txt"; Start-Process calc.exe; Start-Process explorer.exe $d
$pages = 'https://www.wikipedia.org', 'https://www.youtube.com', 'https://www.bbc.com/news', 'https://github.com/volatilityfoundation/volatility3', 'https://www.openstreetmap.org', 'https://en.wikipedia.org/wiki/Computer_forensics', 'https://www.nasa.gov', 'https://developer.mozilla.org'
$browsers = @("$pf\Google\Chrome\Application\chrome.exe", "$pf\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ }
$n = 0; $started = $false
while ($true) {
    if (-not $started -and (Test-Path "$share\go.txt")) {
        # Now hide our nine test programs among the everyday ones
        $started = $true; New-Item -ItemType Directory -Force C:\fiberx | Out-Null; Copy-Item C:\OEM\fiber_demo.exe C:\fiberx
        foreach ($m in 'dormant','running','never','benign','rwx','nested','orphan','many','jit') { Start-Process C:\fiberx\fiber_demo.exe "$m C:\fiberx\truth_$m.json" -WindowStyle Hidden }
        Start-Sleep 20; Copy-Item C:\fiberx\truth_*.json $share; 'done' | Set-Content "$share\done.txt"
    }
    foreach ($b in $browsers) { $o = if ($b -like '*firefox*') { '-new-tab' } else { '--no-first-run --no-default-browser-check' }; Start-Process $b "$o $($pages[$n % $pages.Count])" }
    $n++
    if ($n -eq 4) { "READY $n" | Add-Content $log; Start-Job { Start-MpScan -ScanType QuickScan } | Out-Null; 'ready' | Set-Content "$share\busy.txt" }
    if ($n % 10 -eq 0) { Get-Process chrome, firefox, msedge -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Stop-Process -Force -ErrorAction SilentlyContinue }
    Start-Sleep 20
}
