[CmdletBinding()]
param([string]$OutputDirectory,[switch]$SkipTests,[switch]$SkipInstaller,[switch]$InspectHost)
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
if (!$OutputDirectory) {$OutputDirectory=Join-Path $root 'build'}
$out=[IO.Path]::GetFullPath($OutputDirectory)
$bin=Join-Path $out 'app'
$tests=Join-Path $out 'tests'
$null=New-Item $bin,$tests -ItemType Directory -Force
$csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path -LiteralPath $csc)) {throw '64-bit .NET Framework C# compiler is required.'}
$references=@('System.dll','System.Core.dll','System.Xml.dll','System.Xml.Linq.dll','System.Numerics.dll',
    'System.Web.Extensions.dll','System.ServiceProcess.dll','System.Windows.Forms.dll','System.Drawing.dll','System.Security.dll')
function Compile([string]$kind,[string]$file,[string[]]$sources,[string[]]$extra) {
    $options=@('/nologo','/platform:x64','/codepage:65001','/optimize+','/warn:4',('/target:'+$kind),('/out:'+$file))
    $options+=@($references|ForEach-Object{'/r:'+$_})
    $options+=$extra
    & $csc @options @sources
    if ($LASTEXITCODE -ne 0) {throw "Compilation failed: $file"}
}
$core=Join-Path $bin 'AppNetworkControl.Core.dll'
$coreSources=@(Get-ChildItem (Join-Path $root 'Core\*.cs'),(Join-Path $root 'Windows\*.cs') -File | Sort-Object FullName | ForEach-Object FullName)
Compile 'library' $core $coreSources @()
$refCore='/r:'+$core
Compile 'winexe' (Join-Path $bin 'AppNet.exe') @(Get-ChildItem (Join-Path $root 'Desktop\*.cs') -File | ForEach-Object FullName) @($refCore,('/win32manifest:'+(Join-Path $root 'Desktop\app.manifest')))
Compile 'exe' (Join-Path $bin 'AppNetService.exe') @(Get-ChildItem (Join-Path $root 'Service\*.cs') -File | ForEach-Object FullName) @($refCore)
# Windows PowerShell 5.1 recognises UTF-8 source by its BOM.
foreach($name in 'Packages.ps1','Recovery.ps1','Firewall.ps1') {
    $body=[IO.File]::ReadAllText((Join-Path (Join-Path $root 'Windows') $name),[Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $bin $name),$body,(New-Object Text.UTF8Encoding($true)))
}
if (!$SkipTests) {
    Copy-Item -LiteralPath $core -Destination $tests -Force
    Compile 'exe' (Join-Path $tests 'VerifyCollector.exe') @((Join-Path $root 'Acceptance\VerifyCollector.cs')) @($refCore)
    foreach($file in (Get-ChildItem (Join-Path $root 'Tests\*.cs') -File | Sort-Object Name)) {
        $exe=Join-Path $tests ($file.BaseName+'.exe')
        Compile 'exe' $exe @($file.FullName) @($refCore)
        Push-Location $tests
        try {
            if ($file.BaseName -eq 'CatalogChecks') {
                $caseDir=Join-Path $tests ([IO.Path]::GetRandomFileName())
                $null=New-Item -ItemType Directory -Path $caseDir
                & $exe $caseDir
            } else { & $exe }
            if($LASTEXITCODE -ne 0){throw "Failed: $($file.Name)"}
        } finally {Pop-Location}
    }
    & (Join-Path $root 'Tests\RecoveryChecks.ps1') -EngineDirectory $bin
    & (Join-Path $root 'Tests\ModeChecks.ps1') -EngineDirectory $bin
    $smoke=Start-Process (Join-Path $bin 'AppNet.exe') -ArgumentList '--ui-smoke' -WindowStyle Hidden -Wait -PassThru
    if($smoke.ExitCode -ne 0){throw "Desktop UI smoke test failed: $($smoke.ExitCode)"}
    Write-Output 'PASS: desktop initialization, selection, search, all three tabs and traffic view.'
    if($InspectHost){
        Copy-Item -LiteralPath (Join-Path $bin 'Packages.ps1') -Destination $tests -Force
        & (Join-Path $tests 'IntegrationChecks.exe') --host-inventory
        if($LASTEXITCODE -ne 0){throw 'Host inventory read failed.'}
    }
}
if (!$SkipInstaller) {
    & (Join-Path $root 'Setup\MakeInstaller.ps1') -ApplicationDirectory $bin -OutputDirectory $out
    $launcherSources=@('InstallLauncher.cs','SystemFolderPicker.cs','InstallFolderGuard.cs' | ForEach-Object {Join-Path (Join-Path $root 'Setup') $_})
    Compile 'winexe' (Join-Path $out 'Install-AppNetworkControl.exe') $launcherSources @('/main:InstallLauncher')
    if (!$SkipTests) { & (Join-Path $root 'Tests\PackageChecks.ps1') -ApplicationDirectory $bin -OutputDirectory $out }
}
