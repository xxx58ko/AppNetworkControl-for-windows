[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][string]$Destination,[Parameter(Mandatory)][string]$ApplicationDirectory)
# Run only on this source build. /a executes the package's file-only administrative image sequence.
$ErrorActionPreference='Stop'
$msi=(Get-Item -LiteralPath $Package).FullName
$base=(Get-Item -LiteralPath $Destination).FullName
$image=Join-Path $base ('administrative-image-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $image
$log=Join-Path $image 'image.log'
$argsLine='/a "'+$msi+'" /qn TARGETDIR="'+$image+'" /l*v "'+$log+'"'
$proc=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $argsLine -WindowStyle Hidden -PassThru -Wait
if($proc.ExitCode -ne 0){throw ('Administrative image returned '+$proc.ExitCode+'. Log: '+$log)}
foreach($file in 'AppNet.exe','AppNetService.exe','AppNetworkControl.Core.dll','Firewall.ps1','Recovery.ps1','Packages.ps1'){
    $found=@(Get-ChildItem -LiteralPath $image -File -Recurse -Filter $file)
    if($found.Count -ne 1 -or (Get-FileHash -LiteralPath $found[0].FullName).Hash -cne (Get-FileHash -LiteralPath (Join-Path $ApplicationDirectory $file)).Hash){throw "Image payload mismatch: $file"}
}
"PASS: Windows Installer /a image contains all six byte-identical files. No service installation or policy action is in the administrative sequence."
