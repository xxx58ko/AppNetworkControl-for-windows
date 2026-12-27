[CmdletBinding()]
param([Parameter(Mandatory)][string]$ApplicationDirectory,[Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$bin=(Get-Item -LiteralPath $ApplicationDirectory).FullName
$out=(Get-Item -LiteralPath $OutputDirectory).FullName
$stage=Join-Path $out ('msi-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $stage
$tool=Join-Path $stage 'AuthorMsi.exe'
$csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /platform:x64 /codepage:65001 /optimize+ /warnaserror+ ('/out:'+$tool) (Join-Path $PSScriptRoot 'AuthorMsi.cs')
if ($LASTEXITCODE -ne 0){throw 'MSI authoring tool compilation failed.'}
$guard=Join-Path $stage 'InstallFolderGuard.exe'
& $csc /nologo /platform:x64 /target:winexe /codepage:65001 /optimize+ /warnaserror+ ('/out:'+$guard) (Join-Path $PSScriptRoot 'InstallFolderGuard.cs')
if ($LASTEXITCODE -ne 0){throw 'MSI installation folder guard compilation failed.'}
& $tool $stage $bin $guard
if ($LASTEXITCODE -ne 0){throw 'MSI generation failed.'}
$destination=Join-Path $out 'AppNetworkControl-0.1.6-x64.msi'
Copy-Item -LiteralPath (Join-Path $stage 'Product.msi') -Destination $destination -Force
Write-Output ('MSI: '+$destination)
