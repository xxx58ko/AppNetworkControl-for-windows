$ErrorActionPreference='Stop'
$WarningPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$null=[Console]::ReadLine()
Import-Module (Join-Path $PSHOME 'Modules\Appx\Appx.psd1') -ErrorAction Stop
$rows=@(Get-AppxPackage -AllUsers -PackageTypeFilter Main -ErrorAction Stop | Where-Object { !$_.IsFramework -and !$_.IsResourcePackage } |
    Group-Object PackageFamilyName | ForEach-Object {
        $package=$_.Group | Sort-Object Version -Descending | Select-Object -First 1
        $folder=[string]$package.InstallLocation
        $title=[string]$package.Name
        if($folder -and $folder -match '^[A-Za-z]:\\') {
            $manifest=Join-Path $folder 'AppxManifest.xml'
            if([IO.File]::Exists($manifest)) {
                try {
                    $doc=New-Object Xml.XmlDocument
                    $doc.XmlResolver=$null
                    $doc.Load($manifest)
                    $node=$doc.SelectSingleNode('/*[local-name()="Package"]/*[local-name()="Properties"]/*[local-name()="DisplayName"]')
                    if($node -and $node.InnerText -and $node.InnerText -notlike 'ms-resource:*') {$title=$node.InnerText}
                } catch { }
            }
        }
        [pscustomobject]@{Family=[string]$package.PackageFamilyName;Title=$title;
            System=([bool]$package.NonRemovable -or $folder.StartsWith((Join-Path $env:SystemRoot 'SystemApps\'),[StringComparison]::OrdinalIgnoreCase))}
    })
[Console]::WriteLine((ConvertTo-Json -InputObject $rows -Compress -Depth 3))
