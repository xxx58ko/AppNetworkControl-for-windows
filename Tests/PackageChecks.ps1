[CmdletBinding()]
param([Parameter(Mandatory)][string]$ApplicationDirectory,[Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$bin=(Get-Item -LiteralPath $ApplicationDirectory).FullName
$out=(Get-Item -LiteralPath $OutputDirectory).FullName
$msi=Join-Path $out 'AppNetworkControl-0.1.6-x64.msi'
$scratch=Join-Path $out ('package-check-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $scratch
$ids=[ordered]@{AppExe='AppNet.exe';ServiceExe='AppNetService.exe';CoreDll='AppNetworkControl.Core.dll';
    FwScript='Firewall.ps1';JournalScript='Recovery.ps1';AppxScript='Packages.ps1'}
function Call-Com($obj,$name,[object[]]$a) {
    for($i=0;$i -lt $a.Length;$i++){if($null -ne $a[$i]){$a[$i]=$a[$i].PSObject.BaseObject}}
    $v=$obj.GetType().InvokeMember($name,[Reflection.BindingFlags]::InvokeMethod,$null,$obj,$a);return ,$v
}
function Free-Com($obj){if($null -ne $obj){$null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj)}}
function Read-Cell($record,[int]$field) {
    return $record.GetType().InvokeMember('StringData',[Reflection.BindingFlags]::GetProperty,$null,$record,@($field))
}
function Values([string]$sql) {
    $view=Call-Com $db OpenView @($sql)
    try {
        $null=Call-Com $view Execute $null
        while($null -ne ($record=Call-Com $view Fetch $null)){
            try{Read-Cell $record 1}finally{Free-Com $record}
        }
    }finally{$null=Call-Com $view Close $null;Free-Com $view}
}
function Check([bool]$ok,[string]$msg){if(!$ok){throw "MSI verification failed: $msg"}}
$installer=New-Object -ComObject WindowsInstaller.Installer
$db=Call-Com $installer OpenDatabase @($msi,[int]0)
try {
    $files=@(Values 'SELECT File FROM File')
    Check ($files.Count -eq $ids.Count) 'Exactly the intended files are packaged'
    foreach($id in $ids.Keys){Check ($files -ccontains $id) $id}
    Check ((Values "SELECT Value FROM Property WHERE Property='ProductName'") -ceq '应用联网管控') 'Chinese product name'
    Check ((Values "SELECT KeyPath FROM Component WHERE Component='CServiceExe'") -ceq 'ServiceExe') 'Service executable keypath'
    Check ((Values "SELECT StartType FROM ServiceInstall WHERE Name='AppNetworkControlSvc'") -eq '2') 'Default automatic startup'
    Check ((Values "SELECT Target FROM CustomAction WHERE Action='CleanNetworkPolicy'") -ceq '--cleanup') 'Fixed cleanup entry'
    $stop=[int](Values "SELECT Sequence FROM InstallExecuteSequence WHERE Action='StopServices'")
    $clean=[int](Values "SELECT Sequence FROM InstallExecuteSequence WHERE Action='CleanNetworkPolicy'")
    $remove=[int](Values "SELECT Sequence FROM InstallExecuteSequence WHERE Action='RemoveFiles'")
    Check ($stop -lt $clean -and $clean -lt $remove) 'Stop before cleanup before deleting binaries'
    Check ((Values "SELECT Condition FROM InstallExecuteSequence WHERE Action='CleanNetworkPolicy'") -ceq 'REMOVE~="ALL" AND ANC_RULES="CLEAN"') 'Cleanup only on explicit choice'
    Check ((Values "SELECT Value FROM Registry WHERE Registry='RegUninstall'") -ceq '"[#AppExe]" --uninstall') 'Interactive uninstall registration'
    Check ((Values "SELECT Value FROM Registry WHERE Registry='RegLocation'") -ceq '[INSTALLFOLDER]') 'Record actual machine install directory'
    Check ((Values "SELECT Property FROM Control WHERE Dialog_='WelcomeDlg' AND Control='Path'") -ceq 'INSTALLFOLDER') 'Fresh install path picker'
    Check ((Values "SELECT Argument FROM ControlEvent WHERE Dialog_='WelcomeDlg' AND Event='SetTargetPath'") -ceq 'INSTALLFOLDER') 'Validate path before leaving wizard page'
    Check ((Values "SELECT Argument FROM ControlEvent WHERE Dialog_='WelcomeDlg' AND Control_='Browse' AND Event='NewDialog'") -ceq 'BrowseFolderDlg') 'Open folder browser'
    Check ((Values "SELECT Argument FROM ControlEvent WHERE Dialog_='BrowseFolderDlg' AND Control_='Choose' AND Event='SetTargetPath'") -ceq 'INSTALLFOLDER') 'Apply selected path'
    Check ((Values "SELECT Argument FROM ControlEvent WHERE Dialog_='BrowseFolderDlg' AND Control_='Cancel' AND Event='NewDialog'") -ceq 'WelcomeDlg') 'Cancel returns to install page'
    Check ((Values "SELECT Name FROM Binary WHERE Name='FolderGuard'") -ceq 'FolderGuard') 'Embedded folder validator'
    $guardOrder=[int](Values "SELECT Sequence FROM InstallExecuteSequence WHERE Action='PrepareInstallFolder'")
    $fileOrder=[int](Values "SELECT Sequence FROM InstallExecuteSequence WHERE Action='InstallFiles'")
    Check ($guardOrder -lt $fileOrder) 'Protect the installation path before copying program files'
    $dialogs=@(Values 'SELECT Dialog FROM Dialog')
    foreach($name in 'WelcomeDlg','BrowseFolderDlg','UpgradeDlg','InstalledDlg','ProgressDlg','ExitDialog','UserExit','FatalError','RuleChoice'){
        Check ($dialogs -ccontains $name) "Wizard dialog: $name"
    }
    Check ((Values "SELECT Attribute FROM EventMapping WHERE Dialog_='ProgressDlg' AND Event='SetProgress'") -ceq 'Progress') 'Native progress updates'
    foreach($pair in @('ExitDialog:-1','UserExit:-2','FatalError:-3')){
        $dialog,$code=$pair.Split(':')
        Check ((Values "SELECT Sequence FROM InstallUISequence WHERE Action='$dialog'") -eq [int]$code) "Terminal sequence: $dialog"
    }
    $welcome=[int](Values "SELECT Sequence FROM InstallUISequence WHERE Action='WelcomeDlg'")
    $apply=[int](Values "SELECT Sequence FROM InstallUISequence WHERE Action='ExecuteAction'")
    Check ($welcome -lt $apply) 'Show confirmation before executing the installation'
    Check (Test-Path -LiteralPath (Join-Path $out 'Install-AppNetworkControl.exe') -PathType Leaf) 'Graphical version-aware setup launcher'
    $admin=@(Values 'SELECT Action FROM AdminExecuteSequence')
    Check ($admin.Count -eq 8 -and @($admin|Where-Object {$_ -notin 'CostInitialize','FileCost','CostFinalize','InstallValidate','InstallInitialize','InstallAdminPackage','InstallFiles','InstallFinalize'}).Count -eq 0) 'Extraction sequence is isolated'
    $view=Call-Com $db OpenView @('SELECT Data FROM _Streams WHERE Name=''payload.cab''')
    try {
        $null=Call-Com $view Execute $null
        $row=Call-Com $view Fetch $null
        try {
            $length=[int]$row.GetType().InvokeMember('DataSize',[Reflection.BindingFlags]::GetProperty,$null,$row,@([int]1))
            Check ($length -gt 1000 -and $length -lt 16000000) 'CAB stream size'
            $blob=Call-Com $row ReadStream @([int]1,$length,[int]1)
            $chars=$blob.ToCharArray();$bytes=New-Object byte[] $chars.Length
            for($i=0;$i -lt $chars.Length;$i++){$bytes[$i]=[byte][int]$chars[$i]}
            $cab=Join-Path $scratch 'payload.cab';[IO.File]::WriteAllBytes($cab,$bytes)
        } finally {Free-Com $row}
    } finally {$null=Call-Com $view Close $null;Free-Com $view}
} finally {Free-Com $db;Free-Com $installer}
$log=& (Join-Path $env:SystemRoot 'System32\expand.exe') '-F:*' $cab $scratch
if($LASTEXITCODE -ne 0){throw ($log -join [Environment]::NewLine)}
foreach($id in $ids.Keys) {
    $packed=(Get-FileHash -LiteralPath (Join-Path $scratch $id)).Hash
    Check ($packed -ceq (Get-FileHash -LiteralPath (Join-Path $bin $ids[$id])).Hash) $ids[$id]
}
"PASS: reopened MSI and verified service registration, clean/keep conditions, action ordering and SHA-256 of all $($ids.Count) extracted payloads."
$plan=Join-Path $scratch 'CheckPlan.exe'
& (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe') /nologo /platform:x64 /codepage:65001 /warnaserror+ ('/out:'+$plan) (Join-Path $PSScriptRoot '..\Setup\CheckPlan.cs')
if($LASTEXITCODE -ne 0){throw 'MSI plan test failed to compile.'}
& $plan $msi (Join-Path $scratch 'planning.log')
if($LASTEXITCODE -ne 0){throw 'MSI plan test failed.'}
