[CmdletBinding()]
param([switch]$LoopbackSelfTest,[string]$ResultDirectory)
$ErrorActionPreference='Stop'
if(!$ResultDirectory){$ResultDirectory=Join-Path $PSScriptRoot 'results'}
$folder=Join-Path ([IO.Path]::GetFullPath($ResultDirectory)) ([DateTime]::Now.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
$null=New-Item -ItemType Directory -Path $folder -Force
$report=Join-Path $folder 'acceptance.json'
$data=[ordered]@{startedUtc=[DateTime]::UtcNow.ToString('o');outcome='incomplete';checks=[ordered]@{};note='探针只发起连接和读取本机状态。模式与外部规则由操作者在管理窗口中决定。'}
function Save-Report { [IO.File]::WriteAllText($report,($data|ConvertTo-Json -Depth 9),(New-Object Text.UTF8Encoding($true))) }
function Loopback {
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $client=$null;$accepted=$null
    try{
        $listener.Start()
        $port=$listener.LocalEndpoint.Port
        $accept=$listener.AcceptTcpClientAsync()
        $client=Start-Process $exe -ArgumentList ('transfer 127.0.0.1 '+$port) -WindowStyle Hidden -PassThru
        if(!$accept.Wait(6500)){throw '回环连接等待超时'}
        $accepted=$accept.Result;$stream=$accepted.GetStream();$stream.ReadTimeout=6500;$stream.WriteTimeout=6500
        $buffer=New-Object byte[] 32768;$pos=0
        while($pos -lt $buffer.Length){$n=$stream.Read($buffer,$pos,$buffer.Length-$pos);if(!$n){throw '回环连接提前结束'};$pos+=$n}
        $stream.Write((New-Object byte[] 2048),0,2048)
        if(!$client.WaitForExit(6500) -or $client.ExitCode -ne 0){throw '回环客户端未正常完成'}
        return [ordered]@{sent=32768;received=2048}
    }finally{if($accepted){$accepted.Dispose()};$listener.Stop();if($client){$client.Dispose()}}
}
function Tcp([string]$address,[int]$port) {
    $answer= & $exe connect $address $port
    return [ordered]@{connected=($LASTEXITCODE -eq 0);detail=($answer -join ' ');utc=[DateTime]::UtcNow.ToString('o')}
}
function State {
    $catalog=[AppNetworkControl.Product]::Load()
    $profiles=@(Get-NetFirewallProfile -PolicyStore PersistentStore|Sort-Object Name|ForEach-Object{$_.Name.ToString()+'='+$_.DefaultOutboundAction.ToString()})
    $effective=@(Get-NetFirewallProfile -PolicyStore ActiveStore|Sort-Object Name|ForEach-Object{$_.Name.ToString()+'='+$_.DefaultOutboundAction.ToString()+';Enabled='+$_.Enabled.ToString()})
    $ownGroup=[AppNetworkControl.Product]::RuleGroup
    $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound | Where-Object {$_.Action -eq 'Allow' -and $_.Group -ne $ownGroup} |
        Sort-Object Name|ForEach-Object{$_.Name+'='+$_.Enabled.ToString()})
    $result=[AppNetworkControl.Product]::Read('LastApply')
    return [ordered]@{mode=$catalog.Mode.ToString();profiles=$profiles;effective=$effective;externalAllow=$rules;lastApplyUtc=[AppNetworkControl.Product]::Read('LastApplyUtc');
        lastApply=if($result){$result|ConvertFrom-Json}else{$null};utc=[DateTime]::UtcNow.ToString('o')}
}
function Measure-Client($id) {
    $sample=[AppNetworkControl.MonitorPipe]::Read(30)
    if($sample.Trace -notlike 'ETW 正在*'){throw ('实时采集不可用 · '+$sample.Trace)}
    $up=[long]0;$down=[long]0;$row=$null
    if($sample.Traffic.ContainsKey($id.ToString('D'))){$row=$sample.Traffic[$id.ToString('D')]
        foreach($pair in $row.WindowBytes.Internet,$row.WindowBytes.LocalNetwork,$row.WindowBytes.Unclassified){$up+=$pair.Upload;$down+=$pair.Download}
    }
    return @{upload=$up;download=$down;health=$sample.Trace;started=$sample.Started}
}
function Full-Test {
    if(![AppNetworkControl.Product]::Elevated){throw '请关闭此窗口，右键 Run-Acceptance.cmd，选择“以管理员身份运行”。'}
    Import-Module (Join-Path $PSHOME 'Modules\NetSecurity\NetSecurity.psd1') -ErrorAction Stop
    if((Get-Service AppNetworkControlSvc).Status -ne 'Running'){throw '请先在程序设置中启动“应用联网管控后台”。'}
    $baseState=State
    if($baseState.mode -ne 'Blacklist'){throw '请先在管理窗口切回“默认允许”，核对恢复状态，再开始本次验收。'}
    $data.checks.before=$baseState;Save-Report
    try {
        $null=Loopback
        $entry=$null
        for($i=0;$i -lt 12 -and !$entry;$i++){Start-Sleep -Milliseconds 700;$entry=([AppNetworkControl.Product]::Load()).FindPath($exe)}
        if(!$entry){throw '尚未识别测试 EXE，可在应用列表手动添加后复测。'}
        Start-Sleep -Seconds 3
        $before=Measure-Client $entry.Id;$known=Loopback;Start-Sleep -Seconds 4;$after=Measure-Client $entry.Id
        $up=$after.upload-$before.upload;$down=$after.download-$before.download
        $data.checks.realTime=@{upload=$up;download=$down;expected=$known;exact=($up -eq 32768 -and $down -eq 2048 -and $before.started -eq $after.started);health=$after.health}
    }catch{$data.checks.realTime=@{inconclusive=$_.Exception.Message}}
    Save-Report
    Write-Host '下一步测试独立 EXE 的真实 TCP 连接。请输入你已确认可达并愿意测试的非回环数字 IP 与端口。'
    $address=(Read-Host '目标 IP（留空只保存当前记录并结束）').Trim()
    if(!$address){$data.outcome='stopped-before-whitelist';return}
    $ip=[Net.IPAddress]::Parse($address);if([Net.IPAddress]::IsLoopback($ip)){throw '整机联网验收需要非回环地址。'}
    $portText=Read-Host 'TCP 端口（回车为 443）';$port=if($portText){[int]$portText}else{443}
    if($port -lt 1 -or $port -gt 65535){throw '端口无效'}
    $data.endpoint=$ip.ToString()+':'+$port
    $data.checks.baseline=Tcp $ip.ToString() $port;Save-Report
    if(!$data.checks.baseline.connected){$data.outcome='no-connected-baseline';Write-Host '基线未连通，本次无法据此判定阻断。';return}
    $null=Start-Process -FilePath (Join-Path ([AppNetworkControl.Product]::InstallDirectory) 'AppNet.exe') -ArgumentList '--manage' -PassThru
    Write-Host '现在可在管理窗口手动切换为“默认阻止”。可能中断浏览器或聊天。请先核对外部允许规则，等待窗口显示系统读回结果。'
    $choice=Read-Host '已完成切换输入 W。回车结束'
    if($choice -ine 'W'){$data.outcome='operator-stopped';return}
    $data.checks.white=State
    if($data.checks.white.mode -ne 'Whitelist'){throw '未读到“默认阻止”设置。'}
    $data.checks.defaultAttempt=Tcp $ip.ToString() $port;Save-Report
    $shown=Read-Host '是否看到本次测试 EXE 的首次提醒？输入 Y、N 或 U（无法判断）'
    $data.checks.operatorSawPrompt=$shown
    Write-Host '可在提醒或应用列表内将本次测试 EXE 设为“允许联网”，等待读回。'
    if((Read-Host '已允许输入 A。回车跳过') -ieq 'A'){$data.checks.afterAllow=Tcp $ip.ToString() $port;Save-Report}
    Write-Host '请在管理窗口切回“默认允许”并等待读回。网络中断时也可以从本机开始菜单打开此窗口。'
    if((Read-Host '已切回输入 B。回车先保存记录') -ine 'B'){$data.outcome='restore-not-yet-checked';return}
    $restored=State;$data.checks.restored=$restored;$data.checks.afterRestore=Tcp $ip.ToString() $port
    $data.checks.compare=@{blackMode=($restored.mode -eq 'Blacklist');profilesSame=(($baseState.profiles -join '|') -ceq ($restored.profiles -join '|'));
        externalAllowsSame=(($baseState.externalAllow -join '|') -ceq ($restored.externalAllow -join '|'))}
    $data.outcome='observations-recorded'
}
try {
    $exe=Join-Path $folder 'AncAcceptanceClient.exe'
    & (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe') /nologo /platform:x64 /codepage:65001 ('/out:'+$exe) (Join-Path $PSScriptRoot 'Client.cs')
    if($LASTEXITCODE -ne 0){throw '验收客户端编译失败'}
    if($LoopbackSelfTest){$data.checks.loopback=Loopback;$data.outcome='client-loopback-only'}
    else {
        $hive=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
        try {
            $installed=$hive.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AppNetworkControlDesktop')
            $location=if($installed){try{$installed.GetValue('InstallLocation',$null,'DoNotExpandEnvironmentNames')}finally{$installed.Dispose()}}
            if(!$location){$location=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AppNetworkControl'}
        }finally{$hive.Dispose()}
        $dll=Join-Path $location 'AppNetworkControl.Core.dll'
        if(!(Test-Path -LiteralPath $dll)){throw '请先安装应用联网管控 MSI，再运行整机验收。'}
        Add-Type -Path $dll
        Full-Test
    }
}catch{$data.error=$_.Exception.Message;Write-Host $data.error}
finally{Save-Report;Write-Host ('本地验收记录  '+$report)}
if($data.Contains('error')){exit 1}
