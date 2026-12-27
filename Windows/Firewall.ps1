$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
. (Join-Path $PSScriptRoot 'Recovery.ps1')
$group = 'AppNetworkControlDesktop.0A47CE2F'
$machine = $null
$script:journalKey = $null
$owned = @{}
$leases = @{}
$messages = New-Object 'System.Collections.Generic.List[string]'
$risk = New-Object 'System.Collections.Generic.List[string]'
$result = [ordered]@{Ok=$true;GlobalRisk=$false;Messages=@();Conflicts=@();AtRisk=@()}
function Save-State {
    $snapshot = @{Schema=1;Owned=$owned;Leases=$leases} | ConvertTo-Json -Compress -Depth 10
    $script:journalKey.SetValue('Recovery', $snapshot, [Microsoft.Win32.RegistryValueKind]::String)
    $script:journalKey.Flush()
}
function Hash-Text([string]$text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','') }
    finally { $sha.Dispose() }
}
function Exact-Rule([string]$name) {
    # Read by instance ID; filter again before changing anything.
    $escaped = [Management.Automation.WildcardPattern]::Escape($name)
    try { $rows = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $escaped -ErrorAction Stop | Where-Object Name -CEQ $name) }
    catch {
        if ($_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound) { return $null }
        throw
    }
    if ($rows.Count -gt 1) { throw "同名规则不唯一 $name" }
    if ($rows.Count) { return $rows[0] }
    return $null
}
function Shape($rule) {
    $parts = New-Object 'System.Collections.Generic.List[object]'
    $filters = @(
        $rule
        ($rule | Get-NetFirewallApplicationFilter)
        ($rule | Get-NetFirewallServiceFilter)
        ($rule | Get-NetFirewallAddressFilter)
        ($rule | Get-NetFirewallPortFilter)
        ($rule | Get-NetFirewallInterfaceFilter)
        ($rule | Get-NetFirewallInterfaceTypeFilter)
        ($rule | Get-NetFirewallSecurityFilter)
    )
    foreach ($filter in $filters) {
        $map = [ordered]@{Class=$filter.CimClass.CimClassName}
        foreach ($field in ($filter.CimInstanceProperties | Sort-Object Name)) {
            if ($field.Name -in 'Enabled','Status','StatusCode','PrimaryStatus','EnforcementStatus','HealthState',
                'CommunicationStatus','DetailedStatus','InstallDate','OperatingStatus','OperationalStatus','TimeOfLastStateChange','PSComputerName') { continue }
            $v = $field.Value
            if ($v -is [Array]) { $v = @($v | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive) }
            elseif ($null -ne $v) { $v = [string]$v }
            $map[$field.Name] = $v
        }
        $parts.Add($map)
    }
    return Hash-Text (ConvertTo-Json -InputObject $parts.ToArray() -Depth 6 -Compress)
}
function Current([string]$ref) {
    if ($ref.StartsWith('profile:')) {
        $name = $ref.Substring(8)
        if ($name -cnotin 'Domain','Private','Public') { throw '未知网络配置文件' }
        $v = Get-NetFirewallProfile -PolicyStore PersistentStore -Name $name
        return [pscustomobject]@{Stamp=$name;Value=[string]$v.DefaultOutboundAction}
    }
    if (!$ref.StartsWith('rule:')) { throw '未知恢复对象' }
    $rule = Exact-Rule $ref.Substring(5)
    if ($null -eq $rule) { return $null }
    return [pscustomobject]@{Stamp=(Shape $rule);Value=[string]$rule.Enabled}
}
function Change([string]$ref,[string]$v) {
    if ($ref.StartsWith('profile:')) {
        $name=$ref.Substring(8)
        if ($name -cnotin 'Domain','Private','Public' -or $v -cnotin 'Block','Allow','NotConfigured') { throw '未知网络配置值' }
        Set-NetFirewallProfile -PolicyStore PersistentStore -Name $name -DefaultOutboundAction $v -ErrorAction Stop
    } else {
        if (!$ref.StartsWith('rule:') -or $v -cnotin 'True','False') { throw '无效规则操作' }
        $rule=Exact-Rule $ref.Substring(5)
        if ($null -eq $rule) { throw '规则已移除' }
        $rule | Set-NetFirewallRule -Enabled $v -ErrorAction Stop
    }
}
$store=@{Read={param($id) Current $id};Write={param($id,$v) Change $id $v};Save={Save-State}}
function Conflicts {
    try {$rows=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -Enabled True -Direction Outbound -Action Allow)}
    catch {if ($_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound) {return};throw}
    foreach($item in $rows) {
        if ($owned.ContainsKey([string]$item.Name) -and $item.Group -ceq $group) { continue }
        $af=$item | Get-NetFirewallApplicationFilter
        $sf=$item | Get-NetFirewallServiceFilter
        # A normal unscoped allow rule may affect future applications. Include it in the preview.
        $program=[Environment]::ExpandEnvironmentVariables([string]$af.Program)
        $package=[string]$af.Package
        $service=[string]$sf.Service
        # Fully permitted targets do not conflict. A constrained existing allow for a LAN-only
        # application stays in the conservative preview because its interface/remote scope may differ.
        $matches=$false
        foreach($want in $request.Rules) {
            if ($want.Action -ne 'Allow' -or $want.Interface -or @($want.Addresses)[0] -ne 'Any') {continue}
            if (($want.Kind -eq 'Program' -and $program -ieq $want.Value) -or
                ($want.Kind -eq 'Package' -and $package -ieq $want.Value) -or
                ($want.Kind -eq 'Service' -and $service -ieq $want.Value)) {$matches=$true;break}
        }
        if($matches){continue}
        $writable=([string]$item.PolicyStoreSourceType -eq 'Local')
        $stamp=''
        if($writable -and ($request.Operation -eq 'Preview' -or $approvalsByName.ContainsKey([string]$item.Name))) {
            $local=Exact-Rule ([string]$item.Name)
            if($null -eq $local -or [string]$local.Direction -ne 'Outbound' -or [string]$local.Action -ne 'Allow'){$writable=$false}
            else {$stamp=Shape $local}
        }
        [pscustomobject]@{Name=[string]$item.Name;Title=[string]$item.DisplayName;Program=$program;Package=$package;
            Service=$service;Source=[string]$item.PolicyStoreSourceType;Writable=$writable;Stamp=$stamp}
    }
}
function Ensure-Own($rule) {
    $n=[string]$rule.Name
    if ($n -cnotmatch '^ANC-[A-F0-9]{32}$' -or $rule.Action -cnotin 'Allow','Block' -or
        $rule.Kind -cnotin 'Program','Service','Package' -or !$rule.Value -or $rule.Value -eq 'Any' -or
        $rule.AddressSide -cnotin 'Remote','Local' -or @($rule.Addresses).Count -eq 0) {throw '无效的应用专用规则'}
    if ($rule.Kind -eq 'Program' -and (![IO.Path]::IsPathRooted($rule.Value) -or [IO.Path]::GetExtension($rule.Value) -ine '.exe')) {throw '规则缺少完整 EXE 路径'}
    if ($rule.Kind -eq 'Package' -and $rule.Value -notmatch '^S-1-15-2-(\d+-){6}\d+$') {throw '无效的程序包 SID'}
    $record=$owned[$n]
    $live=Exact-Rule $n
    if ($null -eq $record) {
        if ($null -ne $live) {throw "已有同名规则，未接管 $n"}
        $record=[pscustomobject]@{App=$rule.AppId;Tag=([guid]::NewGuid().ToString('D'));Stamp=''}
        $owned[$n]=$record
        Save-State
    }
    if ($null -eq $live) {
        $params=@{PolicyStore='PersistentStore';Name=$n;DisplayName=$n;Description=$record.Tag;Group=$group;
            Enabled='True';Direction='Outbound';Action=$rule.Action;Profile='Any';ErrorAction='Stop'}
        $params[$rule.Kind]=[string]$rule.Value
        $params[([string]$rule.AddressSide+'Address')]=[string[]]@($rule.Addresses)
        if ($rule.Interface) {$params.InterfaceAlias=[string]$rule.Interface}
        $null=New-NetFirewallRule @params
        $live=Exact-Rule $n
    }
    if ($null -eq $live -or $live.Group -cne $group -or $live.Description -cne $record.Tag -or [string]$live.Enabled -ne 'True') {throw "规则身份或启用状态不符 $n"}
    $stamp=Shape $live
    if ($record.Stamp -and $record.Stamp -cne $stamp) {throw "本工具规则已被外部修改 $n"}
    if (!$record.Stamp) {$record.Stamp=$stamp;Save-State}
}
function Drop-Own([string]$n) {
    $record=$owned[$n]
    $live=Exact-Rule $n
    if($null -ne $live) {
        if($live.Group -cne $group -or $live.Description -cne $record.Tag -or
          ($record.Stamp -and (Shape $live) -cne $record.Stamp)) {throw "保留被其他来源更改的规则 $n"}
        $live | Remove-NetFirewallRule -ErrorAction Stop
        if($null -ne (Exact-Rule $n)){throw "规则仍存在 $n"}
    }
    $owned.Remove($n)
    Save-State
}
try {
    $encoded=[Console]::ReadLine()
    $request=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded)) | ConvertFrom-Json
    if($request.Operation -cnotin 'Preview','Inspect','Apply','Clean' -or $request.Mode -cnotin 'Blacklist','Whitelist'){throw '未知策略请求'}
    if((Get-Service -Name MpsSvc).Status -ne 'Running'){throw 'Windows Defender 防火墙服务未运行。可在 services.msc 中启动。'}
    $approvalsByName=@{}
    foreach($item in $request.Approved){$approvalsByName[[string]$item.Name]=$true}
    Import-Module (Join-Path $PSHOME 'Modules\NetSecurity\NetSecurity.psd1') -ErrorAction Stop
    $machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
    if($request.Operation -in 'Preview','Inspect'){$script:journalKey=$machine.OpenSubKey('SOFTWARE\AppNetworkControlDesktop')}
    else{$script:journalKey=$machine.CreateSubKey('SOFTWARE\AppNetworkControlDesktop')}
    if($null -ne $script:journalKey){$saved=$script:journalKey.GetValue('Recovery',$null);if($saved){
        $j=$saved|ConvertFrom-Json
        if($j.Schema -ne 1){throw '无法识别恢复记录，已停止写入'}
        foreach($prop in $j.Owned.PSObject.Properties){$owned[$prop.Name]=$prop.Value}
        foreach($prop in $j.Leases.PSObject.Properties){$leases[$prop.Name]=$prop.Value}
    }}
    if($request.Operation -eq 'Preview'){$result.Conflicts=@(Conflicts)}
    else {
        $wanted=@{}; $newRulesOk=$true
        if($request.Operation -eq 'Inspect') {
            foreach($rule in $request.Rules){
                $wanted[$rule.Name]=$true
                $record=$owned[[string]$rule.Name];$live=Exact-Rule ([string]$rule.Name)
                if(!$record -or !$live -or $live.Description -cne $record.Tag -or (Shape $live) -cne $record.Stamp){
                    $risk.Add([string]$rule.AppId);$messages.Add("持久规则内容未通过核对 $($rule.Name)")
                }
            }
            if($request.Mode -eq 'Whitelist'){$result.Conflicts=@(Conflicts)}
        } else {
        if($request.Operation -eq 'Apply') {
            foreach($rule in @($request.Rules | Sort-Object @{Expression={if($_.Action -eq 'Block'){0}else{1}}})) {
                $wanted[$rule.Name]=$true
                try {Ensure-Own $rule} catch {$newRulesOk=$false;$risk.Add([string]$rule.AppId);$messages.Add($_.Exception.Message)}
            }
        }
        Invoke-AncMode $request $leases $store {Conflicts} $result $messages
        if(($request.Operation -eq 'Clean' -or $newRulesOk) -and !$result.GlobalRisk) {
            foreach($n in @($owned.Keys)){if(!$wanted.ContainsKey($n)){
                try{Drop-Own $n}catch{$risk.Add([string]$owned[$n].App);$messages.Add($_.Exception.Message)}
            }}
        }
        }
        if($request.Operation -in 'Apply','Inspect') {
            if(!$newRulesOk){$result.GlobalRisk=$true;$messages.Add('部分新规则写入失败，旧规则可能仍然生效。')}
            $policy=New-Object -ComObject HNetCfg.FwPolicy2
            try {
                foreach($profileBit in 1,2,4) {
                    if(($policy.CurrentProfileTypes -band $profileBit) -eq 0){continue}
                    if(!$policy.FirewallEnabled($profileBit)){$messages.Add('当前配置文件的防火墙已关闭');$result.GlobalRisk=$true}
                    $profileName=@{1='Domain';2='Private';4='Public'}[$profileBit]
                    $effective=Get-NetFirewallProfile -PolicyStore ActiveStore -Name $profileName
                    if([string]$effective.AllowLocalFirewallRules -eq 'False'){
                        $messages.Add("组织策略禁止合并本地规则 $profileName");$result.GlobalRisk=$true
                    }
                    if($request.Mode -eq 'Whitelist' -and $policy.DefaultOutboundAction($profileBit) -ne 0){
                        $messages.Add('当前配置文件的有效默认出站策略未变为阻止');$result.GlobalRisk=$true
                    }
                }
                if($policy.LocalPolicyModifyState -ne 0){$messages.Add('本地规则可能受组织策略覆盖');$result.GlobalRisk=$true}
            } finally {$null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($policy)}
            if($wanted.Count) {
                $active=@{}
                foreach($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True | Where-Object Group -CEQ $group)){
                    if($owned.ContainsKey([string]$r.Name) -and $r.Description -ceq $owned[[string]$r.Name].Tag){$active[[string]$r.Name]=[string]$r.Action}
                }
                foreach($rule in $request.Rules){if($active[[string]$rule.Name] -cne [string]$rule.Action){$risk.Add([string]$rule.AppId);$messages.Add("活动规则库未匹配 $($rule.Name)")}}
            }
        }
    }
} catch {$result.Ok=$false;$result.GlobalRisk=$true;$messages.Add($_.Exception.Message)}
finally {if($null -ne $script:journalKey){$script:journalKey.Dispose()};if($null -ne $machine){$machine.Dispose()}}
$result.Messages=@($messages|Select-Object -Unique)
$result.AtRisk=@($risk|Select-Object -Unique)
if($result.Messages.Count -or $result.AtRisk.Count -or $result.GlobalRisk){$result.Ok=$false}
[Console]::WriteLine(($result|ConvertTo-Json -Compress -Depth 8))
