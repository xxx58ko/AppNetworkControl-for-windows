param([string]$EngineDirectory)
$ErrorActionPreference='Stop'
if (!$EngineDirectory){$EngineDirectory=Join-Path $PSScriptRoot '..\Windows'}
. (Join-Path $EngineDirectory 'Recovery.ps1')
$checks=0
function Check([bool]$ok,[string]$why){if(!$ok){throw $why};$script:checks++}
function Row($value,$stamp){return [pscustomobject]@{Value=$value;Stamp=$stamp}}
function Init-Fixture {
    $script:live=@{'profile:Domain'=(Row 'NotConfigured' 'Domain');'profile:Private'=(Row 'Allow' 'Private');'profile:Public'=(Row 'Block' 'Public');
        'rule:A'=(Row 'True' 'shape-A');'rule:B'=(Row 'True' 'shape-B')}
    $script:leases=@{};$script:failKey='';$script:saved='';$script:consent=@();$script:denied=$false
    $script:messages=New-Object 'System.Collections.Generic.List[string]'
    $script:result=@{GlobalRisk=$false;Conflicts=@()}
}
$store=@{Read={param($key)$script:live[$key]};Save={$script:saved=ConvertTo-Json $script:leases -Depth 8 -Compress};
    Write={param($key,$value)if($key -ceq $script:failKey){throw ('injected '+$key)};$script:live[$key].Value=$value}}
$enumerate={
    if($script:denied){throw 'injected discovery denial'}
    foreach($name in 'A','B'){if($script:live['rule:'+$name].Value -ceq 'True'){
        [pscustomobject]@{Name=$name;Writable=($name -eq 'A');Stamp=$script:live['rule:'+$name].Stamp}}}
}
function Switch-Fixture($mode,$operation){
    Invoke-AncMode ([pscustomobject]@{Mode=$mode;Operation=$operation;Approved=@($script:consent)}) $script:leases $store $enumerate $script:result $script:messages
}
Init-Fixture
Switch-Fixture Whitelist Apply
Check ($live['profile:Domain'].Value -ceq 'Block' -and $live['profile:Private'].Value -ceq 'Block') 'Default-deny all profiles'
Check ($leases.Count -eq 2 -and !$leases.ContainsKey('profile:Public')) 'Initially blocked profile stays unaffiliated'
Check ($result.Conflicts.Count -eq 2 -and $live['rule:A'].Value -ceq 'True') 'Refusal keeps conflicts'
$consent=@([pscustomobject]@{Name='A';Stamp='shape-A'},[pscustomobject]@{Name='B';Stamp='shape-B'})
Switch-Fixture Whitelist Apply
Check ($leases.ContainsKey('rule:A') -and $live['rule:A'].Value -ceq 'False') 'Approved rule disabled'
Check (!$leases.ContainsKey('rule:B') -and $result.Conflicts.Count -eq 1 -and $messages.Count -ge 1) 'Managed rule remains in report'
Switch-Fixture Blacklist Apply
Check ($live['profile:Domain'].Value -ceq 'NotConfigured' -and $live['profile:Private'].Value -ceq 'Allow') 'Restored actual initial values'
Check ($leases.Count -eq 0 -and $live['rule:A'].Value -ceq 'True' -and $live['profile:Public'].Value -ceq 'Block') 'Restored only owned mutations'
Init-Fixture
$consent=@([pscustomobject]@{Name='A';Stamp='stale'})
$failKey='profile:Private'
Switch-Fixture Whitelist Apply
Check ($result.GlobalRisk -and $live['profile:Private'].Value -ceq 'Allow' -and $live['profile:Domain'].Value -ceq 'Block') 'Partial profile failure is visible'
Check ($live['rule:A'].Value -ceq 'True') 'Stale consent rejected'
$failKey='';$denied=$true
Switch-Fixture Whitelist Apply
Check ($live['profile:Private'].Value -ceq 'Block' -and $messages.Contains('injected discovery denial')) 'Conflict lookup failure does not cancel the requested switch'
$live['profile:Private'].Value='NotConfigured'
Switch-Fixture Blacklist Clean
Check ($live['profile:Private'].Value -ceq 'NotConfigured' -and $leases.ContainsKey('profile:Private') -and !$leases.ContainsKey('profile:Domain')) 'Uninstall cleanup leaves externally modified state and its recovery record'
# Test the exact same rule ownership functions used in the worker, with mock cmdlets only.
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $EngineDirectory 'Firewall.ps1'),[ref]$null,[ref]$null)
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Ensure-Own','Drop-Own'},$true)){
    . ([scriptblock]::Create($f.Extent.Text))
}
$owned=@{};$group='AppNetworkControlDesktop.0A47CE2F';$fake=@{};$intent=$false
function Save-State {$script:intent=$true}
function Exact-Rule([string]$n){$script:fake[$n]}
function Shape($r){return $r.FixtureStamp}
function New-NetFirewallRule {
    param($PolicyStore,$Name,$DisplayName,$Description,$Group,$Enabled,$Direction,$Action,$Profile,$RemoteAddress,$Program,$ErrorAction)
    if(!$script:intent){throw 'No prior ownership journal'}
    $script:fake[$Name]=[pscustomobject]@{Name=$Name;Group=$Group;Description=$Description;Enabled=$Enabled;FixtureStamp='created';Program=$Program}
}
function Remove-NetFirewallRule {
    [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
    process{$script:fake.Remove($InputObject.Name)}
}
$name='ANC-'+('F'*32);$rule=[pscustomobject]@{Name=$name;Action='Block';Kind='Program';Value='C:\example\program.exe';AddressSide='Remote';Addresses=@('Any');AppId=([guid]::NewGuid().ToString())}
$fake[$name]=[pscustomobject]@{Name=$name;Group='foreign';Description='foreign';Enabled='True';FixtureStamp='foreign'}
$refused=$false;try {Ensure-Own $rule}catch{$refused=$true}
Check ($refused -and $owned.Count -eq 0 -and $fake[$name].Group -ceq 'foreign') 'Foreign name collision is never adopted'
$fake.Clear();Ensure-Own $rule;Ensure-Own $rule
Check ($owned.Count -eq 1 -and $fake.Count -eq 1 -and $owned[$name].Tag -ceq $fake[$name].Description) 'Idempotent verified creation'
$fake[$name].FixtureStamp='changed';$refused=$false;try{Drop-Own $name}catch{$refused=$true}
Check ($refused -and $owned.Count -eq 1 -and $fake.Count -eq 1) 'Externally modified own rule is preserved'
$fake[$name].FixtureStamp='created';Drop-Own $name
Check ($owned.Count -eq 0 -and $fake.Count -eq 0) 'Removal verified and ownership entry cleared'
"PASS: $checks isolated mode, conflict, cleanup and rule-ownership checks."
