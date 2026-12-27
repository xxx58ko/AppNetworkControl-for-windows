param([string]$EngineDirectory)
$ErrorActionPreference='Stop'
if (!$EngineDirectory){$EngineDirectory=Join-Path $PSScriptRoot '..\Windows'}
. (Join-Path $EngineDirectory 'Recovery.ps1')
$checks=0
function Assert([bool]$condition,[string]$reason){if(!$condition){throw $reason};$script:checks++}
$script:records=@{};$script:live=@{};$script:writes=0;$script:failWrite=$false;$script:failSave=$false;$script:onWrite=$false
$store=@{
    Read={param($id) $script:live[$id]};
    Write={param($id,$value)
        if($script:failWrite){throw 'injected write failure'}
        if(!$script:saved.Contains($id)){throw 'change without durable intent'}
        $script:writes++; $script:live[$id].Value=$value
        if($script:onWrite){$script:live[$id].Stamp='external'}
    };
    Save={if($script:failSave){throw 'injected persistence failure'};$script:saved=ConvertTo-Json $script:records -Depth 6 -Compress}
}
function Reset-Fixture {
    $script:records=@{};$script:live=@{};$script:writes=0;$script:failWrite=$false;$script:failSave=$false
    $script:onWrite=$false;$script:saved='{}'
    $script:live['profile:Public']=[pscustomobject]@{Value='NotConfigured';Stamp='Public'}
    $script:live['rule:stub']=[pscustomobject]@{Value='True';Stamp='original'}
}
function Reload-Journal {
    $script:records=@{}
    foreach($p in ($script:saved|ConvertFrom-Json).PSObject.Properties){$script:records[$p.Name]=$p.Value}
}
function Expect-Failure([scriptblock]$code){$failed=$false;try{& $code}catch{$failed=$true};Assert $failed 'Expected a failure'}
Reset-Fixture
Set-AncLease $records 'profile:Public' 'Block' '' $store
Set-AncLease $records 'rule:stub' 'False' 'original' $store
Assert ($writes -eq 2 -and $records.Count -eq 2) 'Two independent writes'
Set-AncLease $records 'profile:Public' 'Block' '' $store
Assert ($writes -eq 2) 'Idempotent apply'
Reload-Journal
Restore-AncLease $records 'profile:Public' $store
Assert ($live['profile:Public'].Value -eq 'NotConfigured') 'Original unset value preserved'
$live['rule:stub'].Stamp='different-filter'
Expect-Failure { Restore-AncLease $records 'rule:stub' $store }
Assert ($live['rule:stub'].Value -eq 'False' -and $records.Count -eq 1) 'Altered foreign filter preserved'
$live['rule:stub'].Stamp='original'
Restore-AncLease $records 'rule:stub' $store
Assert ($live['rule:stub'].Value -eq 'True' -and !$records.Count) 'Retry completed'
Reset-Fixture
$failSave=$true
Expect-Failure {Set-AncLease $records 'rule:stub' 'False' 'original' $store}
Assert ($writes -eq 0 -and $live['rule:stub'].Value -eq 'True') 'Refused to write without saved intent'
Reset-Fixture
$failWrite=$true
Expect-Failure {Set-AncLease $records 'rule:stub' 'False' 'original' $store}
Assert ($records['rule:stub'].Stage -eq 'Pending') 'Intent survives partial failure'
Reload-Journal
$failWrite=$false
Set-AncLease $records 'rule:stub' 'False' 'original' $store
Assert ($writes -eq 1) 'Retry from before-write crash'
$records['rule:stub'].Stage='Pending'; & $store.Save
Reload-Journal
Set-AncLease $records 'rule:stub' 'False' 'original' $store
Assert ($writes -eq 1 -and $records['rule:stub'].Stage -eq 'Applied') 'Retry from after-write crash'
$live['rule:stub'].Value='True'
Expect-Failure {Set-AncLease $records 'rule:stub' 'False' 'original' $store}
Restore-AncLease $records 'rule:stub' $store
Assert ($writes -eq 1 -and !$records.Count) 'External restoration not overwritten'
Reset-Fixture
Expect-Failure {Set-AncLease $records 'rule:stub' 'False' 'old-preview' $store}
Assert ($writes -eq 0 -and !$records.Count) 'Stale consent rejected'
$onWrite=$true
Expect-Failure {Set-AncLease $records 'rule:stub' 'False' 'original' $store}
Assert ($records['rule:stub'].Stage -eq 'Pending') 'Divergent readback is not success'
$live.Remove('rule:stub')
Expect-Failure {Restore-AncLease $records 'rule:stub' $store}
Assert ($records.Count -eq 1) 'Missing external rule has recoverable status'
Reset-Fixture
$live['profile:Public'].Value='Block'
Set-AncLease $records 'profile:Public' 'Block' '' $store
Assert (!$records.Count -and $writes -eq 0) 'Pre-existing desired state is not ours to undo'
Write-Output "PASS: $checks rollback assertions against an isolated store."
