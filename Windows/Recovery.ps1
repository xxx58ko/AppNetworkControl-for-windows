# The same conditional write/recovery code is used with Windows and with the in-memory test store.
function Set-AncLease($Entries, [string]$Key, [string]$Desired, [string]$ConsentStamp, $Store) {
    $live = & $Store.Read $Key
    if ($null -eq $live) { throw "对象已不存在 $Key" }
    if ($ConsentStamp -and $ConsentStamp -cne $live.Stamp) { throw "对象在确认后发生变化 $Key" }
    $entry = $Entries[$Key]
    if ($null -ne $entry) {
        if ($live.Stamp -cne $entry.Stamp) { throw "对象在登记后被其他来源修改 $Key" }
        if ($live.Value -ceq $entry.After) {
            if ($entry.Stage -ne 'Applied') { $entry.Stage = 'Applied'; & $Store.Save }
            return
        }
        if ($entry.Stage -ne 'Pending' -or $live.Value -cne $entry.Before) {
            throw "保留外部更改 $Key"
        }
    } else {
        if ($live.Value -ceq $Desired) { return }
        $entry = [pscustomobject]@{Before=$live.Value;After=$Desired;Stamp=$live.Stamp;Stage='Pending'}
        $Entries[$Key] = $entry
        & $Store.Save
    }
    $again = & $Store.Read $Key
    if ($null -eq $again -or $again.Stamp -cne $entry.Stamp -or $again.Value -cne $entry.Before) { throw "写入前状态已变化 $Key" }
    & $Store.Write $Key $entry.After
    $after = & $Store.Read $Key
    if ($null -eq $after -or $after.Value -cne $entry.After -or $after.Stamp -cne $entry.Stamp) { throw "写入后未能核实 $Key" }
    $entry.Stage = 'Applied'
    & $Store.Save
}
function Restore-AncLease($Entries, [string]$Key, $Store) {
    $entry = $Entries[$Key]
    if ($null -eq $entry) { return }
    $live = & $Store.Read $Key
    if ($null -eq $live -or $live.Stamp -cne $entry.Stamp) { throw "对象已移除或内容已改变，保留恢复记录 $Key" }
    if ($live.Value -cne $entry.Before) {
        if ($live.Value -cne $entry.After) { throw "保留外部更改 $Key" }
        & $Store.Write $Key $entry.Before
        $check = & $Store.Read $Key
        if ($null -eq $check -or $check.Value -cne $entry.Before -or $check.Stamp -cne $entry.Stamp) { throw "恢复后未能核实 $Key" }
    }
    $Entries.Remove($Key)
    & $Store.Save
}

# Used by the real firewall worker and by the isolated whole-mode integration tests.
function Invoke-AncMode($Request,$Leases,$Store,[scriptblock]$FindConflicts,$Result,$Messages) {
    if ($Request.Operation -eq 'Apply' -and $Request.Mode -eq 'Whitelist') {
        $before=@()
        if (@($Request.Approved).Count) {
            try {$before=@(& $FindConflicts)} catch {$Messages.Add($_.Exception.Message);$Result.GlobalRisk=$true}
        }
        foreach ($approval in $Request.Approved) {
            $candidates=@($before|Where-Object {$_.Name -ceq $approval.Name -and $_.Writable -and $_.Stamp -ceq $approval.Stamp})
            if ($candidates.Count -ne 1) {$Messages.Add("允许规则已变化或不可编辑 $($approval.Name)");continue}
            try {Set-AncLease $Leases ('rule:'+$approval.Name) 'False' $approval.Stamp $Store}
            catch {$Messages.Add($_.Exception.Message)}
        }
        foreach ($profile in 'Domain','Private','Public') {
            try {Set-AncLease $Leases ('profile:'+$profile) 'Block' '' $Store}
            catch {$Messages.Add($_.Exception.Message);$Result.GlobalRisk=$true}
        }
        try {$Result.Conflicts=@(& $FindConflicts)} catch {$Messages.Add($_.Exception.Message);$Result.GlobalRisk=$true}
    } else {
        foreach ($id in @($Leases.Keys | Sort-Object)) {
            try {Restore-AncLease $Leases $id $Store} catch {$Messages.Add($_.Exception.Message);$Result.GlobalRisk=$true}
        }
    }
}
