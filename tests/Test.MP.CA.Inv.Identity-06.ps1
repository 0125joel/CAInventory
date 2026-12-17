function Test-MpCAInvIdentity06 {
    [MaesterTest(Id='MP.CA.Inv.Identity-06',Title='CA exclusion group without an owner',Product='entra',Feature='groups',Area='identity-lifecycle',ResourceType='Group',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $groupIds = @(@(foreach ($policy in $policies) {
            if ($policy.state -eq 'enabled') { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() }
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($groupIds.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No groups are excluded from enabled CA policies.' }
        $missing = [System.Collections.Generic.List[string]]::new()
        # An item that could not be read never hides a gap in the others.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($id in $groupIds) {
            try {
                try {
                    $group = @(Read-CAInvGraph -Uri "groups/$id`?`$select=id,displayName" -ApiVersion v1.0)
                }
                catch {
                    if (-not (Test-CAInvGraphNotFound $_)) { throw }
                    $missing.Add($id)
                    continue
                }
                if ($group.Count -ne 1) { throw "Excluded group $id did not resolve." }
                $owners = @(Read-CAInvGraph -Uri "groups/$id/owners?`$select=id" -ApiVersion v1.0)
                [pscustomobject]@{ Id=$id; Name=$group[0].displayName; OwnerCount=$owners.Count }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $deletedRows = @()
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id @($missing) -Max 50
            $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Owners = 'Group no longer exists' } })
        }
        $deletedNote = if ($missing.Count -gt 0) { " $(Format-CAInvCount $missing.Count 'other excluded group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." } else { '' }
        if ($evidence.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from enabled policies no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so ownership cannot be checked. MP.CA.Inv.Foundation-05 reports them." -Table $deletedRows
        }
        $noOwner = @($evidence | Where-Object OwnerCount -eq 0)
        if ($noOwner.Count -gt 0) {
            $rows = @(@($noOwner | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = 0 } }) + $deletedRows)
            $verb = if ($noOwner.Count -eq 1) { 'has' } else { 'have' }
            $who = if ($noOwner.Count -eq 1) { 'it' } else { 'them' }
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $noOwner.Count 'group') excluded from enabled policies $verb no owner, so nobody is accountable for who is in $who.$deletedNote$(Format-CAInvUnreadNote -Reasons $unread -Singular 'excluded group' -Plural 'excluded groups')" -Table $rows -Expected 'Every group that a policy excludes has at least one owner who is accountable for its members.' -AffectedObjects @($noOwner | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Groups -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $rows = @(@($evidence | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.OwnerCount } }) + $deletedRows)
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'group') excluded from enabled policies $(if ($evidence.Count -eq 1) { 'has' } else { 'have' }) an owner.$deletedNote" -Table $rows -AffectedObjects @($evidence | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Groups -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA exclusion-group ownership incomplete: $($_.Exception.Message)" }
}
