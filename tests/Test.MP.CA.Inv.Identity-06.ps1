function Test-MpCAInvIdentity06 {
    [MaesterTest(Id='MP.CA.Inv.Identity-06',Title='Every CA exclusion group has at least two owners',Product='entra',Feature='groups',Area='identity-lifecycle',ResourceType='Group',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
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
                    $group = @(Read-CAInvGraph -Uri "groups/$id`?`$select=id,displayName,onPremisesSyncEnabled,mailEnabled,groupTypes" -ApiVersion v1.0)
                }
                catch {
                    if (-not (Test-CAInvGraphNotFound $_)) { throw }
                    $missing.Add($id)
                    continue
                }
                if ($group.Count -ne 1) { throw "Excluded group $id did not resolve." }
                # Learn: Graph does not return owners of synced groups and of groups managed in Exchange.
                if ($group[0].onPremisesSyncEnabled -eq $true) {
                    [pscustomobject]@{ Id=$id; Name=$group[0].displayName; OwnerCount=$null; NotReturned='Synced from on-premises, owner not available in Graph' }
                    continue
                }
                if ($group[0].mailEnabled -eq $true -and @($group[0].groupTypes) -notcontains 'Unified') {
                    [pscustomobject]@{ Id=$id; Name=$group[0].displayName; OwnerCount=$null; NotReturned='Managed in Exchange, owner not available in Graph' }
                    continue
                }
                $owners = @(Read-CAInvGraph -Uri "groups/$id/owners?`$select=id" -ApiVersion v1.0)
                [pscustomobject]@{ Id=$id; Name=$group[0].displayName; OwnerCount=$owners.Count; NotReturned='' }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $readable = @($evidence | Where-Object { -not $_.NotReturned })
        $notReturned = @($evidence | Where-Object { $_.NotReturned })
        $notReturnedRows = @($notReturned | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.NotReturned } })
        $notReturnedNote = if ($notReturned.Count -gt 0) { " $(Format-CAInvCount $notReturned.Count 'excluded group') could not be checked, because Graph does not return $(if ($notReturned.Count -eq 1) { 'its' } else { 'their' }) owners." } else { '' }
        $deletedRows = @()
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id @($missing) -Max 50
            $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Owners = 'Group no longer exists' } })
        }
        $deletedNote = if ($missing.Count -gt 0) { " $(Format-CAInvCount $missing.Count 'other excluded group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." } else { '' }
        if ($readable.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from enabled policies no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so ownership cannot be checked. MP.CA.Inv.Foundation-05 reports them." -Table $deletedRows
        }
        if ($readable.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Owners not available in Graph' -Summary "Graph does not return the owners of any group excluded from enabled policies, so ownership cannot be checked.$deletedNote" -Table @($notReturnedRows + $deletedRows)
        }
        $noOwner = @($readable | Where-Object OwnerCount -lt 2)
        if ($noOwner.Count -gt 0) {
            $rows = @(@($noOwner | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.OwnerCount } }) + $notReturnedRows + $deletedRows)
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $noOwner.Count 'group') excluded from enabled policies $(if ($noOwner.Count -eq 1) { 'has' } else { 'have' }) fewer than two owners, so one person or nobody watches who is in $(if ($noOwner.Count -eq 1) { 'it' } else { 'them' }) and skips those policies.$notReturnedNote$deletedNote$(Format-CAInvUnreadNote -Reasons $unread -Singular 'excluded group' -Plural 'excluded groups')" -Table $rows -Expected 'Every group excluded from an enabled policy has at least two owners (Microsoft Learn).' -AffectedObjects @($noOwner | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Groups -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        # Learn: Graph does not return the owners of these groups, so they are not proven to have fewer than two.
        if ($notReturned.Count -gt 0) { return Complete-CAInvTest -Skipped -SkipReason 'Owners not available in Graph' -Summary "$(Format-CAInvCount $notReturned.Count 'excluded group') could not be checked, because Graph does not return $(if ($notReturned.Count -eq 1) { 'its' } else { 'their' }) owners. The other $(Format-CAInvCount $readable.Count 'group') $(if ($readable.Count -eq 1) { 'has' } else { 'have' }) at least two owners.$deletedNote" -Table @(@($readable | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.OwnerCount } }) + $notReturnedRows + $deletedRows) }
        $rows = @(@($readable | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.OwnerCount } }) + $notReturnedRows + $deletedRows)
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $readable.Count 'group') excluded from enabled policies $(if ($readable.Count -eq 1) { 'has' } else { 'have' }) at least two owners.$deletedNote" -Table $rows -AffectedObjects @($readable | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Groups -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA exclusion-group ownership incomplete: $($_.Exception.Message)" }
}
