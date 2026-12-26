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
        if ($groupIds.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No group is excluded from a policy that is on.' -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix 'Nothing to fix: no group is excluded from a policy that is on.' }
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
        $notReturnedNote = if ($notReturned.Count -gt 0) { "$(Format-CAInvCount $notReturned.Count 'excluded group') could not be checked, because Graph does not return $(if ($notReturned.Count -eq 1) { 'its' } else { 'their' }) owners." } else { '' }
        $deletedRows = @()
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id @($missing) -Max 50
            $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Owners = 'Group no longer exists' } })
        }
        $deletedNote = if ($missing.Count -gt 0) { "$(Format-CAInvCount $missing.Count 'other excluded group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." } else { '' }
        if ($readable.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        $facts = [ordered]@{}
        if ($deletedNote) { $facts['Deleted groups'] = $deletedNote }
        $raw = @([pscustomobject]@{ groups = $evidence; deletedGroups = @($missing); policies = @(Get-CAInvPolicyEvidence @($policies | Where-Object { $_.state -eq 'enabled' })) })
        $hiddenFix = Format-CAInvFix -Goal 'make the owners of the excluded groups checkable.' -Steps @(
            'For a group from on-premises Active Directory or Exchange, write down who is responsible. The check keeps listing that group.'
            'Or use a cloud security group with at least two owners for the exclusion instead.'
        ) -Link ([ordered]@{ 'Manage groups and group membership' = 'https://learn.microsoft.com/en-us/entra/fundamentals/how-to-manage-groups' })
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from policies that are on no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so there are no owners to check." -Table $deletedRows -Fact ([ordered]@{ 'Reported by' = 'MP.CA.Inv.Foundation-05 reports deleted groups.' }) -Evidence $raw -Fix 'Nothing to fix here: there is no group left to check. `MP.CA.Inv.Foundation-05` shows how to clean up the references.'
        }
        if ($readable.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Owners not available in Graph' -Summary "Graph does not return the owners of any excluded group, so ownership cannot be checked." -Table @($notReturnedRows + $deletedRows) -Fact $facts -Evidence $raw -Fix $hiddenFix
        }
        # The policies that exclude a group, so the reader knows what its members skip.
        function Get-ExcludingName($Policies, $Id) {
            @($Policies | Where-Object { $_.state -eq 'enabled' -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @()) -contains $Id } | ForEach-Object displayName | Sort-Object) -join ', '
        }
        $noOwner = @($readable | Where-Object OwnerCount -lt 2)
        if ($noOwner.Count -gt 0) {
            $rows = @(@($noOwner | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.OwnerCount; 'Excluded from' = Get-ExcludingName $policies $_.Id } }) + @(@($notReturnedRows + $deletedRows) | ForEach-Object { [pscustomobject]@{ Group = $_.Group; Owners = $_.Owners; 'Excluded from' = '' } }))
            if ($notReturnedNote) { $facts['Owners not returned'] = $notReturnedNote }
            $unreadNote = Format-CAInvUnreadNote -Reasons $unread -Singular 'excluded group' -Plural 'excluded groups'
            if ($unreadNote) { $facts['Not checked'] = $unreadNote.Trim() }
            $groupNames = Format-CAInvFixName @($noOwner | Sort-Object Name | ForEach-Object Name)
            $fix = Format-CAInvFix -Goal "give $groupNames at least two owners." -Steps @(
                "Go to **Entra ID** > **Groups** > **All groups** and open $groupNames."
                'Select **Owners** > **Add owners** and add people until there are at least two. Choose people who can decide who may skip the policy.'
                'Let the owners check the current members and remove who no longer belongs there. In a dynamic group they do that through its rule.'
            ) -WatchOut 'An owner can add members, and so let people skip the policy. Only in a restricted management administrative unit the administrators of that unit do this, not the owners. `MP.CA.Inv.Identity-08` checks how the group is protected.' -Link ([ordered]@{ 'Manage groups and group membership' = 'https://learn.microsoft.com/en-us/entra/fundamentals/how-to-manage-groups' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $noOwner.Count 'group') excluded from policies that are on $(if ($noOwner.Count -eq 1) { 'has' } else { 'have' }) fewer than two owners." -Table $rows -Fact $facts -Expected 'Every group excluded from an enabled policy has at least two owners (Microsoft Learn).' -AffectedObjects @($noOwner | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Groups -Evidence $raw -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $rows = @(@($readable | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Owners = $_.OwnerCount } }) + $notReturnedRows + $deletedRows)
        # Learn: Graph does not return the owners of these groups, so they are not proven to have fewer than two.
        if ($notReturned.Count -gt 0) { return Complete-CAInvTest -Skipped -SkipReason 'Owners not available in Graph' -Summary "$(Format-CAInvCount $notReturned.Count 'excluded group') could not be checked; the other $(Format-CAInvCount $readable.Count 'group') $(if ($readable.Count -eq 1) { 'has' } else { 'have' }) at least two owners." -Table $rows -Fact ([ordered]@{ 'Owners not returned' = $notReturnedNote; 'Deleted groups' = $deletedNote }) -Evidence $raw -Fix $hiddenFix }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $readable.Count 'group') excluded from policies that are on $(if ($readable.Count -eq 1) { 'has' } else { 'have' }) at least two owners." -Table $rows -Fact $facts -AffectedObjects @($readable | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } }) -AffectedObjectType Groups -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA exclusion-group ownership incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Group.Read.All') }
}
