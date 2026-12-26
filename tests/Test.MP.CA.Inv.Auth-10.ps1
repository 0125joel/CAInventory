function Test-MpCAInvAuth10 {
    [MaesterTest(Id='MP.CA.Inv.Auth-10',Title='No nested groups in the registration campaign',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Group',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -Summary 'The registration campaign is off.' -Evidence $campaign.Raw -Fix 'Nothing to fix: the campaign is off.' }
        $targets = @(@($campaign.Include) + @($campaign.Exclude) | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' })
        if ($targets.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'The campaign targets no groups, so there are no nested members to check.' -Evidence $campaign.Raw -Fix 'Nothing to fix: the campaign targets no groups.' }
        $ids = @($targets | ForEach-Object { $_.id } | Sort-Object -Unique)
        $missingDirect = @()
        $missingTransitive = @()
        $direct = Read-CAInvIdentityMembership -GroupIds $ids -Direct -MissingGroupIds ([ref]$missingDirect) -WithType
        $transitive = Read-CAInvIdentityMembership -GroupIds $ids -MissingGroupIds ([ref]$missingTransitive) -WithType
        # A nested group is itself listed as a member. Only the people in it matter here. The kept lists are shared, so new ones are made.
        foreach ($members in $direct, $transitive) {
            foreach ($id in $ids) { $members[$id] = @($members[$id] | Where-Object { $_.type -ne '#microsoft.graph.group' } | ForEach-Object { [string]$_.id }) }
        }
        $nested = @(foreach ($id in $ids) {
            $members = @($transitive[$id] | Where-Object { $_ -notin @($direct[$id]) })
            if ($members.Count -gt 0) { [pscustomobject]@{ GroupId = $id; NestedMembers = $members.Count } }
        })
        $deletedIds = @(@($missingDirect) + @($missingTransitive) | Sort-Object -Unique)
        $existingTargets = @($ids | Where-Object { $_ -notin $deletedIds })
        $names = Resolve-CAInvName -Id @(@($nested | ForEach-Object { $_.GroupId }) + $deletedIds)
        $groupName = @{}
        foreach ($groupId in @(@($nested | ForEach-Object { $_.GroupId }) + $deletedIds)) {
            $groupName[[string]$groupId] = if ($names[[string]$groupId] -and $names[[string]$groupId] -ne [string]$groupId) { $names[[string]$groupId] -replace ' \(deleted\)$', '' } else { 'Unknown group' }
        }
        $deletedRows = @($deletedIds | ForEach-Object { [pscustomobject]@{ Group = $groupName[[string]$_]; Issue = 'Group no longer exists; remove it from the campaign' } })
        $link = [ordered]@{ 'Run a registration campaign' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign' }
        $where = 'Go to **Entra ID** > **Authentication methods** > **Registration campaign** and select **Edit**.'
        $includeIds = @(@($campaign.Include) | ForEach-Object { [string]$_.id })
        $excludeIds = @(@($campaign.Exclude) | ForEach-Object { [string]$_.id })
        $raw = [pscustomobject]@{
            campaign      = $campaign.Raw
            deletedGroups = $deletedIds
            groups        = @(foreach ($id in $existingTargets) {
                    [pscustomobject]@{ id = $id; directMembers = @($direct[$id]).Count; nestedOnlyMembers = @($transitive[$id] | Where-Object { $_ -notin @($direct[$id]) }) }
                })
        }
        if ($existingTargets.Count -eq 0) {
            # Included and excluded groups are both checked here, so say which side the deleted groups were on.
            $deletedIncluded = @($deletedIds | Where-Object { [string]$_ -in $includeIds })
            $deletedExcluded = @($deletedIds | Where-Object { [string]$_ -notin $includeIds })
            $effect = @()
            if ($deletedIncluded.Count -gt 0) {
                $effect += if ($includeIds -contains 'all_users') { "$(Format-CAInvCount $deletedIncluded.Count 'included group') no longer exist$(if ($deletedIncluded.Count -eq 1) { 's' }); the campaign still reaches all users." } else { "Every included group has been deleted, so the campaign reaches nobody." }
            }
            if ($deletedExcluded.Count -gt 0) {
                $effect += "$(Format-CAInvCount $deletedExcluded.Count 'excluded group') no longer exist$(if ($deletedExcluded.Count -eq 1) { 's' }), so $(if ($deletedExcluded.Count -eq 1) { 'it excludes' } else { 'they exclude' }) nobody: the people they were meant to keep out are in the campaign."
            }
            $fix = Format-CAInvFix -Goal 'remove the deleted groups from the campaign, or replace them.' -Steps @(
                $where
                'Remove the groups that the table names, or select existing groups in their place.'
            ) -WatchOut 'Look at the excluded groups first. Someone who should be left out may be asked to register now.' -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups targeted' -Summary 'No existing group is targeted, so there are no nested members to check.' -Table $deletedRows -Fact ([ordered]@{ 'Effect' = ($effect -join ' ') }) -Evidence $raw -Fix $fix
        }
        if ($nested.Count -gt 0) {
            $rows = @($nested | ForEach-Object {
                    $id = [string]$_.GroupId
                    [pscustomobject]@{
                        Group                 = $groupName[$id]
                        'In the campaign'     = $(if ($id -in $includeIds -and $id -in $excludeIds) { 'Included and excluded' } elseif ($id -in $excludeIds) { 'Excluded' } else { 'Included' })
                        'Members only through nested groups' = $_.NestedMembers
                    }
                })
            $affected = @($nested | ForEach-Object { [pscustomobject]@{ id = $_.GroupId; displayName = $groupName[[string]$_.GroupId] } })
            $names = Format-CAInvFixName @($rows | ForEach-Object Group)
            $fix = Format-CAInvFix -Goal "give $names only direct members, or target the nested groups themselves." -Steps @(
                'Open the group and add the nested members as direct members.'
                'Or target the nested groups instead: go to **Entra ID** > **Authentication methods** > **Registration campaign**, select **Edit**, add them and remove the parent group.'
                $(if ($deletedIds.Count -gt 0) { 'Remove the deleted groups from the campaign.' })
                'Run the test again.'
            ) -WatchOut 'Look at the excluded groups first. Someone who should be left out, such as an emergency account, may be asked to register.', 'When you remove a parent group, its direct members drop out too.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $nested.Count 'targeted group has' 'targeted groups have') members only through nested groups. Microsoft does not list nested groups as supported for the registration campaign." -Table $rows -UserTable $deletedRows -Expected 'Everyone the campaign should reach or leave out is a direct member of a targeted group, or is targeted as a user.' -AffectedObjects $affected -AffectedObjectType Groups -Evidence $raw -Fix $fix
        }

        Complete-CAInvTest -Passed $true -Summary "No targeted group has members only through nested groups ($(Format-CAInvCount $existingTargets.Count 'group') checked)." -Table $deletedRows -Evidence $raw -Fix $(if ($deletedIds.Count -gt 0) { 'Nothing to fix for this check. Remove the deleted groups that the table names from the campaign.' } else { 'Nothing to fix.' })
    }
    catch { Complete-CAInvTest -Investigate -Summary "The memberships of the campaign's groups could not be checked: $($_.Exception.Message)" -Expected 'The campaign and the memberships of its targeted groups can be read.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Group.Read.All') }
}
