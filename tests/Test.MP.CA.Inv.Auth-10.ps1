function Test-MpCAInvAuth10 {
    [MaesterTest(Id='MP.CA.Inv.Auth-10',Title='No nested groups in the registration campaign',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Group',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -Summary 'The registration campaign is off.' }
        $targets = @(@($campaign.Include) + @($campaign.Exclude) | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' })
        if ($targets.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'The campaign targets no groups, so there are no nested members to check.' }
        $ids = @($targets | ForEach-Object { $_.id } | Sort-Object -Unique)
        $missingDirect = @()
        $missingTransitive = @()
        $direct = Read-CAInvIdentityMembership -GroupIds $ids -Direct -MissingGroupIds ([ref]$missingDirect)
        $transitive = Read-CAInvIdentityMembership -GroupIds $ids -MissingGroupIds ([ref]$missingTransitive)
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
        $deletedNote = if ($deletedIds.Count -gt 0) { " $(Format-CAInvCount $deletedIds.Count 'targeted group') no longer exist$(if ($deletedIds.Count -eq 1) { 's' }) and add$(if ($deletedIds.Count -eq 1) { 's' }) nobody." } else { '' }
        if ($existingTargets.Count -eq 0) {
            # Included and excluded groups are both checked here, so say which side the deleted groups were on.
            $includeIds = @(@($campaign.Include) | ForEach-Object { [string]$_.id })
            $deletedIncluded = @($deletedIds | Where-Object { [string]$_ -in $includeIds })
            $deletedExcluded = @($deletedIds | Where-Object { [string]$_ -notin $includeIds })
            $effect = @()
            if ($deletedIncluded.Count -gt 0) {
                $effect += if ($includeIds -contains 'all_users') { "$(Format-CAInvCount $deletedIncluded.Count 'included group') no longer exist$(if ($deletedIncluded.Count -eq 1) { 's' }); the campaign still reaches all users." } else { "Every included group has been deleted, so the campaign reaches nobody." }
            }
            if ($deletedExcluded.Count -gt 0) {
                $effect += "$(Format-CAInvCount $deletedExcluded.Count 'excluded group') no longer exist$(if ($deletedExcluded.Count -eq 1) { 's' }), so $(if ($deletedExcluded.Count -eq 1) { 'it excludes' } else { 'they exclude' }) nobody: the people they were meant to keep out are in the campaign."
            }
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups targeted' -Summary "No existing group is targeted, so there are no nested members to check. $($effect -join ' ') Remove the deleted groups from the campaign or replace them with existing ones." -Table $deletedRows
        }
        if ($nested.Count -gt 0) {
            $rows = @(@($nested | ForEach-Object { [pscustomobject]@{ Group = $groupName[[string]$_.GroupId]; Issue = "$(Format-CAInvCount $_.NestedMembers 'member') only through nested groups" } }) + $deletedRows)
            $affected = @($nested | ForEach-Object { [pscustomobject]@{ id = $_.GroupId; displayName = $groupName[[string]$_.GroupId] } })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $nested.Count 'targeted group has' 'targeted groups have') members only through nested groups. Microsoft does not list nested groups as supported for the registration campaign, so do not count on them being included or excluded.$deletedNote" -Table $rows -Expected 'Everyone the campaign should reach or leave out is a direct member of a targeted group, or is targeted as a user.' -AffectedObjects $affected -AffectedObjectType Groups -Evidence $nested
        }

        Complete-CAInvTest -Passed $true -Summary "No targeted group has members only through nested groups ($(Format-CAInvCount $existingTargets.Count 'group') checked).$deletedNote" -Table $deletedRows
    }
    catch { Complete-CAInvTest -Investigate -Summary "The memberships of the campaign's groups could not be checked: $($_.Exception.Message)" -Expected 'The campaign and the memberships of its targeted groups can be read.' }
}
