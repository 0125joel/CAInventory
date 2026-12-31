function Test-MpCAInvAuth10 {
    [MaesterTest(Id='MP.CA.Inv.Auth-10',Title='Nested groups in the registration campaign',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Group',Severity='Info',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'The registration campaign is off.' -Evidence $campaign.Raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-09` lists the service-like accounts in the campaign.' }
        $targets = @(@($campaign.Include) + @($campaign.Exclude) | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' })
        if ($targets.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'The campaign targets no groups, so there are no nested members to check.' -Evidence $campaign.Raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-09` lists the service-like accounts in the campaign.' }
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
        $includeIds = @(@($campaign.Include) | ForEach-Object { [string]$_.id })
        $excludeIds = @(@($campaign.Exclude) | ForEach-Object { [string]$_.id })
        $raw = [pscustomobject]@{
            campaign      = $campaign.Raw
            deletedGroups = $deletedIds
            groups        = @(foreach ($id in $existingTargets) {
                    [pscustomobject]@{ id = $id; directMembers = @($direct[$id]).Count; nestedOnlyMembers = @($transitive[$id] | Where-Object { $_ -notin @($direct[$id]) }) }
                })
        }
        # The table of today: the groups that have members only through nested groups, and the groups that no longer exist.
        $rows = @($nested | ForEach-Object {
                $id = [string]$_.GroupId
                [pscustomobject]@{
                    Group                 = $groupName[$id]
                    'In the campaign'     = $(if ($id -in $includeIds -and $id -in $excludeIds) { 'Included and excluded' } elseif ($id -in $excludeIds) { 'Excluded' } else { 'Included' })
                    'Members only through nested groups' = $_.NestedMembers
                }
            })
        $facts = [ordered]@{}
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
            $facts['Effect'] = ($effect -join ' ')
            $summary = 'No existing group is targeted, so there are no nested members to check.'
        }
        elseif ($nested.Count -gt 0) {
            $summary = "$(Format-CAInvCount $nested.Count 'targeted group has' 'targeted groups have') members only through nested groups. Microsoft does not list nested groups as supported for the registration campaign."
        }
        else {
            $summary = "No targeted group has members only through nested groups ($(Format-CAInvCount $existingTargets.Count 'group') checked)."
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -UserTable $deletedRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-09` lists the service-like accounts in the campaign.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The memberships of the campaign's groups could not be checked: $($_.Exception.Message)" -Expected 'The campaign and the memberships of its targeted groups can be read.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'Group.Read.All') }
}
