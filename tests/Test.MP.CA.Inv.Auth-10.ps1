function Test-MpCAInvAuth10 {
    [MaesterTest(Id='MP.CA.Inv.Auth-10',Title='Nested members of campaign-targeted groups',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Group',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -Summary 'The registration campaign is disabled.' }
        $targets = @(@($campaign.Include) + @($campaign.Exclude) | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' })
        if ($targets.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'The campaign has no group targets to check for nested membership.' }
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
        $deletedNote = if ($deletedIds.Count -gt 0) { " $($deletedIds.Count) targeted group(s) no longer exist and contribute no members: $($deletedIds -join ', ')." } else { '' }
        if ($existingTargets.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups targeted' -Summary "All campaign-targeted groups have been deleted and should be removed from the registration campaign.$deletedNote"
        }
        if ($nested.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Campaign handling of nested group members is not documented; validate the targeted groups.$deletedNote" -Evidence $nested
        }

        Complete-CAInvTest -Passed $true -Summary "No nested-only members were found in $($existingTargets.Count) existing targeted groups.$deletedNote"
    }
    catch { Complete-CAInvTest -Investigate -Summary "Campaign group memberships could not be assessed: $($_.Exception.Message)" }
}
