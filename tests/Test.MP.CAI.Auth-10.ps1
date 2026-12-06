function Test-MpCaiAuth10 {
    [MaesterTest(Id='MP.CAI.Auth-10',Title='Nested members of campaign-targeted groups',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CaiRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CaiTest -Skipped -Summary 'The registration campaign is disabled.' }
        $targets = @(@($campaign.Include) + @($campaign.Exclude) | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' })
        if ($targets.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'The campaign has no group targets to check for nested membership.' }
        $ids = @($targets | ForEach-Object { $_.id } | Sort-Object -Unique)
        $missingDirect = @()
        $missingTransitive = @()
        $direct = Read-CaiIdentityMembership -GroupIds $ids -Direct -MissingGroupIds ([ref]$missingDirect)
        $transitive = Read-CaiIdentityMembership -GroupIds $ids -MissingGroupIds ([ref]$missingTransitive)
        $nested = @(foreach ($id in $ids) {
            $members = @($transitive[$id] | Where-Object { $_ -notin @($direct[$id]) })
            if ($members.Count -gt 0) { [pscustomobject]@{ GroupId = $id; NestedMembers = $members.Count } }
        })
        if ($missingDirect.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($missingDirect.Count) campaign-targeted group(s) no longer exist and could not be assessed: $($missingDirect -join ', '). Remaining groups with nested-only members: $($nested.Count)." -Evidence $nested
        }
        if ($nested.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Campaign handling of nested group members is not documented; validate the targeted groups.' -Evidence $nested
        }
        Complete-CaiTest -Passed $true -Summary "No nested-only members were found in $($ids.Count) targeted groups."
    }
    catch { Complete-CaiTest -Investigate -Summary "Campaign group memberships could not be assessed: $($_.Exception.Message)" }
}
