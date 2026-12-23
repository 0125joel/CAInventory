function Test-MpCAInvEmergency04 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-04',Title='Break-glass outside the registration campaign',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Emergency',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        $campaign = Read-CAInvRegistrationCampaign
        $state = $campaign.State
        if ($state -eq 'disabled') { return Complete-CAInvTest -Passed $true -Summary 'The registration campaign is off, so it cannot ask the emergency accounts to register a method.' -Evidence ([pscustomobject]@{ Campaign = $campaign.Raw; Accounts = $accounts }) -Fix 'Nothing to fix.' }
        $include = @($campaign.Include)
        $exclude = @($campaign.Exclude)
        # Same semantics as Auth-09: a Microsoft-managed campaign targets all users only without include targets.
        $microsoftManaged = $state -eq 'default' -and $include.Count -eq 0
        $includeGroups = @($include | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' } | ForEach-Object id)
        $excludeGroups = @($exclude | Where-Object targetType -eq group | ForEach-Object id)
        $direct = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups) -Direct
        $transitive = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups)
        $evidence = @(foreach ($account in $accounts) {
            $included = $campaign.AllUsers -or
                $account.id -in @($include | Where-Object targetType -eq user | ForEach-Object id)
            $nestedInclude = $false
            foreach ($id in $includeGroups) {
                if ($account.id -in $direct[$id]) { $included = $true }
                elseif ($account.id -in $transitive[$id]) { $nestedInclude = $true }
            }
            $excludedDirect = $account.id -in @($exclude | Where-Object targetType -eq user | ForEach-Object id)
            $excludedNested = $false
            foreach ($id in $excludeGroups) {
                if ($account.id -in $direct[$id]) { $excludedDirect = $true }
                elseif ($account.id -in $transitive[$id]) { $excludedNested = $true }
            }
            [pscustomobject]@{
                User=$account.userPrincipalName; Included=$included; NestedIncludeOnly=($nestedInclude -and -not $included)
                DirectlyExcluded=$excludedDirect; NestedExclusionOnly=($excludedNested -and -not $excludedDirect)
                Review=((-not $excludedDirect) -and ($included -or $nestedInclude))
            }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{
                User = $_.User
                'Targeted by the campaign' = [bool]($_.Included -or $_.NestedIncludeOnly)
                Excluded = if ($_.DirectlyExcluded) { 'Yes, directly' } elseif ($_.NestedExclusionOnly) { 'Only through a nested group' } else { 'No' }
            }
        })
        $raw = [pscustomobject]@{ Campaign = $campaign.Raw; Accounts = $evidence }
        $review = @($evidence | Where-Object Review -eq $true)
        if ($review.Count -gt 0) {
            $facts = [ordered]@{ Why = 'They are targeted by the campaign and not directly excluded.' }
            if ($microsoftManaged) { $facts['Campaign'] = 'Microsoft-managed: Microsoft decides whom it targets; this check treats every user as in scope.' }
            $names = @($review.User)
            $affected = @($accounts | Where-Object { $_.userPrincipalName -in $names } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            $fix = Format-CAInvFix -Goal "exclude $(Format-CAInvFixName $names) from the registration campaign." -Steps @(
                'Go to **Entra ID** > **Authentication methods** > **Registration campaign** and select **Edit**.'
                "Under the excluded users and groups, add $(Format-CAInvFixName $names) as $(if ($names.Count -eq 1) { 'a user, or a group that has it as a direct member' } else { 'users, or a group that has them as direct members' })."
                'Save and run the test again.'
            ) -WatchOut 'A nested member may not be excluded.' -Link ([ordered]@{ 'Run a registration campaign' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign' })
            return Complete-CAInvTest -Passed $false -Summary "$($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') can be asked by the $(if ($microsoftManaged) { 'Microsoft-managed ' })registration campaign to register a method." -Table $rows -Fact $facts -Expected 'The registration campaign is off, or every emergency account is directly excluded from it.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account is directly excluded from the registration campaign or not targeted by it.' -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency campaign targeting incomplete: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All') }
}
