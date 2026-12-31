function Test-MpCAInvAuth09 {
    [MaesterTest(Id='MP.CA.Inv.Auth-09',Title='Possible service accounts in the registration campaign',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Info',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary 'The registration campaign is disabled, so no account is asked to register and none can be listed.' -Evidence $campaign.Raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-10` shows the nested groups in the campaign.' }
        $users = @(Read-CAInvDirectoryUser)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'No users were returned; service-account candidates cannot be assessed.' -Evidence $campaign.Raw -Fix (Get-CAInvReadFix -Permission 'User.Read.All') }
        $agentUsers = Get-CAInvAgentUserId
        $candidates = @($users | Where-Object {
            # Only the name in front of the domain counts; an external member has the home domain in it (name_domain#EXT#).
            # Who cannot sign in, such as a room or shared mailbox, never gets the question to register.
            $_.userType -eq 'Member' -and $_.accountEnabled -ne $false -and -not $agentUsers.Contains([string]$_.id) -and
                ("$($_.userPrincipalName) $($_.displayName)" -replace '(_[^_\s]*#EXT#)?@\S*') -match '(?i)(?<!\p{L})(svc|sa-|(equip|equipment|service|shared|room|test|automation|noreply|no-reply)(?!\p{L}))'
        })
        $includeGroups = @($campaign.Include | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' } | ForEach-Object { $_.id })
        $excludeGroups = @($campaign.Exclude | Where-Object { $_.targetType -eq 'group' } | ForEach-Object { $_.id })
        $missingGroups = @()
        $direct = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups) -Direct -MissingGroupIds ([ref]$missingGroups)
        $transitive = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups)
        $includeUserSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($item in @($campaign.Include | Where-Object { $_.targetType -eq 'user' })) {
            if ($null -ne $item.id) { [void]$includeUserSet.Add([string]$item.id) }
        }
        $excludeUserSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($item in @($campaign.Exclude | Where-Object { $_.targetType -eq 'user' })) {
            if ($null -ne $item.id) { [void]$excludeUserSet.Add([string]$item.id) }
        }
        $directIncludeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $transitiveIncludeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($group in $includeGroups) {
            if ($null -ne $direct) {
                foreach ($member in @($direct[$group])) { if ($null -ne $member) { [void]$directIncludeSet.Add([string]$member) } }
            }
            if ($null -ne $transitive) {
                foreach ($member in @($transitive[$group])) { if ($null -ne $member) { [void]$transitiveIncludeSet.Add([string]$member) } }
            }
        }
        $directExcludeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $transitiveExcludeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($group in $excludeGroups) {
            if ($null -ne $direct) {
                foreach ($member in @($direct[$group])) { if ($null -ne $member) { [void]$directExcludeSet.Add([string]$member) } }
            }
            if ($null -ne $transitive) {
                foreach ($member in @($transitive[$group])) { if ($null -ne $member) { [void]$transitiveExcludeSet.Add([string]$member) } }
            }
        }
        $inScope = @(foreach ($user in $candidates) {
            if (-not $user.id) { throw 'A service-account candidate has no user ID.' }
            $userId = [string]$user.id
            $included = $campaign.AllUsers -or $includeUserSet.Contains($userId) -or $directIncludeSet.Contains($userId)
            $nestedInclude = $transitiveIncludeSet.Contains($userId)
            $excluded = $excludeUserSet.Contains($userId) -or $directExcludeSet.Contains($userId)
            $nestedOnly = -not $excluded -and $transitiveExcludeSet.Contains($userId)
            if (($included -or $nestedInclude) -and -not $excluded) {
                [pscustomobject]@{ Id = $user.id; Name = $user.userPrincipalName; NestedIncludeOnly = (-not $included -and $nestedInclude); ExcludedNestedOnly = $nestedOnly }
            }
        })
        $deletedRows = @(if ($missingGroups.Count -gt 0) {
            $deletedNames = Resolve-CAInvName -Id @($missingGroups)
            foreach ($missing in @($missingGroups | Select-Object -Unique)) {
                $label = if ($deletedNames[[string]$missing] -and $deletedNames[[string]$missing] -ne [string]$missing) { $deletedNames[[string]$missing] -replace ' \(deleted\)$', '' } else { 'Unknown group' }
                [pscustomobject]@{ Item = $label; Issue = 'Targeted group no longer exists and adds nobody' }
            }
        })
        $raw = [pscustomobject]@{ campaign = $campaign.Raw; accountsWithAServiceLikeName = $candidates; inScope = $inScope }
        $rows = @(if ($inScope.Count -gt 0) {
            $inScope | ForEach-Object {
                [pscustomobject][ordered]@{
                    Account                    = $_.Name
                    'In the campaign'          = $(if ($_.NestedIncludeOnly) { 'Through a nested group' } else { 'Yes' })
                    'Excluded only by nesting' = $(if ($_.ExcludedNestedOnly) { 'Yes' } else { 'No' })
                }
            }
        } else {
            @($candidates | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; 'In the campaign' = 'No' } })
        })
        $facts = [ordered]@{ 'Accounts found by name' = "$($candidates.Count) of $(Format-CAInvCount $users.Count 'user')." }
        if (@($inScope | Where-Object { $_.ExcludedNestedOnly }).Count -gt 0) { $facts['Nested exclusions'] = 'Microsoft does not document that an exclusion through a nested group is honored.' }
        if ($inScope.Count -gt 0) {
            $summary = "$(Format-CAInvCount $inScope.Count 'account') that $(if ($inScope.Count -eq 1) { 'looks like a service or shared account is' } else { 'look like service or shared accounts are' }), or through a nested group may be, in the registration campaign."
        }
        elseif ($candidates.Count -eq 0) {
            $summary = 'No account has a name that looks like a service or shared account, so none is in the registration campaign.'
        }
        else {
            $summary = "None of $(Format-CAInvCount $candidates.Count 'account') with a service-like name is in the registration campaign, directly or through a nested group."
        }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -UserTable $deletedRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-10` shows the nested groups in the campaign.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The registration campaign scope for service accounts could not be checked: $($_.Exception.Message)" -Expected 'The campaign, its targeted groups and the users can all be read.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All') }
}
