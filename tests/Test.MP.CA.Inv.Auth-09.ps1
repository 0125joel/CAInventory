function Test-MpCAInvAuth09 {
    [MaesterTest(Id='MP.CA.Inv.Auth-09',Title='Possible service accounts in the registration campaign reviewed',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -Summary 'The registration campaign is disabled.' -Evidence $campaign.Raw -Fix 'Nothing to fix: the campaign is off, so no account is asked to register.' }
        $users = @(Read-CAInvDirectoryUser)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No users were returned; service-account candidates cannot be assessed.' -Evidence $campaign.Raw -Fix (Get-CAInvReadFix -Permission 'User.Read.All') }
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
        $link = [ordered]@{ 'Run a registration campaign' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign' }
        $where = 'Go to **Entra ID** > **Authentication methods** > **Registration campaign**, select **Edit** and exclude it as a user, or as a direct member of an excluded group.'
        $today = 'yyyy-MM-dd'
        if ($inScope.Count -gt 0) {
            $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Auth-09'
            function Test-Accepted($item) { $accepted.Names.Contains([string]$item.Id) -or $accepted.Names.Contains([string]$item.Name) }
            $open = @($inScope | Where-Object { -not (Test-Accepted $_) })
            $acceptedCount = $inScope.Count - $open.Count
            $rows = @($inScope | ForEach-Object {
                $row = [ordered]@{
                    Account                   = $_.Name
                    'In the campaign'         = $(if ($_.NestedIncludeOnly) { 'Through a nested group' } else { 'Yes' })
                    'Excluded only by nesting' = $(if ($_.ExcludedNestedOnly) { 'Yes' } else { 'No' })
                }
                if ($acceptedCount -gt 0) { $row['Accepted'] = if (Test-Accepted $_) { 'Yes' } else { 'No' } }
                [pscustomobject]$row
            })
            $facts = [ordered]@{}
            if (@($inScope | Where-Object { $_.ExcludedNestedOnly }).Count -gt 0) { $facts['Nested exclusions'] = 'Microsoft does not document that an exclusion through a nested group is honored.' }
            $invalid = ([string]$accepted.Note).Trim()
            if ($open.Count -eq 0) {
                $facts['Accepted'] = "You accepted $(if ($inScope.Count -eq 1) { 'it' } else { 'each of them' }) in CAInventory.AcceptedFindings."
                $facts['Accepted entries'] = $invalid
                return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $inScope.Count 'account') that $(if ($inScope.Count -eq 1) { 'looks like a service or shared account is' } else { 'look like service or shared accounts are' }) in the registration campaign, $(if ($inScope.Count -eq 1) { 'and accepted' } else { 'all accepted' })." -Table $rows -UserTable $deletedRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
            }
            $affected = @($open | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } })
            if ($acceptedCount -gt 0) { $facts['Accepted'] = "$(Format-CAInvCount $acceptedCount 'other account') that you accepted in CAInventory.AcceptedFindings $(if ($acceptedCount -eq 1) { 'is' } else { 'are' }) not counted." }
            $facts['Accepted entries'] = $invalid
            $summary = "$(Format-CAInvCount $open.Count 'account') that $(if ($open.Count -eq 1) { 'looks like a service or shared account is' } else { 'look like service or shared accounts are' }), or may be, in the registration campaign."
            $fix = Format-CAInvFix -Goal "exclude $(Format-CAInvFixName @($open | ForEach-Object Name)) from the campaign, or accept it as a person's own account." -Steps @(
                'Decide for each account in the table whether a person can answer a request to register a method.'
                "**Service or shared account:** $where"
                "**Account of one person:** add ``MP.CA.Inv.Auth-09|<user principal name>=$today`` to ``CAInventory.AcceptedFindings``."
                "When no such account is left in the campaign, add ``MP.CA.Inv.Auth-09=$today`` to ``CAInventory.ManualConfirmations``."
            ) -WatchOut 'A nested member of an excluded group may not be excluded.' -Link $link
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -UserTable $deletedRows -Fact $facts -Expected 'Service and shared accounts are excluded from the campaign, as an excluded user or a direct member of an excluded group.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        # Package 5 (decision 2026-12-19): a name pattern never proves that no such account is in the campaign; a person must confirm it.
        $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Auth-09'
        $found = if ($candidates.Count -eq 0) { 'No account has a name that looks like a service or shared account.' }
            else { "None of $(Format-CAInvCount $candidates.Count 'account') with a service-like name is in the campaign." }
        $checked = @($candidates | ForEach-Object { [pscustomobject]@{ Account = $_.userPrincipalName; 'In the campaign' = 'No' } })
        $facts = [ordered]@{ 'Accounts found by name' = "$($candidates.Count) of $(Format-CAInvCount $users.Count 'user')." }
        if ($confirmation.Valid) {
            $facts['Confirmation'] = "Valid until $($confirmation.Expires)."
            return Complete-CAInvTest -Passed $true -Summary "$found A person confirmed on $($confirmation.Date) that no service or shared account is in it." -Table $checked -UserTable $deletedRows -Fact $facts -Evidence $raw -Fix 'Nothing to fix.'
        }
        # The hint how to record a review is in the fix; here only why an entry does not count.
        $facts['Confirmation'] = (([string]$confirmation.Note) -replace ' To record a completed review.*$', '').Trim()
        $fix = Format-CAInvFix -Goal 'confirm that no service or shared account is in the campaign.' -Steps @(
            'Think of the service and shared accounts that you know. A name check can miss them.'
            "**One is in the campaign:** $where"
            "**None is:** add ``MP.CA.Inv.Auth-09=$today``, with the date of your check, to ``CAInventory.ManualConfirmations``. It is valid for 365 days."
            'Run the test again.'
        ) -Link $link
        Complete-CAInvTest -Investigate -Summary "$found A name does not prove that there is none. Confirm it." -Table $checked -UserTable $deletedRows -Fact $facts -Expected 'A person confirmed that no service or shared account is in the registration campaign.' -Evidence $raw -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The registration campaign scope for service accounts could not be checked: $($_.Exception.Message)" -Expected 'The campaign, its targeted groups and the users can all be read.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All') }
}
