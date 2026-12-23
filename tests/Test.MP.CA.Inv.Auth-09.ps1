function Test-MpCAInvAuth09 {
    [MaesterTest(Id='MP.CA.Inv.Auth-09',Title='Possible service accounts in the registration campaign reviewed',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='User',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CAInvTest -Skipped -Summary 'The registration campaign is disabled.' }
        $users = @(Read-CAInvIdentityUser)
        if ($users.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No users were returned; service-account candidates cannot be assessed.' }
        $candidates = @($users | Where-Object {
            $_.userType -eq 'Member' -and
                "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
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
        $deletedNote = if ($deletedRows.Count -gt 0) { " $(Format-CAInvCount $deletedRows.Count 'targeted group') no longer exist$(if ($deletedRows.Count -eq 1) { 's' }) and add$(if ($deletedRows.Count -eq 1) { 's' }) nobody to the campaign." } else { '' }
        if ($inScope.Count -gt 0) {
            $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Auth-09'
            function Test-Accepted($item) { $accepted.Names.Contains([string]$item.Id) -or $accepted.Names.Contains([string]$item.Name) }
            $open = @($inScope | Where-Object { -not (Test-Accepted $_) })
            $acceptedCount = $inScope.Count - $open.Count
            $rows = @(@($inScope | ForEach-Object {
                $row = [ordered]@{
                    Item  = $_.Name
                    Issue = $(if ($_.NestedIncludeOnly) { 'In scope through a nested group' } else { 'In scope of the campaign' }) + $(if ($_.ExcludedNestedOnly) { '; excluded only through a nested group, which Microsoft does not document as honored' } else { '' })
                }
                if ($acceptedCount -gt 0) { $row['Accepted'] = if (Test-Accepted $_) { 'Yes' } else { 'No' } }
                [pscustomobject]$row
            }) + $deletedRows)
            if ($open.Count -eq 0) {
                return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $inScope.Count 'account') with a name that looks like a service or shared account $(if ($inScope.Count -eq 1) { 'is' } else { 'are' }) in the registration campaign, and you accepted $(if ($inScope.Count -eq 1) { 'it' } else { 'each of them' }) in CAInventory.AcceptedFindings.$deletedNote$($accepted.Note)" -Table $rows -Evidence $inScope
            }
            $affected = @($open | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.Name } })
            $acceptedNote = if ($acceptedCount -gt 0) { " $(Format-CAInvCount $acceptedCount 'other account') that you accepted in CAInventory.AcceptedFindings $(if ($acceptedCount -eq 1) { 'is' } else { 'are' }) not counted." } else { '' }
            $summary = "$(Format-CAInvCount $open.Count 'account') with a name that looks like a service or shared account $(if ($open.Count -eq 1) { 'is' } else { 'are' }) in the registration campaign, or may be through nested groups. When such an account signs in interactively, it is asked to register a method it may not be able to keep.$acceptedNote$deletedNote$($accepted.Note)"
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'Service and shared accounts are excluded from the campaign, as an excluded user or a direct member of an excluded group.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $inScope
        }
        # Package 5 (decision 2026-12-19): a name pattern never proves that no such account is in the campaign; a person must confirm it.
        $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Auth-09'
        $found = if ($candidates.Count -eq 0) { 'No account has a name that looks like a service or shared account.' }
            else { "No account with a name that looks like a service or shared account is in the registration campaign ($(Format-CAInvCount $candidates.Count 'account') checked)." }
        if ($confirmation.Valid) {
            return Complete-CAInvTest -Passed $true -Summary "$found A person confirmed on $($confirmation.Date) that no service or shared account is in the campaign. The confirmation is valid until $($confirmation.Expires).$deletedNote" -Table $deletedRows
        }
        Complete-CAInvTest -Investigate -Summary "$found A name does not prove that there is no service or shared account in the campaign. Confirm it.$deletedNote$($confirmation.Note)" -Table $deletedRows -Expected 'A person confirmed that no service or shared account is in the registration campaign, recorded in CAInventory.ManualConfirmations.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The registration campaign scope for service accounts could not be checked: $($_.Exception.Message)" -Expected 'The campaign, its targeted groups and the users can all be read.' }
}
