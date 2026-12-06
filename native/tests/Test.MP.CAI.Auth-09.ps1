function Test-MpCaiAuth09 {
    [MaesterTest(Id='MP.CAI.Auth-09',Title='Service account within the registration campaign',Severity='Medium',Service='Graph',Product='entra',LongRunning=$true,Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CaiRegistrationCampaign
        if ($campaign.State -eq 'disabled') { return Complete-CaiTest -Skipped -Summary 'The registration campaign is disabled.' }
        $users = @(Read-CaiIdentityUser)
        if ($users.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No users were returned; service-account candidates cannot be assessed.' }
        $candidates = @($users | Where-Object {
            $_.userType -eq 'Member' -and
                "$($_.userPrincipalName) $($_.displayName)" -match '(?i)\b(svc|service|sa-|admin-svc|shared|room|equip|test|automation|noreply|no-reply)\b'
        })
        $includeGroups = @($campaign.Include | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' } | ForEach-Object { $_.id })
        $excludeGroups = @($campaign.Exclude | Where-Object { $_.targetType -eq 'group' } | ForEach-Object { $_.id })
        $missingGroups = @()
        $direct = Read-CaiIdentityMembership -GroupIds @($includeGroups + $excludeGroups) -Direct -MissingGroupIds ([ref]$missingGroups)
        $transitive = Read-CaiIdentityMembership -GroupIds @($includeGroups + $excludeGroups)
        $missingNote = if ($missingGroups.Count -gt 0) { " $($missingGroups.Count) targeted group(s) no longer exist and contribute no members: $($missingGroups -join ', ')." } else { '' }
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
        if ($inScope.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($inScope.Count) name-heuristic service/shared candidates are in or potentially in campaign scope. Account purpose and nested targeting require review.$missingNote" -Evidence $inScope
        }
        if ($missingGroups.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "No candidates were found in campaign scope, but the campaign targets deleted groups, so its real scope is uncertain.$missingNote"
        }
        Complete-CaiTest -Passed $true -Summary "No recognized service/shared account candidates were found in campaign scope (direct or via nested groups) among $($candidates.Count) name-heuristic candidates; the heuristic is not exhaustive."
    }
    catch { Complete-CaiTest -Investigate -Summary "Service-account campaign scope could not be assessed: $($_.Exception.Message)" }
}
