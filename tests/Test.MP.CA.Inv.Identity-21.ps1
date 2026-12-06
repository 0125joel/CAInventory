function Test-MpCAInvIdentity21 {
    [MaesterTest(Id='MP.CA.Inv.Identity-21',Title='MFA for guests and external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1078.004',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-guests-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        # The two B2B collaboration types are the ones invited guests and converted members have. Direct connect,
        # service provider and internal guest users are rarer and are not required here.
        $required = @('b2bCollaborationGuest', 'b2bCollaborationMember')
        $covering = [System.Collections.Generic.List[object]]::new()
        $partial = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $policies) {
            if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { continue }
            if (-not ((Test-CAInvPolicyRequiresMfa -Policy $policy) -or (Test-CAInvPolicyBlocks -Policy $policy))) { continue }
            $include = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            $includeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
            $includeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGuestsOrExternalUsers.externalTenants.membershipKind' -Default '')
            $reachesGuests = $include -contains 'All' -or $include -contains 'GuestsOrExternalUsers' -or $includeTypes.Count -gt 0
            if (-not $reachesGuests) { continue }
            # 'All' and 'GuestsOrExternalUsers' reach every guest type of every tenant; a type list needs both required types for all tenants.
            $fullyIncluded = $include -contains 'All' -or $include -contains 'GuestsOrExternalUsers' -or
                (@($required | Where-Object { $_ -notin $includeTypes }).Count -eq 0 -and $includeKind -eq 'all')

            $excludeTypes = @(([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
            $excludeKind = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind' -Default '')
            $excludedAll = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) -contains 'GuestsOrExternalUsers' -or
                (@($required | Where-Object { $_ -in $excludeTypes }).Count -gt 0 -and $excludeKind -eq 'all')
            $excludedSome = @($required | Where-Object { $_ -in $excludeTypes }).Count -gt 0

            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $excludedApps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.excludeApplications' -Default @())
            # Conditions that only apply the policy in part of the sign-ins leave the other sign-ins without MFA.
            $narrowed = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.signInRiskLevels' -Default @()).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.userRiskLevels' -Default @()).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.includePlatforms' -Default @()).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.excludeLocations' -Default @()).Count -gt 0 -or
                (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.locations.includeLocations' -Default @()) | Where-Object { $_ -ne 'All' }).Count -gt 0 -or
                [bool](Get-CAInvProperty -InputObject $policy -Path 'conditions.devices.deviceFilter.rule' -Default '')

            if ($excludedAll) { continue }
            if ($fullyIncluded -and -not $excludedSome -and $apps -contains 'All' -and $excludedApps.Count -eq 0 -and -not $narrowed) { $covering.Add($policy) }
            else { $partial.Add($policy) }
        }
        if ($covering.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$($covering.Count) enabled policies require MFA (or block) for guests and external users on all resources: $($required -join ', ') of all tenants, no exclusion of those types." -Evidence $covering
        }
        if ($partial.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires MFA (or blocks) for all guests on all resources. $($partial.Count) enabled policies cover part of the guests or sign-ins only (some guest types or tenants, an app, location, platform, device or risk condition)." -Evidence $partial
        }
        Complete-CAInvTest -Passed $false -Summary "No enabled policy requires MFA (or blocks) for guests and external users on all resources among $($policies.Count) policies. Report-only and disabled policies do not count." -Evidence @()
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest MFA coverage could not be assessed: $($_.Exception.Message)" }
}
