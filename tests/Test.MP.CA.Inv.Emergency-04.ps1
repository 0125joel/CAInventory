function Test-MpCAInvEmergency04 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-04',Title='Break-glass and registration campaign',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Emergency',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess campaign targeting.' }
        $policies = @(Read-CAInvGraph -Uri 'policies/authenticationMethodsPolicy' -ApiVersion v1.0)
        if ($policies.Count -ne 1) { throw 'Authentication methods policy was not returned.' }
        $campaign = Get-CAInvProperty -InputObject $policies[0] -Path 'registrationEnforcement.authenticationMethodsRegistrationCampaign' -Default $null
        if (-not $campaign) { throw 'Registration campaign configuration absent from the policy response.' }
        $state = [string](Get-CAInvProperty -InputObject $campaign -Path 'state' -Default '')
        if ($state -eq 'disabled') { return Complete-CAInvTest -Passed $true -Summary 'Registration campaign is explicitly disabled; it cannot nudge the configured emergency accounts.' -Evidence $campaign }
        if ($state -notin @('enabled','default')) { throw "Unknown registration campaign state: $state." }
        $include = @(Get-CAInvProperty -InputObject $campaign -Path 'includeTargets' -Default @())
        $exclude = @(Get-CAInvProperty -InputObject $campaign -Path 'excludeTargets' -Default @())
        $includeGroups = @($include | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' } | ForEach-Object id)
        $excludeGroups = @($exclude | Where-Object targetType -eq group | ForEach-Object id)
        $direct = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups) -Direct
        $transitive = Read-CAInvIdentityMembership -GroupIds @($includeGroups + $excludeGroups)
        $evidence = @(foreach ($account in $accounts) {
            $included = $state -eq 'default' -or 'all_users' -in @($include.id) -or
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
        if (@($evidence | Where-Object Review -eq $true).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Emergency accounts may be nudged by the campaign. Direct user/group exclusion wins over inclusion; nested membership behavior is undocumented. Default means Microsoft-managed, effectively on for all users. Proof-up blocking remains method/flow dependent, not a proven gap.' -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'Every configured emergency account is directly excluded or outside measured campaign targeting. This does not approve any other registration flow.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency campaign targeting incomplete: $($_.Exception.Message)" }
}
