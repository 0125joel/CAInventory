function Test-MpCAInvGovern01 {
    [MaesterTest(Id='MP.CA.Inv.Govern-01',Title='Exclusion surface',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Govern',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/conditional-access-exclusion',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $signals = @(foreach ($policy in $policies) {
            if ($policy.state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) {
                throw 'A Conditional Access policy has an unknown state.'
            }
            $users = Get-CAInvProperty $policy 'conditions.users'
            $apps = Get-CAInvProperty $policy 'conditions.applications'
            if (-not $users -or -not $apps) { throw 'A Conditional Access policy has incomplete user or application conditions.' }
            $excludedUsers = @(Get-CAInvProperty $users 'excludeUsers' @())
            $excludedGroups = @(Get-CAInvProperty $users 'excludeGroups' @())
            $excludedRoles = @(Get-CAInvProperty $users 'excludeRoles' @())
            $excludedApps = @(Get-CAInvProperty $apps 'excludeApplications' @() | Where-Object { $_ -and $_ -ne 'Office365' })
            $included = @(Get-CAInvProperty $users 'includeUsers' @())
            $appIncludes = @(Get-CAInvProperty $apps 'includeApplications' @())
            $stepUps = @(Get-CAInvProperty $apps 'includeAuthenticationContextClassReferences' @()) +
                @(Get-CAInvProperty $apps 'includeUserActions' @())
            $stepUpOnly = $appIncludes.Count -eq 0 -and $stepUps.Count -gt 0
            $noExclusionAllUsers = $policy.state -eq 'enabled' -and -not $stepUpOnly -and
                'All' -in $included -and ($excludedUsers.Count + $excludedGroups.Count + $excludedRoles.Count) -eq 0
            if ($excludedUsers.Count -gt 0 -or $excludedGroups.Count -gt 0 -or $excludedRoles.Count -gt 0 -or
                $excludedApps.Count -gt 0 -or $noExclusionAllUsers) {
                [pscustomobject]@{
                    PolicyId=$policy.id; PolicyName=$policy.displayName; State=$policy.state
                    ExcludedUsers=$excludedUsers; ExcludedGroups=$excludedGroups; ExcludedRoles=$excludedRoles
                    ExcludedApplications=$excludedApps; AllUsersWithoutExclusions=$noExclusionAllUsers
                }
            }
        })
        if ($signals.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($signals.Count) policies have exclusion-related signals. Review exception owner, reason, expiry and approval; this inventory does not establish legitimacy." -Evidence $signals
        }
        Complete-CAInvTest -Passed $true -Summary 'No user, group, role or non-Office365 application exclusions and no all-users-without-exclusions signal were found in the assessed policy inventory.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The exclusion surface could not be assessed: $($_.Exception.Message)" }
}
