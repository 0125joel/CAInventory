function Test-MpCaiGovern01 {
    [MaesterTest(Id='MP.CAI.Govern-01',Title='Exclusion surface',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $signals = @(foreach ($policy in $policies) {
            if ($policy.state -notin @('enabled', 'disabled', 'enabledForReportingButNotEnforced')) {
                throw 'A Conditional Access policy has an unknown state.'
            }
            $users = Get-CaiProperty $policy 'conditions.users'
            $apps = Get-CaiProperty $policy 'conditions.applications'
            if (-not $users -or -not $apps) { throw 'A Conditional Access policy has incomplete user or application conditions.' }
            $excludedUsers = @(Get-CaiProperty $users 'excludeUsers' @())
            $excludedGroups = @(Get-CaiProperty $users 'excludeGroups' @())
            $excludedRoles = @(Get-CaiProperty $users 'excludeRoles' @())
            $excludedApps = @(Get-CaiProperty $apps 'excludeApplications' @() | Where-Object { $_ -and $_ -ne 'Office365' })
            $included = @(Get-CaiProperty $users 'includeUsers' @())
            $appIncludes = @(Get-CaiProperty $apps 'includeApplications' @())
            $stepUps = @(Get-CaiProperty $apps 'includeAuthenticationContextClassReferences' @()) +
                @(Get-CaiProperty $apps 'includeUserActions' @())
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
            return Complete-CaiTest -Investigate -Summary "$($signals.Count) policies have exclusion-related signals. Review exception owner, reason, expiry and approval; this inventory does not establish legitimacy." -Evidence $signals
        }
        Complete-CaiTest -Passed $true -Summary 'No user, group, role or non-Office365 application exclusions and no all-users-without-exclusions signal were found in the assessed policy inventory.'
    }
    catch { Complete-CaiTest -Investigate -Summary "The exclusion surface could not be assessed: $($_.Exception.Message)" }
}
