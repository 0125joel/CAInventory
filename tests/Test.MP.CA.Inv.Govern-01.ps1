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
            $maxRows = 20
            $shown = @($signals | Select-Object -First $maxRows)
            # Names for the rows that are shown only; every lookup is a GET, so the number of lookups is capped.
            $ids = @($shown | ForEach-Object { @($_.ExcludedUsers) + @($_.ExcludedGroups) + @($_.ExcludedRoles) } | Where-Object { $_ })
            $names = Resolve-CAInvName -Id $ids -Max 60
            $appNames = @{}
            foreach ($appId in @($shown | ForEach-Object { $_.ExcludedApplications } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 20)) {
                $appNames[[string]$appId] = [string]$appId
                if ([string]$appId -match '^[0-9a-fA-F-]{36}$') {
                    try {
                        $sp = @(Read-CAInvGraph "servicePrincipals?`$filter=appId eq '$appId'&`$select=displayName")[0]
                        $spName = [string](Get-CAInvProperty $sp 'displayName' '')
                        if ($spName) { $appNames[[string]$appId] = $spName }
                    }
                    catch { Write-Verbose "Application name lookup for $appId failed: $($_.Exception.Message)" }
                }
            }
            function Get-ExclusionLabel {
                param($List, $Map)
                @(@($List) | ForEach-Object { if ($Map.ContainsKey([string]$_)) { $Map[[string]$_] } else { [string]$_ } })
            }
            $rows = @($signals | ForEach-Object {
                $signal = $_
                $state = (Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $signal.PolicyName; state = $signal.State })).State
                [pscustomobject]@{
                    Policy = $signal.PolicyName
                    State = $state
                    'Excluded users' = Get-ExclusionLabel $signal.ExcludedUsers $names
                    'Excluded groups' = Get-ExclusionLabel $signal.ExcludedGroups $names
                    'Excluded roles' = Get-ExclusionLabel $signal.ExcludedRoles $names
                    'Excluded apps' = Get-ExclusionLabel $signal.ExcludedApplications $appNames
                    Note = $(if ($signal.AllUsersWithoutExclusions) { 'All users, no exclusions' } else { '' })
                }
            })
            $affected = @($signals | ForEach-Object { [pscustomobject]@{ id = $_.PolicyId; displayName = $_.PolicyName } })
            $summary = "$($signals.Count) of $(Format-CAInvCount $policies.Count 'policy' 'policies') $(if ($signals.Count -eq 1) { 'has' } else { 'have' }) exclusions or apply to all users without one. Every exclusion is a place where the policy does not apply, so each needs an owner, a reason and an end date."
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -MaxRows $maxRows -Expected 'Every exclusion has a documented owner, reason, end date and approval; remove the ones that no longer have one.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $signals
        }
        Complete-CAInvTest -Passed $true -Summary 'No policy excludes users, groups, roles or applications (other than Office 365), and no enabled policy applies to all users without exclusions.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The exclusion surface could not be assessed: $($_.Exception.Message)" }
}
