function Test-MpCAInvFoundation10 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-10',Title='Microsoft-managed CA policies',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $managed = @(foreach ($policy in $policies) {
            $origin = $null
            if ($policy.displayName -like 'Microsoft-managed:*') { $origin = 'Microsoft-managed prefix (indicator, not Graph-confirmed origin)' }
            elseif ($policy.displayName -in @('Require phishing resistant authentication for admins','Block legacy authentication')) {
                $origin = 'Baseline security mode name match (low-confidence; customer policies can share the name)'
            }
            if ($origin) { [pscustomobject]@{ Policy=$policy; Origin=$origin } }
        })
        if ($managed.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'Successfully inventoried policies: no Microsoft-managed prefix or Baseline security mode name matches. Absence is not a shortcoming; Graph v1.0 does not expose authoritative managed origin.' -Evidence $policies
        }
        $restricting = @(foreach ($entry in $managed) {
            $policy = $entry.Policy
            if ($policy.state -ne 'enabled') { continue }
            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
            if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
            $policy
        })
        $accounts = if ($restricting.Count -gt 0) { @(Read-CAInvEmergencyAccount) } else { @() }
        $groupIds = @(foreach ($policy in $restricting) { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() })
        $members = Read-CAInvIdentityMembership -GroupIds $groupIds
        $exposure = @(foreach ($account in $accounts) {
            foreach ($policy in $restricting) {
                if ($account.id -in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())) { continue }
                $excluded = $false
                foreach ($id in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @())) {
                    if ($account.id -in $members[$id]) { $excluded = $true; break }
                }
                if ($excluded) { continue }
                [pscustomobject]@{
                    User=$account.userPrincipalName; Policy=$policy.displayName
                    RoleExclusionUncertain=(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @()).Count -gt 0)
                }
            }
        })
        $evidence = @([pscustomobject]@{ Inventory=$managed; EmergencyExposure=$exposure })
        if (@($exposure | Where-Object { -not $_.RoleExclusionUncertain }).Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary 'Confirmed emergency accounts lack exclusions from enabled sign-in-restricting managed-name policies. Origin remains name-classified; the exclusion predicate is factual.' -Evidence $evidence
        }
        $reportOnly = @($managed | Where-Object { $_.Policy.state -eq 'enabledForReportingButNotEnforced' })
        if ($reportOnly.Count -gt 0 -or $exposure.Count -gt 0 -or ($restricting.Count -gt 0 -and $accounts.Count -eq 0)) {
            return Complete-CAInvTest -Investigate -Summary 'Review report-only rollout timing and/or unresolved emergency exclusions. Microsoft-managed policies may enable after at least 30 days; administrator-created Baseline security mode policies do not automatically enable. Configure emergency accounts for definitive exclusion checks.' -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'Managed-name policy inventory completed and any enabled sign-in-restricting matches exclude confirmed emergency accounts. Disabled matches are inventory only; origin classification is heuristic, not authoritative.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-policy inventory/exclusion assessment incomplete: $($_.Exception.Message)" }
}
