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
            return Complete-CAInvTest -Passed $true -Summary 'No policy is named like a Microsoft-managed policy or a Baseline security mode policy.'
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
        $groupIds = @(foreach ($policy in $restricting) {
            Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()
            Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()
        })
        $members = Read-CAInvIdentityMembership -GroupIds $groupIds
        # A policy that does not include the account (agents, guests, workload identities, another group) can never block it.
        $scope = @{}
        foreach ($account in $accounts) {
            $scope[$account.id] = @($restricting | Where-Object { Test-CAInvPolicyIncludesUser -Policy $_ -UserId $account.id -Membership $members })
        }
        $notApplicable = ($accounts.Count -gt 0 -and @($accounts | Where-Object { @($scope[$_.id]).Count -gt 0 }).Count -eq 0)
        $exposure = @(foreach ($account in $accounts) {
            foreach ($policy in $scope[$account.id]) {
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
        $definite = @($exposure | Where-Object { -not $_.RoleExclusionUncertain })
        if ($definite.Count -gt 0) {
            $rows = @($definite | Sort-Object Policy, User | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.User; Policy = $_.Policy; Problem = 'Not excluded' } })
            $policyNames = @($definite | ForEach-Object { $_.Policy } | Select-Object -Unique)
            $affected = @($restricting | Where-Object { $_.displayName -in $policyNames })
            $accountCount = @($definite | ForEach-Object { $_.User } | Select-Object -Unique).Count
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $accountCount 'emergency account') $(if ($accountCount -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $policyNames.Count 'enabled policy' 'enabled policies') whose name marks $(if ($policyNames.Count -eq 1) { 'it' } else { 'them' }) as Microsoft-managed, so a sign-in restriction can lock them out." -Table $rows -Expected 'Every emergency account is excluded, directly or through a group, from each enabled Microsoft-managed policy.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        $reportOnly = @($managed | Where-Object { $_.Policy.state -eq 'enabledForReportingButNotEnforced' })
        $noAccounts = ($restricting.Count -gt 0 -and $accounts.Count -eq 0)
        $rows = @($managed | Sort-Object { $_.Policy.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_.Policy
            $name = $_.Policy.displayName
            $review = @(
                if ($_.Policy.state -eq 'enabledForReportingButNotEnforced') { 'Report-only: a Microsoft-managed policy can switch on by itself after 30 days' }
                if (@($exposure | Where-Object { $_.Policy -eq $name }).Count -gt 0) { 'An excluded role may cover your emergency accounts' }
                if ($noAccounts -and $_.Policy.state -eq 'enabled') { 'No emergency account configured to check' }
            ) -join '; '
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Recognized = if ($_.Origin -like 'Microsoft-managed*') { 'Microsoft-managed name' } else { 'Baseline security mode name' }; Review = $review }
        })
        $affected = @($managed | ForEach-Object { $_.Policy })
        if ($reportOnly.Count -gt 0 -or $exposure.Count -gt 0 -or $noAccounts) {
            $parts = @(
                if ($reportOnly.Count -gt 0) { "$($reportOnly.Count) $(if ($reportOnly.Count -eq 1) { 'is' } else { 'are' }) still in report-only and may be switched on by Microsoft" }
                if ($exposure.Count -gt 0) { 'an excluded role may or may not cover your emergency accounts' }
                if ($noAccounts) { 'no emergency account is configured, so exclusions could not be checked' }
            )
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $managed.Count 'policy' 'policies') $(if ($managed.Count -eq 1) { 'is' } else { 'are' }) named like Microsoft-managed or Baseline security mode: $($parts -join '; ')." -Table $rows -Expected "Each of these policies is deliberately left to switch on or set to Off, and excludes your emergency accounts.$(if ($noAccounts) { ' Set CAInventory.EmergencyAccountUpn so the exclusion can be checked.' })" -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($notApplicable) {
            return Complete-CAInvTest -Skipped -SkipReason 'No managed policy includes the emergency accounts' -Summary "None of the $(Format-CAInvCount $restricting.Count 'enabled policy' 'enabled policies') named like Microsoft-managed or Baseline security mode that $(if ($restricting.Count -eq 1) { 'restricts' } else { 'restrict' }) sign-in includes an emergency account (they target other users or groups, guests, or agent or workload identities), so there is no exclusion to check." -Table $rows
        }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $managed.Count 'policy' 'policies') $(if ($managed.Count -eq 1) { 'is' } else { 'are' }) named like Microsoft-managed or Baseline security mode, and the enabled ones that restrict sign-in for your emergency accounts exclude them." -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Managed-policy inventory/exclusion assessment incomplete: $($_.Exception.Message)" }
}
