function Test-MpCAInvEmergency03 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-03',Title='Break-glass excluded from CA',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $restricting = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
            if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
            $policy
        })
        if ($restricting.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled policy restricts sign-in, so there is nothing to exclude the emergency accounts from.' }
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
        $applicable = @($restricting | Where-Object { $candidate = $_; @($accounts | Where-Object { $scope[$_.id] -contains $candidate }).Count -gt 0 })
        if ($applicable.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No policy includes the emergency accounts' -Summary "None of the $(Format-CAInvCount $restricting.Count 'enabled policy' 'enabled policies') that $(if ($restricting.Count -eq 1) { 'restricts' } else { 'restrict' }) sign-in includes an emergency account (they target other users or groups, guests, or agent or workload identities), so there is nothing to exclude the emergency accounts from." }
        $evidence = @(foreach ($account in $accounts) {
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
        $expected = 'Every emergency account is excluded, directly or through a group (ideally a dedicated emergency access group), from every enabled policy that restricts sign-in.'
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; Policy = $_.Policy; Issue = if ($_.RoleExclusionUncertain) { 'Not excluded; a role exclusion in the policy may still cover it' } else { 'Not excluded' } }
        })
        $gapPolicies = @($restricting | Where-Object { $_.displayName -in @($evidence.Policy) } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        $firm = @($evidence | Where-Object { -not $_.RoleExclusionUncertain })
        if ($firm.Count -gt 0) {
            $firmUsers = @($firm.User | Select-Object -Unique).Count
            $firmPolicies = @($firm.Policy | Select-Object -Unique).Count
            # The table also lists policies where a role exclusion may cover the account; say so, so the counts match.
            $maybePolicies = @(@($evidence | Where-Object { $_.RoleExclusionUncertain }).Policy | Where-Object { $_ -notin @($firm.Policy) } | Select-Object -Unique).Count
            $maybeNote = if ($maybePolicies -gt 0) { " For $(Format-CAInvCount $maybePolicies 'more policy' 'more policies') a role exclusion may still cover $(if ($firmUsers -eq 1) { 'it' } else { 'them' }); check the roles." } else { '' }
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $firmUsers 'emergency account') $(if ($firmUsers -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $firmPolicies 'policy' 'policies') that $(if ($firmPolicies -eq 1) { 'restricts' } else { 'restrict' }) sign-in, so $(if ($firmPolicies -eq 1) { 'that policy' } else { 'those policies' }) can block $(if ($firmUsers -eq 1) { 'it' } else { 'them' }) when you need access most.$maybeNote" -Table $rows -Expected $expected -AffectedObjects $gapPolicies -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($evidence.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount @($evidence.Policy | Select-Object -Unique).Count 'sign-in-restricting policy' 'sign-in-restricting policies') do not exclude every emergency account by name, but also use role exclusions that may cover them. Confirm which applies." -Table $rows -Expected $expected -AffectedObjects $gapPolicies -AffectedObjectType ConditionalAccess -Evidence $evidence }
        $proof = @($accounts | ForEach-Object { [pscustomobject]@{ User = $_.userPrincipalName; 'Excluded from' = Format-CAInvCount @($scope[$_.id]).Count 'policy' 'policies' } })
        Complete-CAInvTest -Passed $true -Summary "Every emergency account is excluded, directly or through a group, from the $(Format-CAInvCount $applicable.Count 'enabled policy' 'enabled policies') that $(if ($applicable.Count -eq 1) { 'restricts' } else { 'restrict' }) their sign-in." -Table $proof -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency CA exclusions could not be fully resolved: $($_.Exception.Message)" }
}
