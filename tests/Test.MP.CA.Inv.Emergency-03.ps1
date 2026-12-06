function Test-MpCAInvEmergency03 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-03',Title='Break-glass excluded from CA',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess CA exclusions.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $restricting = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
            $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
            if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
            $policy
        })
        if ($restricting.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled sign-in-restricting CA policies exist; report-only and context/action-only policies do not require emergency sign-in exclusions.' }
        $groupIds = @(foreach ($policy in $restricting) { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() })
        $members = Read-CAInvIdentityMembership -GroupIds $groupIds
        $evidence = @(foreach ($account in $accounts) {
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
        if (@($evidence | Where-Object { -not $_.RoleExclusionUncertain }).Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary 'Confirmed emergency accounts lack direct or transitive-group exclusions from sign-in-restricting policies. Prefer a dedicated emergency-access security group.' -Evidence $evidence
        }
        if ($evidence.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary 'Emergency exclusions are not proven: policy role exclusions require confirmation.' -Evidence $evidence }
        Complete-CAInvTest -Passed $true -Summary 'All confirmed emergency accounts are directly or transitively group-excluded from every enabled sign-in-restricting policy.' -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency CA exclusions could not be fully resolved: $($_.Exception.Message)" }
}
