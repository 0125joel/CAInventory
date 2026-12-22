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
        $excludedBy = @{}
        foreach ($policy in $restricting) { $excludedBy[[string]$policy.id] = Get-CAInvPolicyExcludedId -Policy $policy }
        # A policy that does not include the account (agents, guests, workload identities, another group) can never block it.
        $unread = [System.Collections.Generic.List[string]]::new()
        $scope = @{}
        $evidence = @(foreach ($account in $accounts) {
            $scope[$account.id] = [System.Collections.Generic.List[object]]::new()
            foreach ($policy in $restricting) {
                try {
                    try { $includes = Test-CAInvPolicyIncludesUser -Policy $policy -UserId $account.id }
                    catch {
                        # An account that is already excluded needs no answer on the groups that include it: in scope and excluded.
                        if (-not (Test-CAInvReadError $_) -or -not $excludedBy[[string]$policy.id].Ids.Contains([string]$account.id)) { throw }
                        $includes = $true
                    }
                    if (-not $includes) { continue }
                    $scope[$account.id].Add($policy)
                    $excludedIds = $excludedBy[[string]$policy.id]
                    if ($excludedIds.Ids.Contains([string]$account.id)) { continue }
                    $doubt = Get-CAInvExclusionDoubt -Excluded $excludedIds -UserId ([string]$account.id)
                    if ($doubt) { throw $doubt }
                    [pscustomobject]@{
                        User=$account.userPrincipalName; Policy=$policy.displayName
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                }
            }
        })
        $applicable = @($restricting | Where-Object { $candidate = $_; @($accounts | Where-Object { $scope[$_.id] -contains $candidate }).Count -gt 0 })
        $expected = 'Every emergency account is excluded, directly, through a role or through a group (ideally a dedicated emergency access group), from every enabled policy that restricts sign-in.'
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; Policy = $_.Policy; Issue = 'Not excluded' }
        })
        $gapPolicies = @($restricting | Where-Object { $_.displayName -in @($evidence.Policy) } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        $firm = $evidence
        if ($firm.Count -gt 0) {
            $firmUsers = @($firm.User | Select-Object -Unique).Count
            $firmPolicies = @($firm.Policy | Select-Object -Unique).Count
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $firmUsers 'emergency account') $(if ($firmUsers -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $firmPolicies 'policy' 'policies') that $(if ($firmPolicies -eq 1) { 'restricts' } else { 'restrict' }) sign-in, so $(if ($firmPolicies -eq 1) { 'that policy' } else { 'those policies' }) can block $(if ($firmUsers -eq 1) { 'it' } else { 'them' }) when you need access most.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'policy check')" -Table $rows -Expected $expected -AffectedObjects $gapPolicies -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($applicable.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No policy includes the emergency accounts' -Summary "None of the $(Format-CAInvCount $restricting.Count 'enabled policy' 'enabled policies') that $(if ($restricting.Count -eq 1) { 'restricts' } else { 'restrict' }) sign-in includes an emergency account (they target other users or groups, guests, or agent or workload identities), so there is nothing to exclude the emergency accounts from." }
        $proof = @($accounts | ForEach-Object { [pscustomobject]@{ User = $_.userPrincipalName; 'Excluded from' = Format-CAInvCount @($scope[$_.id]).Count 'policy' 'policies' } })
        Complete-CAInvTest -Passed $true -Summary "Every emergency account is excluded, directly or through a group or role, from the $(Format-CAInvCount $applicable.Count 'enabled policy' 'enabled policies') that $(if ($applicable.Count -eq 1) { 'restricts' } else { 'restrict' }) their sign-in." -Table $proof -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency CA exclusions could not be fully resolved: $($_.Exception.Message)" }
}
