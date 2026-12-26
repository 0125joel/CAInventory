function Test-MpCAInvEmergency03 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-03',Title='Break-glass excluded from CA',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $restricting = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            # First where the policy applies: a user action, an authentication context or target None does not stop a sign-in.
            if ((Get-CAInvPolicyTarget -Policy $policy).Kind -in 'Action', 'Context', 'None') { continue }
            $policy
        })
        if ($restricting.Count -eq 0) { return Complete-CAInvTest -Skipped -NothingToJudge -Summary 'No policy that is on restricts sign-in, so there is nothing to exclude the emergency accounts from.' -Evidence ([pscustomobject]@{ Policies = @(Get-CAInvPolicyEvidence $policies); Accounts = $accounts }) -Fix 'Nothing to fix: no policy that is on restricts sign-in.' }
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
                    # The policy names roles only, and not Global Administrator: it reaches the account with one of those roles.
                    $users = Get-CAInvProperty $policy 'conditions.users'
                    $roles = @(Get-CAInvProperty $users 'includeRoles' @() | Where-Object { $_ -and (Get-CAInvPolicyRoleKind -RoleId ([string]$_)) -eq 'BuiltIn' })
                    $byRole = $roles.Count -gt 0 -and $roles -notcontains '62e90394-69f5-4237-9190-012177145e10' -and
                        @(@(Get-CAInvProperty $users 'includeUsers' @()) + @(Get-CAInvProperty $users 'includeGroups' @()) | Where-Object { $_ -and $_ -ne 'None' }).Count -eq 0
                    [pscustomobject]@{
                        User=$account.userPrincipalName; Policy=$policy.displayName; PolicyId=[string]$policy.id; ByRole=$byRole
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                }
            }
        })
        $applicable = @($restricting | Where-Object { $candidate = $_; @($accounts | Where-Object { $scope[$_.id] -contains $candidate }).Count -gt 0 })
        $expected = 'Every emergency account is excluded, directly or through a role or group, from every policy that is on and restricts sign-in.'
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; Policy = $_.Policy; Issue = $(if ($_.ByRole) { 'Not excluded; applies as soon as the account has one of its built-in roles' } else { 'Not excluded' }) }
        })
        $gapList = @($restricting | Where-Object { [string]$_.id -in @($evidence.PolicyId) })
        $gapPolicies = @($gapList | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        $firm = $evidence
        if ($firm.Count -gt 0) {
            $firmUsers = @($firm.User | Select-Object -Unique).Count
            $firmPolicies = $gapList.Count
            $facts = [ordered]@{ Risk = 'A policy without the exclusion can block the account when you need it most.' }
            if ($unread.Count -gt 0) { $facts['Not checked'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'policy check').Trim() }
            $fix = Format-CAInvFix -Goal "exclude $(Format-CAInvFixName @($firm.User)) from $(Format-CAInvFixName @($firm.Policy))." -Steps @(
                'Go to **Entra ID** > **Groups** and create a security group that holds only your emergency accounts, or use the one you have.'
                'Open each policy in the table under **Entra ID** > **Conditional Access** > **Policies** and add that group under **Users** > **Exclude**. Do the same for new policies.'
                'Sign in with each emergency account to test it.'
            ) -WatchOut 'Protect the group, so that not everyone can change its members (`MP.CA.Inv.Identity-08`).' -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $firmUsers 'emergency account') $(if ($firmUsers -eq 1) { 'is' } else { 'are' }) not excluded from $(Format-CAInvCount $firmPolicies 'policy' 'policies') that $(if ($firmPolicies -eq 1) { 'restricts' } else { 'restrict' }) sign-in." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $gapPolicies -AffectedObjectType ConditionalAccess -Evidence ([pscustomobject]@{ Gaps = $evidence; Policies = @(Get-CAInvPolicyEvidence $gapList); Accounts = $accounts }) -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($applicable.Count -eq 0) { return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'No policy includes the emergency accounts' -Summary $(if ($restricting.Count -eq 1) { 'The one policy that is on and restricts sign-in does not include an emergency account.' } else { "None of the $($restricting.Count) policies that are on and restrict sign-in includes an emergency account." }) -Fact ([ordered]@{ Why = "$(if ($restricting.Count -eq 1) { 'It targets' } else { 'They target' }) other users or groups, guests, or agent or workload identities." }) -Evidence ([pscustomobject]@{ Policies = @(Get-CAInvPolicyEvidence $restricting); Accounts = $accounts }) -Fix 'Nothing to fix: no policy that restricts sign-in includes an emergency account.' }
        $proof = @($accounts | ForEach-Object { [pscustomobject]@{ User = $_.userPrincipalName; 'Excluded from' = Format-CAInvCount @($scope[$_.id]).Count 'policy' 'policies' } })
        Complete-CAInvTest -Passed $true -Summary "Every emergency account is excluded from the $(Format-CAInvCount $applicable.Count 'policy that is on and restricts' 'policies that are on and restrict') their sign-in." -Table $proof -Evidence ([pscustomobject]@{ Accounts = $accounts; Policies = @(Get-CAInvPolicyEvidence $applicable) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency CA exclusions could not be fully resolved: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
