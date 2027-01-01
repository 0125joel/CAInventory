function Test-MpCAInvCondition21 {
    [MaesterTest(Id='MP.CA.Inv.Condition-21',Title='Users with an elevated insider risk are blocked',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-risk-based-insider-block',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        # insiderRiskLevels is a flags enum: Graph returns one string such as 'minor,elevated', or a list. Split it, as Condition-13 does.
        function Get-InsiderLevel($Policy) {
            @(@(Get-CAInvProperty $Policy 'conditions.insiderRiskLevels' @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
        }
        # A policy that acts on elevated insider risk. Minor and moderate do not count. A policy for only an authentication
        # context or for None as resource applies to no ordinary sign-in, so it does not count either.
        $insider = @($policies | Where-Object {
            'elevated' -in @(Get-InsiderLevel $_) -and -not (Test-CAInvPolicyOnlyStepUp $_) -and -not (Test-CAInvPolicyNoTarget $_)
        })
        # Full: a block for all resources, with no app left out and all modern clients, and no condition except insider risk.
        function Test-InsiderFull($Policy) {
            $target = Get-CAInvPolicyTarget -Policy $Policy
            $target.All -and -not $target.LeavesOut -and (Test-CAInvPolicyBlocks -Policy $Policy) -and
                (Test-CAInvPolicyModernClients -Policy $Policy) -and @(Get-CAInvPolicyNarrowing -Policy $Policy -Allow 'InsiderRisk').Count -eq 0
        }
        $fullInsider = @($insider | Where-Object { (Test-CAInvPolicyEnabled -Policy $_) -and (Test-InsiderFull $_) })
        # On, elevated, but not full: such a policy acts on insider risk for part of the sign-ins or resources, or with another grant.
        $weaker = @($insider | Where-Object { (Test-CAInvPolicyEnabled -Policy $_) -and $_ -notin $fullInsider })
        # Off or report-only, and full once it is on: named as the policy to switch on.
        $ready = @($insider | Where-Object { -not (Test-CAInvPolicyEnabled -Policy $_) -and (Test-InsiderFull $_) } | ForEach-Object { [string]$_.displayName })
        $onInsider = @($insider | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        # A block at every sign-in covers a user too (Get-CAInvFullBlockPolicy), so it counts beside the insider policies.
        $fullBlock = @(Get-CAInvFullBlockPolicy -Policies $policies)
        $fullSet = @($fullInsider) + @($fullBlock)
        $shown = @($policies | Where-Object { @(Get-InsiderLevel $_).Count -gt 0 -or $_ -in $fullBlock } | Sort-Object { [string]$_.displayName })
        $rows = @(foreach ($policy in $shown) {
            $row = Get-CAInvPolicyRow -Policy $policy
            $target = Get-CAInvPolicyTarget -Policy $policy
            $labels = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow 'InsiderRisk' | ForEach-Object Label)
            $noTarget = (Test-CAInvPolicyNoTarget $policy) -or (Test-CAInvPolicyOnlyStepUp $policy)
            $reasons = @(
                if (-not (Test-CAInvPolicyEnabled -Policy $policy)) { $row.State.ToLowerInvariant() }
                if ('elevated' -notin @(Get-InsiderLevel $policy)) { 'not at elevated risk' }
                if (Test-CAInvPolicyOnlyStepUp $policy) { 'only for an authentication context' }
                if (Test-CAInvPolicyNoTarget $policy) { 'applies to no sign-in' }
                if (-not (Test-CAInvPolicyBlocks -Policy $policy)) { 'does not block' }
                if (-not $target.All -and -not $noTarget) { 'chosen resources' }
                if ($target.LeavesOut) { 'apps left out' }
                if ($labels.Count -gt 0) { "narrowed by $($labels -join ', ')" }
            )
            $counted = if ($policy -in $fullInsider) { 'Yes' } elseif ($policy -in $fullBlock) { 'Yes, blocks every sign-in' } else { "No, $($reasons -join '; ')" }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $counted }
        })
        # Only a policy that blocks is one for a part of the sign-ins. The table says of the others that they do not block.
        $weakerNames = @($weaker | Where-Object { Test-CAInvPolicyBlocks -Policy $_ } | ForEach-Object { [string]$_.displayName })
        $link = [ordered]@{ 'Block access for users with insider risk' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-risk-based-insider-block' }
        $settings = [ordered]@{
            'Users, include'           = 'All users'
            'Users, exclude'           = 'Emergency accounts, B2B direct connect users, Service provider users and Other external users'
            'Target resources'         = 'All resources'
            'Conditions > Insider risk' = 'Elevated'
            'Grant'                    = 'Block access'
        }
        # Without Adaptive Protection no user gets an insider risk level, so the policy blocks nobody. The pack cannot read that.
        $first = 'Turn on **Adaptive Protection** in the Microsoft Purview portal (**Insider Risk Management** > **Adaptive protection**) first: without it no user gets an insider risk level and the policy blocks nobody.'
        $expected = 'Every enabled user is covered by a policy that is on, blocks at elevated insider risk for all resources and has no other condition, or by a block at every sign-in.'
        $policyEvidence = @(Get-CAInvPolicyEvidence $shown)
        if ($onInsider.Count -eq 0 -and $fullBlock.Count -eq 0) {
            # Nothing that is on blocks elevated insider risk, so no user needs a per user table: the fix is a policy to create.
            $facts = [ordered]@{}
            if ($shown.Count -eq 0) { $facts['Policies'] = 'None of the policies uses insider risk.' }
            $fix = Get-CAInvPolicyFix -Goal 'create a policy for all users that blocks at elevated insider risk.' -Settings $settings -Ready $ready -First $first -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on blocks users at elevated insider risk.' -Table $rows -Fact $facts -Expected $expected -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policiesRead = $policies.Count; insiderPolicies = $policyEvidence }) -Fix $fix
        }
        $users = @(Get-CAInvCoverageUser)
        $coverage = Get-CAInvUserCoverage -Policies $fullSet -Users $users -Narrowed $weaker -Allow 'InsiderRisk'
        if ($coverage.Verdict -eq 'Passed') {
            $passFacts = [ordered]@{ 'Adaptive Protection' = 'Not read: whether Adaptive Protection in Microsoft Purview is on and gives users an insider risk level.' }
            if ($coverage.Note) { $passFacts['Users'] = $coverage.Note }
            return Complete-CAInvTest -Passed $true -Summary 'Every enabled user is blocked at elevated insider risk, for all resources.' -Table $rows -Fact $passFacts -AffectedObjects $fullSet -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policiesRead = $policies.Count; policies = @(Get-CAInvPolicyEvidence $fullSet) }) -Fix 'Nothing to fix.'
        }
        if ($weaker.Count -gt 0) {
            # The weaker policies may cover everyone in a way that does less than the template. Only then is a person asked.
            $coverage = Get-CAInvUserCoverage -Policies (@($fullSet) + @($weaker)) -Users $users -Allow 'InsiderRisk'
            if ($coverage.Verdict -eq 'Passed') {
                $summary = "Every enabled user is covered by a policy that acts on elevated insider risk, but $(Format-CAInvCount $weaker.Count 'policy acts' 'policies act') on it for less than Microsoft's template. Decide whether that is enough."
                $fix = Get-CAInvPolicyFix -Goal 'create a policy for all users that blocks at elevated insider risk, next to the one that does less.' -Settings $settings -Narrowed $weakerNames -Ready $ready -First $first -Link $link
                return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected $expected -AffectedObjects $weaker -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policiesRead = $policies.Count; policies = $policyEvidence }) -Fix $fix
            }
        }
        $fix = Get-CAInvPolicyFix -Goal 'create a policy for all users that blocks at elevated insider risk.' -Settings $settings -Narrowed $weakerNames -Ready $ready -First $first -Link $link
        Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Elevated insider risk is not blocked for every user.' -Expected $expected -AffectedObjects @($fullSet + $weaker) -PolicyTable $rows -EvidencePolicy $shown -Goal 'create a policy for all users that blocks at elevated insider risk.' -Fix $fix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'Organization.Read.All'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Insider risk blocking could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory', 'Organization.Read.All') }
}
