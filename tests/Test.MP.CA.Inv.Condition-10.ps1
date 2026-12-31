function Test-MpCAInvCondition10 {
    [MaesterTest(Id='MP.CA.Inv.Condition-10',Title='CA policy blocks legacy authentication',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre=('T1078.004','T1110.003'),Control=('cis-m365:5.2.2.3','cisa-scuba:MS.AAD.1.1'),Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $legacyTypes = @('exchangeActiveSync', 'other')
        # Microsoft's template targets all resources. For Exchange ActiveSync, Learn says Exchange Online should be the only app, so that counts too.
        # Excluded users and groups are not judged.
        function Get-CoveredType($Policy) {
            $target = Get-CAInvPolicyTarget -Policy $Policy
            $whole = $target.All -and -not $target.LeavesOut
            # An application filter that leaves apps out can leave out Exchange Online too.
            $exchange = (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application '00000002-0000-0ff1-ce00-000000000000') -and -not (Test-CAInvPolicyFiltersAppsOut $Policy)
            @(@(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @()) | Where-Object { $_ -in $legacyTypes -and ($whole -or ($_ -eq 'exchangeActiveSync' -and $exchange)) } | Sort-Object -Unique)
        }
        $blocking = @($policies | Where-Object {
            # A block for a group or for some users counts too: the coverage below decides per user (E07, as Condition-07 does).
            $_.state -eq 'enabled' -and
            @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in @('exchangeActiveSync', 'other') }).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'block'
        })
        # A block for one authentication flow, location, platform or risk level leaves the other legacy sign-ins open.
        $narrowed = @($blocking | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'ClientApps').Count -gt 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $narrowed })
        # A policy that blocks legacy clients only on part of the resources is listed with the narrowed ones.
        $partial = @($blocking | Where-Object { @(Get-CoveredType $_).Count -eq 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $partial })
        $link = [ordered]@{ 'Block legacy authentication' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication' }
        $settings = [ordered]@{
            'Users, include'           = 'All users'
            'Users, exclude'           = 'Emergency accounts'
            'Target resources'         = 'All resources, without exclusions'
            'Conditions > Client apps' = 'Exchange ActiveSync clients and Other clients, nothing else'
            'Grant'                    = 'Block access'
        }
        $impactNote = '`MP.CA.Inv.Condition-11` shows who still uses legacy clients and would be blocked.'
        if ($blocking.Count -eq 0) {
            # The steps make a policy wider, so they name only policies that are meant for all users.
            $narrowed = @($narrowed | Where-Object { @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' })
            $partial = @($partial | Where-Object { @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' })
            $summary = 'No single policy that is on blocks legacy authentication for all users.'
            $expected = 'A policy that is on blocks Exchange ActiveSync clients and other legacy clients for all users, on all resources, without another condition.'
            if ($narrowed.Count -gt 0) { $summary += " $(Format-CAInvCount $narrowed.Count 'policy blocks' 'policies block') legacy clients, but only for part of the sign-ins." }
            if ($partial.Count -gt 0) { $summary += " $(Format-CAInvCount $partial.Count 'policy blocks' 'policies block') legacy clients, but only for part of the resources." }
            # Every policy that names a legacy client type, with why it does not count.
            $near = @($policies | Where-Object { @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in $legacyTypes }).Count -gt 0 } | Sort-Object { [string]$_.displayName })
            $ready = [System.Collections.Generic.List[string]]::new()
            $rows = @(foreach ($policy in $near) {
                $row = Get-CAInvPolicyRow -Policy $policy
                $labels = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow 'ClientApps' | ForEach-Object Label)
                $reasons = @(
                    if ($policy.state -ne 'enabled') { $row.State.ToLowerInvariant() }
                    if (@(Get-CAInvProperty $policy 'grantControls.builtInControls' @()) -notcontains 'block') { 'does not block' }
                    if (@(Get-CAInvProperty $policy 'conditions.users.includeUsers' @()) -notcontains 'All') { 'not for all users' }
                    if ($labels.Count -gt 0) { "narrowed by $($labels -join ', ')" }
                    if (@(Get-CoveredType $policy).Count -eq 0) { 'part of the resources' }
                )
                if ($reasons.Count -eq 1 -and $policy.state -ne 'enabled' -and @(Get-CoveredType $policy).Count -eq 2) { $ready.Add([string]$policy.displayName) }
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $(if ($reasons.Count -eq 0) { 'Yes' } else { "No, $($reasons -join '; ')" }) }
            })
            $facts = [ordered]@{}
            if ($near.Count -eq 0) { $facts['Policies'] = 'None has Exchange ActiveSync clients or Other clients as a condition.' }
            # All resources on a policy that also holds browser or mobile clients would block everyone.
            $legacyOnly = @($partial | Where-Object { @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -notin $legacyTypes }).Count -eq 0 })
            $fix = if ($narrowed.Count -eq 0 -and $partial.Count -gt 0) {
                Format-CAInvFix -Goal 'create a separate policy that blocks legacy authentication on all resources.' -Steps @(
                    "Leave $(Format-CAInvFixName @($partial | ForEach-Object displayName)) as $(if ($partial.Count -eq 1) { 'it is' } else { 'they are' })$(if ($legacyOnly.Count -lt $partial.Count) { ': other client apps are in there too, so **All resources** would block everyone' })."
                    'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                    'Leave the new policy in **Report-only** and use **Policy impact** to see whose sign-ins it would change.'
                    'Set the new policy to **On**.'
                ) -Settings $settings -WatchOut $impactNote -Link $link
            }
            else { Get-CAInvPolicyFix -Goal 'create a policy that blocks legacy authentication for all users.' -Settings $settings -Narrowed @($narrowed | ForEach-Object displayName) -Ready $ready -WatchOut $impactNote -Link $link }
            $both = @($narrowed) + @($partial)
            $evidence = @([pscustomobject]@{ policiesRead = $policies.Count; legacyPolicies = @(Get-CAInvPolicyEvidence $near) })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $both -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        $policyRows = @($blocking | Sort-Object displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $types = @(Get-CoveredType $_)
            $covers = @(@(if ('exchangeActiveSync' -in $types) { 'Exchange ActiveSync' }; if ('other' -in $types) { 'Other legacy clients' }))
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Blocks = $covers -join ', ' }
        })
        # An excluded user is not judged, so the result names who the block does not reach.
        $leftOut = @($blocking | Sort-Object displayName | ForEach-Object { $side = Get-CAInvPolicyUserSideText -Policy $_ -Side exclude; if ($side) { "'$($_.displayName)' leaves out $side" } }) -join '; '
        $allUsers = "all users$(if ($leftOut) { ', apart from the users it leaves out' })"
        $passFacts = [ordered]@{}
        if ($leftOut) { $passFacts['Left out'] = "$leftOut. That policy excludes them." }
        $policyEvidence = @(Get-CAInvPolicyEvidence $blocking)
        # Microsoft's template blocks both legacy client types; blocking only one leaves the other way in.
        $blockedTypes = @($blocking | ForEach-Object { Get-CoveredType $_ } | Sort-Object -Unique)
        if ($blockedTypes.Count -lt 2) {
            $missing = if ('other' -in $blockedTypes) { 'Exchange ActiveSync clients' } else { 'other legacy clients such as IMAP, POP and SMTP' }
            $missingName = if ('other' -in $blockedTypes) { 'Exchange ActiveSync clients' } else { 'Other clients' }
            # A policy that is on is not widened: a new policy shows first in Report-only whom it would block.
            $steps = @('Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
                'Leave the new policy in **Report-only**, check **Policy impact**, then set it to **On**.')
            $fix = Format-CAInvFix -Goal "also block $missingName for all users." -Steps $steps -Settings $settings -WatchOut $impactNote -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Legacy authentication is only partly blocked: no single policy that is on blocks $missing for all users." -Table $policyRows -Expected 'Policies that are on block both Exchange ActiveSync clients and other legacy clients for all users.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $policyEvidence -Fix $fix
        }
        # Policies count together per user and per legacy client type, as Condition-07 does: a user that no block for a type reaches is
        # Failed, also when an excluded group leaves that user out of the one block. Emergency and Directory Synchronization Accounts are left out.
        $users = @(Get-CAInvCoverageUser)
        # Whoever a policy blocks at every sign-in, with every client app, is covered too. Such a policy is never one to add users to.
        $full = @(Get-CAInvFullBlockPolicy -Policies $policies | Where-Object { $types = @(Get-CAInvProperty $_ 'conditions.clientAppTypes' @() | Where-Object { $_ }); $types.Count -eq 0 -or 'all' -in $types })
        $policyRows += @($full | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Blocks = 'Every sign-in' } })
        $policyEvidence += @(Get-CAInvPolicyEvidence $full)
        $perType = @(foreach ($type in 'exchangeActiveSync', 'other') {
                $typed = @($blocking | Where-Object { $type -in @(Get-CoveredType $_) })
                [pscustomobject]@{ Type = $type; Typed = $typed; Coverage = Get-CAInvUserCoverage -Policies @($typed + $full) -Users $users -Narrowed $narrowed -Allow 'ClientApps' }
            })
        # A proven gap for one type wins over a type that is not measured.
        $pick = @($perType | Where-Object { $_.Coverage.Verdict -eq 'Failed' }) + @($perType | Where-Object { $_.Coverage.Verdict -ne 'Passed' }) | Select-Object -First 1
        if ($pick) {
            return Complete-CAInvUserCoverage -Block -Coverage $pick.Coverage -Lead 'Legacy authentication is not blocked for every user.' -Expected 'Every enabled user, except emergency and Directory Synchronization Accounts, is covered by a policy that is on and blocks Exchange ActiveSync clients and other legacy clients for all users.' -AffectedObjects $pick.Typed -PolicyTable $policyRows -EvidencePolicy $policies -Goal "bring the users in the table under a policy that already blocks $(if ($pick.Type -eq 'exchangeActiveSync') { 'Exchange ActiveSync clients' } else { 'other legacy clients' })." -WatchOut $impactNote -Link $link
        }
        $passFacts['Sign-ins'] = 'Whether legacy clients still get in is judged by `MP.CA.Inv.Condition-09`, from the sign-in logs.'
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $blocking.Count 'policy' 'policies') that $(if ($blocking.Count -eq 1) { 'is' } else { 'are' }) on $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) legacy authentication for $allUsers." -Table $policyRows -Fact $passFacts -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = $policyEvidence }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy blocking could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvLegacyFix -Message $_.Exception.Message -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
