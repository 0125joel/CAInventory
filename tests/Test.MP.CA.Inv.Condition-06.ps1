function Test-MpCAInvCondition06 {
    [MaesterTest(Id='MP.CA.Inv.Condition-06',Title='Continuous Access Evaluation is not turned off',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-strict-enforcement',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory'
    try {
        # strictLocation is an evolvable enum member: without the Prefer header Graph returns unknownFutureValue.
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta -Headers @{ Prefer = 'include-unknown-enum-members' })
        $modes = @(foreach ($policy in $policies) {
            $mode = [string](Get-CAInvProperty $policy 'sessionControls.continuousAccessEvaluation.mode' '')
            if ($mode) {
                # Only a policy that is on can decide, so only then it matters whether it applies to anybody.
                $nobody = if ($policy.state -ne 'enabled') { 'No' } elseif (Test-CAInvPolicyNoTarget $policy) { 'Yes' } else { Get-CAInvPolicyReachesNobody -Policy $policy }
                # Learn: Disable works only when all resources and no conditions are selected. A setting that this pack does not know is no such condition.
                $ignored = $mode -eq 'disabled' -and (-not (Get-CAInvPolicyTarget -Policy $policy).All -or @(Get-CAInvPolicyNarrowing -Policy $policy | Where-Object { $_.Path -in '', 'conditions.agentContext' }).Count -gt 0)
                [pscustomobject]@{ Id = $policy.id; DisplayName = $policy.displayName; State = $policy.state; Mode = $mode; Nobody = $nobody; Ignored = $ignored }
            }
        })
        function Get-ModeRow($Item) {
            $row = Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $Item.DisplayName; state = $Item.State })
            $label, $meaning = switch ($Item.Mode) {
                'disabled' { 'Off', 'Revoked sessions stay valid until the token expires' }
                'strictLocation' { 'Strict location enforcement', 'Stops access at once from an address that your policies do not allow' }
                'strictEnforcement' { 'Strict enforcement', 'Not documented by Microsoft; review as strict location' }
                default { $Item.Mode, 'Mode not recognized by this check' }
            }
            if ($Item.Ignored) { $meaning = 'None: works only for all resources, without conditions' }
            if ($Item.Nobody -eq 'Yes') { $meaning = 'None: applies to nobody or to no resource' }
            if ($Item.Nobody -eq 'Unknown' -and -not $Item.Ignored) { $meaning += ' (not known whether it applies)' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'CAE mode' = $label; 'Effect' = $meaning }
        }
        # Only policies that are on change sessions; report-only and off policies are listed but never decide.
        $on = @($modes | Where-Object { $_.State -eq 'enabled' })
        $review = @($on | Where-Object { $_.Nobody -ne 'Yes' -and -not $_.Ignored })
        $off = @($review | Where-Object { $_.Mode -eq 'disabled' -and $_.Nobody -eq 'No' })
        $offUnknown = @($review | Where-Object { $_.Mode -eq 'disabled' -and $_.Nobody -eq 'Unknown' })
        $strict = @($review | Where-Object { $_.Mode -in 'strictLocation', 'strictEnforcement' })
        $other = @($review | Where-Object { $_.Mode -notin 'disabled', 'strictLocation', 'strictEnforcement' })
        $table = @($modes | ForEach-Object { Get-ModeRow $_ })
        $otherText = "$(Format-CAInvCount $other.Count 'policy' 'policies') that $(if ($other.Count -eq 1) { 'is' } else { 'are' }) on $(if ($other.Count -eq 1) { 'uses' } else { 'use' }) a CAE mode this check does not recognize."
        $doubtText = 'It is not known whether the policy applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.'
        $withMode = @($policies | Where-Object { Get-CAInvProperty $_ 'sessionControls.continuousAccessEvaluation.mode' '' })
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $(if ($withMode.Count -gt 0) { $withMode } else { $policies })); judged = $modes })
        $link = [ordered]@{ 'Continuous Access Evaluation' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-strict-enforcement' }
        $facts = [ordered]@{}
        if ($strict.Count -gt 0) { $facts['Strict location'] = 'Access stops at once when an app sees an IP address that your policies do not allow, also on a trusted network with shared egress.' }
        if ($off.Count -gt 0) {
            $summary = "$(Format-CAInvCount $off.Count 'policy' 'policies') that $(if ($off.Count -eq 1) { 'is' } else { 'are' }) on $(if ($off.Count -eq 1) { 'turns' } else { 'turn' }) Continuous Access Evaluation off, so revoked sessions stay valid until their tokens expire."
            if ($other.Count -gt 0) { $facts['Other modes'] = $otherText }
            $unread = Format-CAInvUnreadNote -Reasons @($offUnknown | ForEach-Object { $doubtText }) -Singular 'policy' -Plural 'policies'
            if ($unread) { $facts['Not checked'] = $unread.Trim() }
            $affected = @($off | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.DisplayName } })
            $fix = Format-CAInvFix -Goal "turn Continuous Access Evaluation back on in $(Format-CAInvFixName @($off | ForEach-Object DisplayName))." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                'Under **Session** > **Customize continuous access evaluation**, clear **Disable** and save.'
                'If the policy did nothing else, delete it.'
                if ($offUnknown.Count -gt 0) { "Also open $(Format-CAInvFixName @($offUnknown | ForEach-Object DisplayName)): it turns it off too, and the check could not tell whether it applies to anybody." }
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $table -Fact $facts -Expected 'No policy that is on turns Continuous Access Evaluation off.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
        }
        if ($offUnknown.Count -gt 0) { throw $doubtText }
        if ($other.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'check by hand what the unknown mode does.' -Steps @(
                "Go to **Entra ID** > **Conditional Access** > **Policies** and open $(Format-CAInvFixName @($other | ForEach-Object DisplayName))."
                'Look under **Session** > **Customize continuous access evaluation**. If it says **Disable**, clear it and save.'
                'Otherwise check for a newer version of this pack, which may know the mode.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary $otherText -Table $table -Fact $facts -Evidence $evidence -Fix $fix
        }
        $summary = 'No policy that is on and applies to anybody changes Continuous Access Evaluation, so it is on with standard location enforcement.'
        if ($strict.Count -gt 0) { $summary = "$(Format-CAInvCount $strict.Count 'policy' 'policies') that $(if ($strict.Count -eq 1) { 'is' } else { 'are' }) on $(if ($strict.Count -eq 1) { 'enforces' } else { 'enforce' }) strict location, which stops users whose traffic reaches an app from an address that your policies do not allow." }
        $strictUnknown = @($strict | Where-Object Nobody -eq 'Unknown').Count
        if ($strictUnknown -gt 0) { $facts['Reach not known'] = "For $(Format-CAInvCount $strictUnknown 'policy' 'policies') it is not known whether $(if ($strictUnknown -eq 1) { 'it applies' } else { 'they apply' }) to anybody: its user conditions, a role definition or the accounts of agents could not be judged." }
        $inactive = $modes.Count - $on.Count
        if ($inactive -gt 0) { $facts['Report-only or off'] = "$(Format-CAInvCount $inactive 'policy' 'policies') in report-only or off $(if ($inactive -eq 1) { 'sets' } else { 'set' }) a CAE mode; it takes effect only once turned on." }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $table -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "CAE policy modes could not be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
