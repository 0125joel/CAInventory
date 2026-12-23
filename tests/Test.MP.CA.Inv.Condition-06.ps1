function Test-MpCAInvCondition06 {
    [MaesterTest(Id='MP.CA.Inv.Condition-06',Title='Continuous Access Evaluation is not turned off',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-strict-enforcement',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # strictLocation is an evolvable enum member: without the Prefer header Graph returns unknownFutureValue.
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta -Headers @{ Prefer = 'include-unknown-enum-members' })
        $modes = @(foreach ($policy in $policies) {
            $mode = [string](Get-CAInvProperty $policy 'sessionControls.continuousAccessEvaluation.mode' '')
            if ($mode) {
                # Only a policy that is on can decide, so only then it matters whether it applies to anybody.
                $nobody = if ($policy.state -eq 'enabled') { Get-CAInvPolicyReachesNobody -Policy $policy } else { 'No' }
                [pscustomobject]@{ Id = $policy.id; DisplayName = $policy.displayName; State = $policy.state; Mode = $mode; Nobody = $nobody }
            }
        })
        function Get-ModeRow($Item) {
            $row = Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $Item.DisplayName; state = $Item.State })
            $label, $meaning = switch ($Item.Mode) {
                'disabled' { 'Off', 'A revoked session stays valid until its token expires.' }
                'strictLocation' { 'Strict location enforcement', 'Access is blocked from any IP address outside your IP-based named locations, also on a trusted network with shared egress.' }
                'strictEnforcement' { 'Strict enforcement', 'Microsoft does not document what this mode does; review it as strictly as strict location enforcement.' }
                default { $Item.Mode, 'Mode not recognized by this check.' }
            }
            if ($Item.Nobody -eq 'Yes') { $meaning = 'Nothing: the policy applies to nobody.' }
            if ($Item.Nobody -eq 'Unknown') { $meaning += ' It is not known whether the policy applies to anybody.' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'CAE mode' = $label; 'What it means' = $meaning }
        }
        # Only policies that are on change sessions; report-only and off policies are listed but never decide.
        $on = @($modes | Where-Object { $_.State -eq 'enabled' })
        $review = @($on | Where-Object Nobody -ne 'Yes')
        $off = @($review | Where-Object { $_.Mode -eq 'disabled' -and $_.Nobody -eq 'No' })
        $offUnknown = @($review | Where-Object { $_.Mode -eq 'disabled' -and $_.Nobody -eq 'Unknown' })
        $strict = @($review | Where-Object { $_.Mode -in 'strictLocation', 'strictEnforcement' })
        $other = @($review | Where-Object { $_.Mode -notin 'disabled', 'strictLocation', 'strictEnforcement' })
        $table = @($modes | ForEach-Object { Get-ModeRow $_ })
        $otherText = "$(Format-CAInvCount $other.Count 'policy' 'policies') that $(if ($other.Count -eq 1) { 'is' } else { 'are' }) on $(if ($other.Count -eq 1) { 'uses' } else { 'use' }) a CAE mode this check does not recognize."
        $doubtText = 'It is not known whether the policy applies to anybody: a role definition could not be read, or Graph did not return the user conditions of the policy.'
        if ($off.Count -gt 0) {
            $summary = "$(Format-CAInvCount $off.Count 'policy' 'policies') that $(if ($off.Count -eq 1) { 'is' } else { 'are' }) on $(if ($off.Count -eq 1) { 'turns' } else { 'turn' }) Continuous Access Evaluation off, so revoked sessions stay valid until their tokens expire."
            if ($other.Count -gt 0) { $summary += " $otherText" }
            $summary += Format-CAInvUnreadNote -Reasons @($offUnknown | ForEach-Object { $doubtText }) -Singular 'policy' -Plural 'policies'
            $affected = @($off | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.DisplayName } })
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $table -Expected 'No policy that is on turns Continuous Access Evaluation off.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $review
        }
        if ($offUnknown.Count -gt 0) { throw $doubtText }
        if ($other.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'CAE mode not recognized' -Summary $otherText
        }
        $summary = 'No policy that is on and applies to anybody changes Continuous Access Evaluation, so the default applies: CAE is on with standard location enforcement.'
        if ($strict.Count -gt 0) { $summary = "$(Format-CAInvCount $strict.Count 'policy' 'policies') that $(if ($strict.Count -eq 1) { 'is' } else { 'are' }) on $(if ($strict.Count -eq 1) { 'enforces' } else { 'enforce' }) strict location, which blocks users whose traffic leaves through an address that is not in a named location." }
        $strictUnknown = @($strict | Where-Object Nobody -eq 'Unknown').Count
        if ($strictUnknown -gt 0) { $summary += " For $(Format-CAInvCount $strictUnknown 'policy' 'policies') it is not known whether $(if ($strictUnknown -eq 1) { 'it applies' } else { 'they apply' }) to anybody: a role definition could not be read, or Graph did not return the user conditions of the policy." }
        $inactive = $modes.Count - $on.Count
        if ($inactive -gt 0) { $summary += " $(Format-CAInvCount $inactive 'policy' 'policies') in report-only or off $(if ($inactive -eq 1) { 'sets' } else { 'set' }) a CAE mode; it takes effect only once turned on." }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $table -Evidence $modes
    }
    catch { Complete-CAInvTest -Investigate -Summary "CAE policy modes could not be read: $($_.Exception.Message)" }
}
