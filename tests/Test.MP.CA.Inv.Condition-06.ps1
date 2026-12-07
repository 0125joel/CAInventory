function Test-MpCAInvCondition06 {
    [MaesterTest(Id='MP.CA.Inv.Condition-06',Title='Continuous Access Evaluation per policy',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-strict-enforcement',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # strictLocation is an evolvable enum member: without the Prefer header Graph returns unknownFutureValue.
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta -Headers @{ Prefer = 'include-unknown-enum-members' })
        $modes = @(foreach ($policy in $policies) {
            $mode = [string](Get-CAInvProperty $policy 'sessionControls.continuousAccessEvaluation.mode' '')
            if ($mode) { [pscustomobject]@{ Id = $policy.id; DisplayName = $policy.displayName; State = $policy.state; Mode = $mode } }
        })
        function Get-ModeRow($Item) {
            $row = Get-CAInvPolicyRow -Policy ([pscustomobject]@{ displayName = $Item.DisplayName; state = $Item.State })
            $label, $meaning = switch ($Item.Mode) {
                'disabled' { 'Off', 'A revoked session stays valid until its token expires.' }
                'strictLocation' { 'Strict location enforcement', 'Access is blocked from any IP address outside your IP-based named locations, also on a trusted network with shared egress.' }
                'strictEnforcement' { 'Strict enforcement', 'Microsoft does not document what this mode does; review it as strictly as strict location enforcement.' }
                default { $Item.Mode, 'Mode not recognized by this check.' }
            }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'CAE mode' = $label; 'What it means' = $meaning }
        }
        # Only policies that are on change sessions; report-only and off policies are listed but do not need a decision.
        $review = @($modes | Where-Object { $_.State -eq 'enabled' })
        if ($review.Count -gt 0) {
            $off = @($review | Where-Object Mode -eq 'disabled').Count
            $strict = @($review | Where-Object { $_.Mode -in 'strictLocation', 'strictEnforcement' }).Count
            $parts = @()
            if ($off -gt 0) { $parts += "$(Format-CAInvCount $off 'policy') $(if ($off -eq 1) { 'turns' } else { 'turn' }) it off, so revoked sessions stay valid until their tokens expire" }
            if ($strict -gt 0) { $parts += "$(Format-CAInvCount $strict 'policy') $(if ($strict -eq 1) { 'enforces' } else { 'enforce' }) strict location, which blocks users whose traffic leaves through an address that is not in a named location" }
            $other = $review.Count - $off - $strict
            if ($other -gt 0) { $parts += "$(Format-CAInvCount $other 'policy') $(if ($other -eq 1) { 'uses' } else { 'use' }) a mode this check does not recognize" }
            $affected = @($review | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.DisplayName } })
            return Complete-CAInvTest -Investigate -Summary ("Continuous Access Evaluation is changed by $(Format-CAInvCount $review.Count 'policy') that $(if ($review.Count -eq 1) { 'is' } else { 'are' }) on: " + ($parts -join '; ') + '.') -Table @($modes | ForEach-Object { Get-ModeRow $_ }) -Expected 'A policy that turns CAE off has a documented reason. A strict location policy is used only where all egress IP addresses are dedicated, known and in IP-based named locations, and was tested on a small group first.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $review
        }
        $summary = 'No policy that is on changes Continuous Access Evaluation, so the default applies: CAE is on with standard location enforcement.'
        if ($modes.Count -gt 0) { $summary += " $(Format-CAInvCount $modes.Count 'policy') in report-only or off $(if ($modes.Count -eq 1) { 'sets' } else { 'set' }) a CAE mode; it takes effect only once turned on." }
        Complete-CAInvTest -Passed $true -Summary $summary -Table @($modes | ForEach-Object { Get-ModeRow $_ }) -Evidence $modes
    }
    catch { Complete-CAInvTest -Investigate -Summary "CAE policy modes could not be read: $($_.Exception.Message)" }
}
