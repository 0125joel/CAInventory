function Test-MpCAInvEvidence09 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-09',Title='Risk-based CA policy present',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1078.004',Control=('cis-m365:5.2.2.6','cis-m365:5.2.2.7'),Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        # The Prefer header makes Graph return riskRemediation; without it that control reads as unknownFutureValue.
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 -Headers @{ Prefer = 'include-unknown-enum-members' })
        $enabled = @($policies | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        $userRiskPolicies = @($enabled | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()).Count -gt 0 })
        $signInRiskPolicies = @($enabled | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.signInRiskLevels' -Default @()).Count -gt 0 })

        # Microsoft recommends one policy per condition: remediation at high user risk, MFA at medium and high sign-in risk.
        $userRisk = @($userRiskPolicies | Where-Object {
            $controls = @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ })
            $operator = [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.operator' -Default 'AND')
            # With OR and more than one control, another control satisfies the policy without remediation.
            (@(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()) -contains 'high') -and
            (@($controls | Where-Object { $_ -in @('riskRemediation', 'passwordChange') }).Count -gt 0) -and
            ($operator -ne 'OR' -or $controls.Count -le 1)
        })
        $signInRisk = @($signInRiskPolicies | Where-Object {
            (@(Get-CAInvProperty -InputObject $_ -Path 'conditions.signInRiskLevels' -Default @()) -contains 'high') -and
            ((Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_))
        })
        $combined = @($userRiskPolicies | Where-Object { $_.id -in @($signInRiskPolicies.id) })

        $problems = @()
        if ($userRisk.Count -eq 0) { $problems += 'no enabled policy requires risk remediation or a password change at high user risk' }
        if ($signInRisk.Count -eq 0) { $problems += 'no enabled policy requires MFA, an authentication strength or a block at high sign-in risk' }
        if ($combined.Count -gt 0) { $problems += "enabled policies that combine user risk and sign-in risk, which Microsoft advises against: $($combined.Count)" }

        $summary = if ($problems.Count -eq 0) {
            "$($userRisk.Count) user risk and $($signInRisk.Count) sign-in risk policies follow Microsoft's recommendation. Audience, exclusions and the risk levels below high are not assessed."
        }
        else { 'Risk-based Conditional Access falls short: ' + ($problems -join '; ') + '.' }
        Complete-CAInvTest -Passed ($problems.Count -eq 0) -Summary $summary -Evidence @($userRiskPolicies + $signInRiskPolicies | Sort-Object id -Unique)
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk-based CA policies could not be read: $($_.Exception.Message)" }
}
