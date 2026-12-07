function Test-MpCAInvEvidence09 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-09',Title='Risk-based CA policy present',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1078.004',Control=('cis-m365:5.2.2.6','cis-m365:5.2.2.7'),Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # The Prefer header makes Graph return riskRemediation; without it that control reads as unknownFutureValue.
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 -Headers @{ Prefer = 'include-unknown-enum-members' })
        $enabled = @($policies | Where-Object { (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyAllClientApps -Policy $_) })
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
        if ($userRisk.Count -eq 0) { $problems += 'no policy that is on requires risk remediation or a password change at high user risk' }
        if ($signInRisk.Count -eq 0) { $problems += 'no policy that is on requires MFA, an authentication strength or a block at high sign-in risk' }
        if ($combined.Count -gt 0) { $problems += "$(Format-CAInvCount $combined.Count 'policy' 'policies') combine$(if ($combined.Count -eq 1) { 's' }) user risk and sign-in risk, which Microsoft advises against" }

        function Get-RiskRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            $levels = @()
            $user = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.userRiskLevels' -Default @())
            $signIn = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.signInRiskLevels' -Default @())
            if ($user.Count -gt 0) { $levels += "User risk: $($user -join ', ')" }
            if ($signIn.Count -gt 0) { $levels += "Sign-in risk: $($signIn -join ', ')" }
            $requires = @(@(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) | Where-Object { $_ } | ForEach-Object {
                switch ($_) { 'mfa' { 'MFA' } 'block' { 'Block' } 'passwordChange' { 'Password change' } 'riskRemediation' { 'Risk remediation' } default { $_ } }
            })
            if (Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength.id' -Default '') { $requires += 'Authentication strength' }
            $meets = if ($Policy.id -in @($combined.id)) { 'No, it combines both risks' } elseif ($Policy.id -in @($userRisk.id) -or $Policy.id -in @($signInRisk.id)) { 'Yes' } else { 'No' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Applies to' = $levels -join '; '; Requires = $requires -join ', '; 'Meets recommendation' = $meets }
        }
        $shown = @($userRiskPolicies + $signInRiskPolicies | Sort-Object id -Unique | Sort-Object displayName)
        $rows = @($shown | ForEach-Object { Get-RiskRow $_ })

        if ($problems.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "The recommended risk policies are in place: $(Format-CAInvCount $userRisk.Count 'user risk policy' 'user risk policies') and $(Format-CAInvCount $signInRisk.Count 'sign-in risk policy' 'sign-in risk policies')." -Table $rows -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $shown
        }
        Complete-CAInvTest -Passed $false -Summary ('Risk-based Conditional Access is incomplete, so risky users and sign-ins are not stopped automatically: ' + ($problems -join '; ') + '.') -Table $rows -Expected 'A policy that is on requires risk remediation or a password change at high user risk, and a separate policy that is on requires MFA or blocks at high sign-in risk. Neither policy combines both risks.' -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $shown
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk-based CA policies could not be read: $($_.Exception.Message)" }
}
