function Test-MpCAInvEvidence09 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-09',Title='Risk-based CA policy present',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $riskPolicies = @($policies | Where-Object {
            $_.state -eq 'enabled' -and (
                @(Get-CAInvProperty $_ 'conditions.signInRiskLevels' @()).Count -gt 0 -or
                @(Get-CAInvProperty $_ 'conditions.userRiskLevels' @()).Count -gt 0)
        })
        Complete-CAInvTest -Passed ($riskPolicies.Count -gt 0) `
            -Summary "$($riskPolicies.Count) enabled policies reference sign-in or user risk. Grants and audience coverage are not assessed." `
            -Evidence $riskPolicies
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk-based CA policies could not be read: $($_.Exception.Message)" }
}
