function Test-MpCaiEvidence09 {
    [MaesterTest(Id='MP.CAI.Evidence-09',Title='Risk-based CA policy present',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies')
        $riskPolicies = @($policies | Where-Object {
            $_.state -eq 'enabled' -and (
                @(Get-CaiProperty $_ 'conditions.signInRiskLevels' @()).Count -gt 0 -or
                @(Get-CaiProperty $_ 'conditions.userRiskLevels' @()).Count -gt 0)
        })
        Complete-CaiTest -Passed ($riskPolicies.Count -gt 0) `
            -Summary "$($riskPolicies.Count) enabled policies reference sign-in or user risk. Grants and audience coverage are not assessed." `
            -Evidence $riskPolicies
    }
    catch { Complete-CaiTest -Investigate -Summary "Risk-based CA policies could not be read: $($_.Exception.Message)" }
}
