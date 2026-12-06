function Test-MpCAInvCondition06 {
    [MaesterTest(Id='MP.CA.Inv.Condition-06',Title='Continuous Access Evaluation per policy',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta)
        $modes = @(foreach ($policy in $policies) {
            $mode = [string](Get-CAInvProperty $policy 'sessionControls.continuousAccessEvaluation.mode' '')
            if ($mode) { [pscustomobject]@{ Id = $policy.id; State = $policy.state; Mode = $mode } }
        })
        $review = @($modes | Where-Object { $_.State -ne 'disabled' -and $_.Mode -ne 'strictEnforcement' })
        if ($review.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Review disabled, strict-location or unrecognized CAE modes. Disabled policies are ignored.' -Evidence $review
        }
        Complete-CAInvTest -Passed $true -Summary 'No enabled policy specifies a CAE mode other than strictEnforcement. Disabled policies are not enforced; policies without a mode use tenant defaults.' -Evidence $modes
    }
    catch { Complete-CAInvTest -Investigate -Summary "CAE policy modes could not be read: $($_.Exception.Message)" }
}
