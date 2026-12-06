function Test-MpCaiCondition06 {
    [MaesterTest(Id='MP.CAI.Condition-06',Title='Continuous Access Evaluation per policy',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies' -ApiVersion beta)
        $modes = @(foreach ($policy in $policies) {
            $mode = [string](Get-CaiProperty $policy 'sessionControls.continuousAccessEvaluation.mode' '')
            if ($mode) { [pscustomobject]@{ Id = $policy.id; State = $policy.state; Mode = $mode } }
        })
        $review = @($modes | Where-Object { $_.Mode -ne 'strictEnforcement' })
        if ($review.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Review disabled, strict-location or unrecognized CAE modes. All policy states are included.' -Evidence $review
        }
        Complete-CaiTest -Passed $true -Summary 'No policy specifies a CAE mode needing review; absent modes use tenant defaults.' -Evidence $modes
    }
    catch { Complete-CaiTest -Investigate -Summary "CAE policy modes could not be read: $($_.Exception.Message)" }
}
