function Test-MpCAInvEvidence01 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-01',Title='Sign-in logs',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No interactive sign-ins were returned, so there is nothing to summarize.' -Expected 'Interactive sign-ins are returned for the lookback window. Check the permissions and the sign-in log retention.'
        }
        $missing = @($signins | Where-Object { $null -eq (Get-CAInvProperty $_ 'status.errorCode') })
        if ($missing.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount (Measure-CAInvSignIn $missing) 'sign-in') $(if ((Measure-CAInvSignIn $missing) -eq 1) { 'has' } else { 'have' }) no status code, so failed sign-ins cannot be counted reliably." -Expected 'Every sign-in has a status code.'
        }
        $failed = @($signins | Where-Object { (Get-CAInvProperty $_ 'status.errorCode') -ne 0 })
        $applied = @($signins | Where-Object {
            @(@(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()) | Where-Object { $_.result -in @('success', 'failure') }).Count -gt 0
        })
        $rows = @(
            [pscustomobject]@{ Measure = 'Interactive sign-ins'; Count = (Measure-CAInvSignIn $signins) }
            [pscustomobject]@{ Measure = 'Failed'; Count = (Measure-CAInvSignIn $failed) }
            [pscustomobject]@{ Measure = 'With a Conditional Access decision'; Count = (Measure-CAInvSignIn $applied) }
        )
        Complete-CAInvTest -Passed $true -Summary "The sign-in log holds $(Format-CAInvCount (Measure-CAInvSignIn $signins) 'interactive sign-in'). $(Measure-CAInvSignIn $failed) failed and $(Measure-CAInvSignIn $applied) had a Conditional Access decision." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Sign-in logs could not be read: $($_.Exception.Message)" }
}
