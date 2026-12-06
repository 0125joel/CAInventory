function Test-MpCAInvEvidence01 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-01',Title='Sign-in logs',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No interactive sign-ins were returned; availability and window completeness are not proven.'
        }
        $missing = @($signins | Where-Object { $null -eq (Get-CAInvProperty $_ 'status.errorCode') })
        if ($missing.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($missing.Count) sign-ins lack a status code; the summary is incomplete."
        }
        $failed = @($signins | Where-Object { (Get-CAInvProperty $_ 'status.errorCode') -ne 0 })
        $applied = @($signins | Where-Object {
            @(@(Get-CAInvProperty $_ 'appliedConditionalAccessPolicies' @()) | Where-Object { $_.result -in @('success', 'failure') }).Count -gt 0
        })
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($signins.Count) interactive sign-ins: $($failed.Count) failed, $($applied.Count) had a CA decision. This does not prove complete retention."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Sign-in logs could not be inventoried: $($_.Exception.Message)" }
}
