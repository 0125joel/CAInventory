function Test-MpCaiEvidence01 {
    [MaesterTest(Id='MP.CAI.Evidence-01',Title='Sign-in logs',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CaiSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No interactive sign-ins were returned; availability and window completeness are not proven.'
        }
        $missing = @($signins | Where-Object { $null -eq (Get-CaiProperty $_ 'status.errorCode') })
        if ($missing.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($missing.Count) sign-ins lack a status code; the summary is incomplete."
        }
        $failed = @($signins | Where-Object { (Get-CaiProperty $_ 'status.errorCode') -ne 0 })
        $applied = @($signins | Where-Object {
            @(@(Get-CaiProperty $_ 'appliedConditionalAccessPolicies' @()) | Where-Object { $_.result -in @('success', 'failure') }).Count -gt 0
        })
        Complete-CaiTest -Passed $true -Summary "Inventoried $($signins.Count) interactive sign-ins: $($failed.Count) failed, $($applied.Count) had a CA decision. This does not prove complete retention."
    }
    catch { Complete-CaiTest -Investigate -Summary "Sign-in logs could not be inventoried: $($_.Exception.Message)" }
}
