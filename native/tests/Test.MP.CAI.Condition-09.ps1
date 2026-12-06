function Test-MpCaiCondition09 {
    [MaesterTest(Id='MP.CAI.Condition-09',Title='Legacy authentication usage',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CaiSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No sign-in evidence was returned; legacy usage cannot be ruled out.'
        }
        $legacy = @(Get-CaiSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary "$($legacy.Count) successful sign-ins used a known legacy client; unknown client types are excluded." -Evidence $legacy
        }
        Complete-CaiTest -Investigate -Summary 'No successful known legacy-client sign-ins were observed; this is not proof of non-use or complete retention.'
    }
    catch { Complete-CaiTest -Investigate -Summary "Legacy authentication usage could not be assessed: $($_.Exception.Message)" }
}
