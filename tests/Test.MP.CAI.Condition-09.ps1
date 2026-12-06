function Test-MpCaiCondition09 {
    [MaesterTest(Id='MP.CAI.Condition-09',Title='Legacy authentication usage',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CaiSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CaiTest -Skipped -SkipReason 'No sign-in data' -Summary 'No sign-ins were returned; legacy usage cannot be assessed.'
        }
        $legacy = @(Get-CaiSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            return Complete-CaiTest -Passed $false -Summary "$($legacy.Count) successful sign-ins used a known legacy client; unknown client types are excluded." -Evidence $legacy
        }
        Complete-CaiTest -Passed $true -Summary "No successful known legacy-client sign-ins were observed in the retained $($signins.Count) sign-in entries. Absence in the retained window is not proof of non-use."
    }
    catch { Complete-CaiTest -Investigate -Summary "Legacy authentication usage could not be assessed: $($_.Exception.Message)" }
}
