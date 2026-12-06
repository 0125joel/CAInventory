function Test-MpCAInvCondition09 {
    [MaesterTest(Id='MP.CA.Inv.Condition-09',Title='Legacy authentication usage',Product='entra',Feature='monitoring',Area='authentication',ResourceType='User',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-in data' -Summary 'No sign-ins were returned; legacy usage cannot be assessed.'
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$($legacy.Count) successful sign-ins used a known legacy client; unknown client types are excluded." -Evidence $legacy
        }
        Complete-CAInvTest -Passed $true -Summary "No successful known legacy-client sign-ins were observed in the retained $($signins.Count) sign-in entries. Absence in the retained window is not proof of non-use."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy authentication usage could not be assessed: $($_.Exception.Message)" }
}
