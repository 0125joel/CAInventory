function Test-MpCAInvEvidence06 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-06',Title='Evidence readiness',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        $graph = $window.Source -eq 'Graph'
        $hasSignIn = 'SignInLogs' -in @($window.Categories)
        $goneNote = Format-CAInvGoneWorkspaceNote -Window $window
        if ($goneNote) { $goneNote = " $goneNote" }
        $rows = @(
            [pscustomobject]@{ Setting = 'Log source'; Value = if ($graph) { 'Entra (no diagnostic workspace)' } else { 'Log Analytics workspace' }; Wanted = 'A Log Analytics workspace' }
            [pscustomobject]@{ Setting = 'Retention'; Value = "$($window.Retention) days"; Wanted = "At least $($window.Desired) days (your lookback)" }
            [pscustomobject]@{ Setting = 'SignInLogs sent to the workspace'; Value = if ($graph) { 'No workspace' } else { $hasSignIn }; Wanted = 'Yes' }
        )
        $expected = "A diagnostic workspace receives the SignInLogs category and keeps it for at least $($window.Desired) days."
        if ($graph) {
            return Complete-CAInvTest -Passed $false -Summary "No diagnostic workspace receives the Entra sign-in logs, so only the $($window.Effective) days that Entra itself keeps are available.$goneNote" -Table $rows -Expected $expected -Evidence $window
        }
        if ($window.Effective -lt $window.Desired) {
            return Complete-CAInvTest -Passed $false -Summary "The workspace keeps sign-in logs for $($window.Effective) days, shorter than the $($window.Desired) days you asked for, so older sign-ins cannot be analyzed." -Table $rows -Expected $expected -Evidence $window
        }
        if (-not $hasSignIn) {
            return Complete-CAInvTest -Passed $false -Summary 'The diagnostic workspace does not receive the SignInLogs category, so sign-ins are not stored there.' -Table $rows -Expected $expected -Evidence $window
        }
        Complete-CAInvTest -Passed $true -Summary "The workspace receives the sign-in logs and keeps them for $($window.Retention) days, which covers the $($window.Desired) days you asked for." -Table $rows -Evidence $window
    }
    catch { Complete-CAInvTest -Investigate -Summary "Evidence readiness could not be assessed: $($_.Exception.Message)" }
}
