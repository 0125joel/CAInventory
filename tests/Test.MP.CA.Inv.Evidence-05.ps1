function Test-MpCAInvEvidence05 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-05',Title='Effective log window (retention)',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        $retentionText = if ($window.Source -eq 'Graph') { "Without a diagnostic workspace, Entra keeps sign-in logs for $($window.Retention) days" } else { "The Log Analytics workspace keeps sign-in logs for $($window.Retention) days" }
        $goneNote = Format-CAInvGoneWorkspaceNote -Window $window
        if ($goneNote) { $goneNote = " $goneNote" }
        $rows = @(
            [pscustomobject]@{ Setting = 'Log source'; Value = if ($window.Source -eq 'Graph') { 'Entra (no diagnostic workspace)' } else { 'Log Analytics workspace' }; Wanted = '' }
            [pscustomobject]@{ Setting = 'Retention'; Value = "$($window.Retention) days"; Wanted = "At least $($window.Desired) days (your lookback)" }
        )
        if ($window.Effective -lt $window.Desired) {
            return Complete-CAInvTest -Passed $false -Summary "$retentionText, shorter than the $($window.Desired) days you asked for, so older sign-ins cannot be analyzed.$goneNote" -Table $rows -Expected "Sign-in logs are kept for at least $($window.Desired) days. Raise the retention or lower CAInventory.LookbackDays." -Evidence $window
        }
        Complete-CAInvTest -Passed $true -Summary "$retentionText, which covers the $($window.Desired) days you asked for.$goneNote" -Table $rows -Evidence $window
    }
    catch { Complete-CAInvTest -Investigate -Summary "The log window could not be determined: $($_.Exception.Message)" }
}
