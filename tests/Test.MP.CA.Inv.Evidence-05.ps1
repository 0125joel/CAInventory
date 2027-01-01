function Test-MpCAInvEvidence05 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-05',Title='Effective log window (retention)',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = $read = Read-CAInvLogWindow
        # A workspace that does not receive the sign-in logs keeps none, so then the time that Entra keeps them counts.
        $notSent = ''
        if ($window.Source -ne 'Graph' -and 'SignInLogs' -notin @($window.Categories)) {
            $notSent = ([string]$window.Workspace -split '/')[-1]
            $kept = if ((Get-CAInvLicense).EntraIdP1) { 30 } else { 7 }
            $window = [pscustomobject]@{ Source = 'Graph'; Desired = $window.Desired; Retention = $kept; Effective = [Math]::Min($window.Desired, $kept); Workspace = $window.Workspace; Categories = $window.Categories; GoneWorkspaces = @() }
        }
        $retentionText = if ($notSent) { "The workspace '$notSent' does not receive the sign-in logs, and Entra keeps sign-in logs for $($window.Retention) days" } elseif ($window.Source -eq 'Graph') { "Without a diagnostic workspace, Entra keeps sign-in logs for $($window.Retention) days" } else { "The Log Analytics workspace keeps sign-in logs for $($window.Retention) days" }
        $goneNote = Format-CAInvGoneWorkspaceNote -Window $window
        $facts = [ordered]@{ 'Workspace not read' = Format-CAInvUnreadWorkspaceNote -Window $read }
        if ($goneNote) { $facts['Workspace'] = $goneNote }
        $rows = @(
            [pscustomobject]@{ Setting = 'Log source'; Value = if ($notSent) { 'Entra (the workspace does not receive SignInLogs)' } elseif ($window.Source -eq 'Graph') { 'Entra (no diagnostic workspace)' } else { 'Log Analytics workspace' }; Wanted = '' }
            [pscustomobject]@{ Setting = 'Retention'; Value = "$($window.Retention) days"; Wanted = "At least $($window.Desired) days (your lookback)" }
        )
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$retentionText. You asked for $($window.Desired) days (your lookback)." -Table $rows -Fact $facts -Evidence $window -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Evidence-06` judges how long the sign-in logs are kept.'
    }
    catch {
        $fix = Get-CAInvLogWindowFix -Message $_.Exception.Message -Fallback (Format-CAInvFix -Goal 'let the check read the log window.' -Steps @(
                'Connect to Azure with `Connect-AzAccount` in the tenant of this run.'
                'Give the account **Reader** on the subscription or resource group of the workspace, and access to the Entra diagnostic settings.'
                'Run the test again.'
            ))
        Complete-CAInvTest -Investigate -Summary "The log window could not be determined: $($_.Exception.Message)" -Fix $fix
    }
}
