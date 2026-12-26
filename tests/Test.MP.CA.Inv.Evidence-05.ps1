function Test-MpCAInvEvidence05 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-05',Title='Effective log window (retention)',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        # A workspace that does not receive the sign-in logs keeps none, so then the time that Entra keeps them counts.
        $notSent = ''
        if ($window.Source -ne 'Graph' -and 'SignInLogs' -notin @($window.Categories)) {
            $notSent = ([string]$window.Workspace -split '/')[-1]
            $kept = if ((Get-CAInvLicense).EntraIdP1) { 30 } else { 7 }
            $window = [pscustomobject]@{ Source = 'Graph'; Desired = $window.Desired; Retention = $kept; Effective = [Math]::Min($window.Desired, $kept); Workspace = $window.Workspace; Categories = $window.Categories; GoneWorkspaces = @() }
        }
        $retentionText = if ($notSent) { "The workspace '$notSent' does not receive the sign-in logs, and Entra keeps sign-in logs for $($window.Retention) days" } elseif ($window.Source -eq 'Graph') { "Without a diagnostic workspace, Entra keeps sign-in logs for $($window.Retention) days" } else { "The Log Analytics workspace keeps sign-in logs for $($window.Retention) days" }
        $goneNote = Format-CAInvGoneWorkspaceNote -Window $window
        $facts = [ordered]@{}
        if ($goneNote) { $facts['Workspace'] = $goneNote }
        $rows = @(
            [pscustomobject]@{ Setting = 'Log source'; Value = if ($notSent) { 'Entra (the workspace does not receive SignInLogs)' } elseif ($window.Source -eq 'Graph') { 'Entra (no diagnostic workspace)' } else { 'Log Analytics workspace' }; Wanted = '' }
            [pscustomobject]@{ Setting = 'Retention'; Value = "$($window.Retention) days"; Wanted = "At least $($window.Desired) days (your lookback)" }
        )
        if ($window.Effective -lt $window.Desired) {
            $lower = "Do you need less? Set ``CAInventory.LookbackDays`` to $($window.Retention) instead."
            $settingsTable = $null
            if ($window.Source -eq 'Graph') {
                $steps = @(
                    if ($notSent) { "Go to **Entra ID** > **Monitoring & health** > **Diagnostic settings**, edit the setting that sends logs to $(Format-CAInvFixName $notSent) and select **SignInLogs** and **NonInteractiveUserSignInLogs**." }
                    else { 'Go to **Entra ID** > **Monitoring & health** > **Diagnostic settings** and send the sign-in and audit logs to a Log Analytics workspace (`MP.CA.Inv.Evidence-04`).' }
                    "Set the retention of its sign-in and audit tables to at least $($window.Desired) days."
                    $lower
                )
            }
            else {
                $workspace = ([string]$window.Workspace -split '/')[-1]
                $steps = @(
                    "In the Azure portal, go to **Log Analytics workspaces** > $(Format-CAInvFixName $workspace) > **Tables**."
                    'For `SigninLogs`, `AADNonInteractiveUserSignInLogs` and `AuditLogs`: select **Manage table** and set the retention below.'
                    $lower
                )
                $settingsTable = [ordered]@{ 'Analytics retention' = "At least $($window.Desired) days" }
            }
            $fix = Format-CAInvFix -Goal "keep sign-in logs for at least $($window.Desired) days." -Steps $steps -Settings $settingsTable -WatchOut 'Older logs do not come back: the window grows from now on. Longer retention costs money.' -Link ([ordered]@{ 'Manage data retention' = 'https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure' })
            return Complete-CAInvTest -Passed $false -Summary "$retentionText, shorter than the $($window.Desired) days you asked for." -Table $rows -Fact $facts -Expected "Sign-in logs are kept for at least $($window.Desired) days, your lookback." -Evidence $window -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "$retentionText, which covers the $($window.Desired) days you asked for." -Table $rows -Fact $facts -Evidence $window -Fix 'Nothing to fix.'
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
