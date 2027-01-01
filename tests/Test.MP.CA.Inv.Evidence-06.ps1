function Test-MpCAInvEvidence06 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-06',Title='Evidence readiness',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        $graph = $window.Source -eq 'Graph'
        $hasSignIn = 'SignInLogs' -in @($window.Categories)
        $goneNote = ([string](Format-CAInvGoneWorkspaceNote -Window $window)).Trim()
        $rows = @(
            [pscustomobject]@{ Setting = 'Log source'; Value = if ($graph) { 'Entra (no diagnostic workspace)' } else { 'Log Analytics workspace' }; Wanted = 'A Log Analytics workspace' }
            [pscustomobject]@{ Setting = 'Retention'; Value = "$($window.Retention) days"; Wanted = "At least $($window.Desired) days (your lookback)" }
            [pscustomobject]@{ Setting = 'SignInLogs sent to the workspace'; Value = if ($graph) { 'No workspace' } else { $hasSignIn }; Wanted = 'Yes' }
        )
        $expected = "A diagnostic workspace receives the SignInLogs category and keeps it for at least $($window.Desired) days."
        $name = ([string](Get-CAInvProperty $window 'Workspace' '') -split '/')[-1]
        $link = [ordered]@{ 'Configure diagnostic settings' = 'https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings' }
        $sendStep = 'In **Entra ID** > **Monitoring & health** > **Diagnostic settings**, send **SignInLogs** and **NonInteractiveUserSignInLogs** to a Log Analytics workspace.'
        if ($graph) {
            $steps = @(
                if ($goneNote) { 'In **Entra ID** > **Monitoring & health** > **Diagnostic settings**, edit the setting that still points to the deleted workspace: choose a workspace that exists and select **SignInLogs** and **NonInteractiveUserSignInLogs**.' }
                else { $sendStep }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'send the sign-in logs to a Log Analytics workspace.' -Steps $steps -WatchOut 'Logs are collected from that moment on; older sign-ins do not move to the workspace.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary "No diagnostic workspace receives the Entra sign-in logs, so only the $($window.Effective) days that Entra keeps are available." -Table $rows -Fact ([ordered]@{ 'Deleted workspace' = $goneNote }) -Expected $expected -Evidence $window -Fix $fix
        }
        if ($window.Effective -lt $window.Desired) {
            $steps = @(
                "In the Azure portal, open **Log Analytics workspaces** > $(Format-CAInvFixName $name) > **Tables**, and select **Manage table** on **SigninLogs** and on **AADNonInteractiveUserSignInLogs**."
                "Set the analytics retention to at least $($window.Desired) days, or lower ``CAInventory.LookbackDays``."
                if (-not $hasSignIn) { $sendStep }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal "keep sign-in logs for at least $($window.Desired) days." -Steps $steps -WatchOut 'Longer retention adds cost. Data that is already removed does not come back.' -Link ([ordered]@{ 'Manage data retention' = 'https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure' })
            return Complete-CAInvTest -Passed $false -Summary "The workspace keeps sign-in logs for $($window.Effective) days, shorter than the $($window.Desired) days you asked for." -Table $rows -Expected $expected -Evidence $window -Fix $fix
        }
        if (-not $hasSignIn) {
            $fix = Format-CAInvFix -Goal "send the sign-in logs to $(Format-CAInvFixName $name)." -Steps $sendStep, 'Run the test again after sign-ins have arrived.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'The diagnostic workspace does not receive the SignInLogs category, so sign-ins are not stored there.' -Table $rows -Expected $expected -Evidence $window -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "The workspace receives the sign-in logs and keeps them for $($window.Retention) days, which covers the $($window.Desired) days you asked for." -Table $rows -Evidence $window -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Evidence readiness could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvLogWindowFix -Message $_.Exception.Message -Fallback (Format-CAInvFix -Goal 'let the check read the diagnostic settings and the workspace.' -Steps 'Connect Azure with `Connect-AzAccount` to the same tenant.', 'Give that account read access to the Entra diagnostic settings, the workspace and its `SigninLogs` table.', 'Run the test again.')) }
}
