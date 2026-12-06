function Test-MpCAInvEvidence06 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-06',Title='Evidence readiness',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        if ($window.Source -eq 'Graph') {
            return Complete-CAInvTest -Passed $false -Summary "No diagnostic workspace streams Entra sign-in logs; only the Graph retention of $($window.Effective) days is available." -Evidence $window
        }
        if ($window.Effective -lt $window.Desired) {
            return Complete-CAInvTest -Passed $false -Summary "Configured $($window.Source) retention is $($window.Effective) days versus the requested $($window.Desired); log conclusions are limited." -Evidence $window
        }
        if ($window.Source -eq 'Log Analytics' -and 'SignInLogs' -notin @($window.Categories)) {
            return Complete-CAInvTest -Passed $false -Summary 'The selected diagnostic workspace does not list the SignInLogs category; configured retention does not establish sign-in collection.' -Evidence $window
        }
        Complete-CAInvTest -Passed $true -Summary "Configured $($window.Source) retention covers $($window.Desired) days and diagnostic settings for SignInLogs are present. This does not prove complete collection." -Evidence $window
    }
    catch { Complete-CAInvTest -Investigate -Summary "Evidence readiness could not be assessed: $($_.Exception.Message)" }
}
