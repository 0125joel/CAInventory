function Test-MpCaiEvidence06 {
    [MaesterTest(Id='MP.CAI.Evidence-06',Title='Evidence readiness',Severity='Medium',Service='Azure',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CaiLogWindow
        if ($window.Effective -lt $window.Desired) {
            return Complete-CaiTest -Investigate -Summary "Configured $($window.Source) retention is $($window.Effective) days versus the requested $($window.Desired); log conclusions are limited." -Evidence $window
        }
        if ($window.Source -eq 'Log Analytics' -and 'SignInLogs' -notin @($window.Categories)) {
            return Complete-CaiTest -Investigate -Summary 'The selected diagnostic workspace does not list the SignInLogs category; configured retention does not establish sign-in collection.' -Evidence $window
        }
        Complete-CaiTest -Investigate -Summary "Configured $($window.Source) retention covers $($window.Desired) days, but retention and diagnostic settings alone cannot prove complete collection or queryable history." -Evidence $window
    }
    catch { Complete-CaiTest -Investigate -Summary "Evidence readiness could not be assessed: $($_.Exception.Message)" }
}
