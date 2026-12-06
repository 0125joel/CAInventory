function Test-MpCaiEvidence06 {
    [MaesterTest(Id='MP.CAI.Evidence-06',Title='Evidence readiness',Severity='Medium',Service='Azure',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CaiLogWindow
        if ($window.Source -eq 'Graph') {
            return Complete-CaiTest -Passed $false -Summary "No diagnostic workspace streams Entra sign-in logs; only the Graph retention of $($window.Effective) days is available." -Evidence $window
        }
        if ($window.Effective -lt $window.Desired) {
            return Complete-CaiTest -Passed $false -Summary "Configured $($window.Source) retention is $($window.Effective) days versus the requested $($window.Desired); log conclusions are limited." -Evidence $window
        }
        if ($window.Source -eq 'Log Analytics' -and 'SignInLogs' -notin @($window.Categories)) {
            return Complete-CaiTest -Passed $false -Summary 'The selected diagnostic workspace does not list the SignInLogs category; configured retention does not establish sign-in collection.' -Evidence $window
        }
        Complete-CaiTest -Passed $true -Summary "Configured $($window.Source) retention covers $($window.Desired) days and diagnostic settings for SignInLogs are present. This does not prove complete collection." -Evidence $window
    }
    catch { Complete-CaiTest -Investigate -Summary "Evidence readiness could not be assessed: $($_.Exception.Message)" }
}
