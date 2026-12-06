function Test-MpCaiEvidence05 {
    [MaesterTest(Id='MP.CAI.Evidence-05',Title='Effective log window (retention)',Severity='Info',Service='Azure',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CaiLogWindow
        if ($window.Effective -lt $window.Desired) {
            return Complete-CaiTest -Passed $false -Summary "Configured $($window.Source) retention is $($window.Retention) days, shorter than the requested $($window.Desired) days." -Evidence $window
        }
        Complete-CaiTest -Passed $true -Summary "Configured $($window.Source) retention covers the requested $($window.Desired) days. Retention does not establish log collection or queryable history." -Evidence $window
    }
    catch { Complete-CaiTest -Investigate -Summary "The log window could not be determined: $($_.Exception.Message)" }
}
