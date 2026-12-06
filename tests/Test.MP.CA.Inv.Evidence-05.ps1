function Test-MpCAInvEvidence05 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-05',Title='Effective log window (retention)',Product='entra',RelatedProduct='azure',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Azure',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $window = Read-CAInvLogWindow
        if ($window.Effective -lt $window.Desired) {
            return Complete-CAInvTest -Passed $false -Summary "Configured $($window.Source) retention is $($window.Retention) days, shorter than the requested $($window.Desired) days." -Evidence $window
        }
        Complete-CAInvTest -Passed $true -Summary "Configured $($window.Source) retention covers the requested $($window.Desired) days. Retention does not establish log collection or queryable history." -Evidence $window
    }
    catch { Complete-CAInvTest -Investigate -Summary "The log window could not be determined: $($_.Exception.Message)" }
}
