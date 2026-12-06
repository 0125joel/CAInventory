function Test-MpCAInvCondition08 {
    [MaesterTest(Id='MP.CA.Inv.Condition-08',Title="Deprecated grant control 'approved client app'",Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $deprecated = @($policies | Where-Object {
            $_.state -ne 'disabled' -and @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'approvedApplication'
        })
        if ($deprecated.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($deprecated.Count) non-disabled policies use the deprecated approved client app control; review migration." -Evidence $deprecated
        }
        Complete-CAInvTest -Passed $true -Summary 'No non-disabled policy uses the deprecated approved client app control.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Deprecated grants could not be assessed: $($_.Exception.Message)" }
}
