function Test-MpCAInvCondition08 {
    [MaesterTest(Id='MP.CA.Inv.Condition-08',Title="Deprecated grant control 'approved client app'",Product='entra',RelatedProduct='intune',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app',Author='0125joel')]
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
