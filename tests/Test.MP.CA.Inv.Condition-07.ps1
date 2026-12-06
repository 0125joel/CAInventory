function Test-MpCAInvCondition07 {
    [MaesterTest(Id='MP.CA.Inv.Condition-07',Title='Authentication flows',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $flows = @($policies | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string](Get-CAInvProperty $_ 'conditions.authenticationFlows.transferMethods' ''))
        })
        if ($flows.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No policy uses the authentication flows condition; review whether device code flow should be restricted.'
        }
        Complete-CAInvTest -Passed $true -Summary "$($flows.Count) policies reference authentication flows. Policy state, blocking grants and effective scope are not established by this inventory." -Evidence $flows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" }
}
