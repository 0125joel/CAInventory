function Test-MpCAInvCondition07 {
    [MaesterTest(Id='MP.CA.Inv.Condition-07',Title='Authentication flows',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows',Author='0125joel')]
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
