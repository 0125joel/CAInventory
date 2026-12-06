function Test-MpCaiCondition07 {
    [MaesterTest(Id='MP.CAI.Condition-07',Title='Authentication flows',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $flows = @($policies | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string](Get-CaiProperty $_ 'conditions.authenticationFlows.transferMethods' ''))
        })
        if ($flows.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No policy uses the authentication flows condition; review whether device code flow should be restricted.'
        }
        Complete-CaiTest -Passed $true -Summary "$($flows.Count) policies reference authentication flows. Policy state, blocking grants and effective scope are not established by this inventory." -Evidence $flows
    }
    catch { Complete-CaiTest -Investigate -Summary "Authentication flows could not be read: $($_.Exception.Message)" }
}
