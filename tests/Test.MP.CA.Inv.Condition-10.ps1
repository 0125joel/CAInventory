function Test-MpCAInvCondition10 {
    [MaesterTest(Id='MP.CA.Inv.Condition-10',Title='CA policy blocks legacy authentication',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre=('T1078.004','T1110.003'),Control=('cis-m365:5.2.2.3','cisa-scuba:MS.AAD.1.1'),Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $blocking = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
            @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
            @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in @('exchangeActiveSync', 'other') }).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'block'
        })
        if ($blocking.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled all-users blocking policy covers either Exchange ActiveSync or other legacy clients.'
        }
        $signins = @(Read-CAInvSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'A blocking policy exists, but no sign-ins were returned to check for conflicting successful legacy traffic.' -Evidence $blocking
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$($legacy.Count) successful legacy sign-ins were observed despite a blocking policy; review exclusions and timing." -Evidence $legacy
        }
        Complete-CAInvTest -Passed $true -Summary 'An enabled all-users policy blocks at least one legacy client type and no conflicting successful legacy sign-ins were observed. This does not establish coverage of both legacy types or every application.' -Evidence $blocking
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy blocking could not be assessed: $($_.Exception.Message)" }
}
