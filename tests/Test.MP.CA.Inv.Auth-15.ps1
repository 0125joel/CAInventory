function Test-MpCAInvAuth15 {
    [MaesterTest(Id='MP.CA.Inv.Auth-15',Title='Self-service password reset',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='None',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-deploy',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Auth-15'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "Self-service password reset was confirmed by hand on $($confirmation.Date). The confirmation is valid until $($confirmation.Expires)."
    }
    $rows = @(
        [pscustomobject]@{ 'To confirm' = 'Self-service password reset is on'; Where = 'Entra admin center, Password reset, Properties' }
        [pscustomobject]@{ 'To confirm' = 'It covers the people you intend'; Where = 'Entra admin center, Password reset, Properties' }
        [pscustomobject]@{ 'To confirm' = 'Password writeback works (hybrid tenants)'; Where = 'Entra admin center, Password reset, On-premises integration' }
    )
    Complete-CAInvTest -Investigate -Summary "Check self-service password reset by hand in the Entra admin center; Graph cannot show all of it.$($confirmation.Note)" -Table $rows -Expected 'A recorded review no older than a year in CAInventory.ManualConfirmations.'
}
