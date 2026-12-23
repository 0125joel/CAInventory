function Test-MpCAInvAuth15 {
    [MaesterTest(Id='MP.CA.Inv.Auth-15',Title='Self-service password reset',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='None',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-deploy',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Auth-15'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "Self-service password reset was confirmed by hand on $($confirmation.Date)." -Fact ([ordered]@{ 'Valid until' = [string]$confirmation.Expires }) -Evidence @($confirmation) -Fix 'Nothing to fix.'
    }
    $rows = @(
        [pscustomobject]@{ 'To confirm' = 'Self-service password reset is on'; Where = 'Entra admin center, Password reset, Properties' }
        [pscustomobject]@{ 'To confirm' = 'It covers the people you intend'; Where = 'Entra admin center, Password reset, Properties' }
        [pscustomobject]@{ 'To confirm' = 'Password writeback works (hybrid tenants)'; Where = 'Entra admin center, Password reset, On-premises integration' }
    )
    $fix = Format-CAInvFix -Goal 'review self-service password reset and record the review.' -Steps @(
        'Go to **Entra ID** > **Password reset** > **Properties** and check who may reset their own password. `MP.CA.Inv.Auth-20` checks the separate setting for administrators.'
        'Under **Authentication methods**, check how many methods are needed. One weak method is an easy way in.'
        'For accounts from Active Directory, check password writeback under **On-premises integration**.'
        'Under **Notifications**, check that people get a message when their password is reset.'
        'When all is as intended, add `MP.CA.Inv.Auth-15=yyyy-MM-dd`, with the date of the review, to `CAInventory.ManualConfirmations`. It is valid for 365 days.'
    ) -Link ([ordered]@{ 'Enable self-service password reset' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/tutorial-enable-sspr' })
    Complete-CAInvTest -Investigate -Summary 'Check self-service password reset by hand: Graph cannot show all of it.' -Table $rows -Fact ([ordered]@{ Confirmation = ([string]$confirmation.Note).Trim() }) -Expected 'A recorded review no older than a year in CAInventory.ManualConfirmations.' -Fix $fix
}
