function Test-MpCAInvGovern02 {
    [MaesterTest(Id='MP.CA.Inv.Govern-02',Title='Governance and maintainability',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='None',Tag='Govern',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Govern-02'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The CA governance review was confirmed on $($confirmation.Date) and stays valid until $($confirmation.Expires)."
    }
    $rows = @(
        [pscustomobject]@{ Confirm = 'Who owns the Conditional Access design, and who approves changes' }
        [pscustomobject]@{ Confirm = 'How changes are made and reviewed' }
        [pscustomobject]@{ Confirm = 'Policies follow a naming convention and are documented' }
        [pscustomobject]@{ Confirm = 'Changes are tested before they go live, and there is a rollback procedure' }
        [pscustomobject]@{ Confirm = 'There is an emergency procedure if Conditional Access locks people out' }
    )
    Complete-CAInvTest -Investigate -Summary "Governance cannot be read from the tenant, so a person has to confirm these five points.$($confirmation.Note)" -Table $rows -Expected 'Each point is confirmed and the review is recorded with its date.'
}
