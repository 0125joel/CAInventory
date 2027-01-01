function Test-MpCAInvGovern02 {
    [MaesterTest(Id='MP.CA.Inv.Govern-02',Title='Governance and maintainability',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='None',Tag='Govern',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Govern-02'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The CA governance review was confirmed on $($confirmation.Date)." -Fact ([ordered]@{ 'Valid until' = [string]$confirmation.Expires }) -Evidence @($confirmation) -Fix 'Nothing to fix.'
    }
    $rows = @(
        [pscustomobject]@{ Confirm = 'Who owns the Conditional Access design, and who approves changes' }
        [pscustomobject]@{ Confirm = 'How changes are made and reviewed' }
        [pscustomobject]@{ Confirm = 'Policies follow a naming convention and are documented' }
        [pscustomobject]@{ Confirm = 'Changes are tested before they go live, and there is a rollback procedure' }
        [pscustomobject]@{ Confirm = 'There is an emergency procedure if Conditional Access locks people out' }
    )
    $fix = Format-CAInvFix -Goal 'agree on the five points in the table, write them down and record the review.' -Steps @(
        'Name who decides about the design of the policies, and who approves changes.'
        'Write down how a change is asked for, checked by a second person and recorded.'
        'Set what a policy is called, and where its purpose is written down.'
        'Test every change in Report-only before it goes on, and write down how to undo it.'
        'Write down what to do when people are locked out.'
        'When all is in place, add `MP.CA.Inv.Govern-02=yyyy-MM-dd`, with the date of the review, to `CAInventory.ManualConfirmations`. It is valid for 365 days.'
    ) -Link ([ordered]@{ 'Plan a Conditional Access deployment' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access' })
    Complete-CAInvTest -Investigate -Summary 'Governance cannot be read from the tenant, so a person has to confirm these five points.' -Table $rows -Fact ([ordered]@{ Confirmation = ([string]$confirmation.Note).Trim() }) -Expected 'Each point is confirmed and the review is recorded with its date.' -Fix $fix
}
