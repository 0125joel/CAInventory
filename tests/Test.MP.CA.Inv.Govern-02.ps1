function Test-MpCAInvGovern02 {
    [MaesterTest(Id='MP.CA.Inv.Govern-02',Title='Governance and maintainability',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='None',Tag='Govern',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Govern-02'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The CA governance register was manually confirmed on $($confirmation.Date) (CAInventory.ManualConfirmations); the confirmation expires on $($confirmation.Expires). The pack does not verify the content."
    }
    Complete-CAInvTest -Investigate -Summary "Confirm CA design ownership, change and review process, naming and documentation, and test, rollback and emergency procedures using the manual governance register.$($confirmation.Note)"
}
