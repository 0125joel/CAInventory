function Test-MpCAInvGovern02 {
    [MaesterTest(Id='MP.CA.Inv.Govern-02',Title='Governance and maintainability',Severity='Medium',Service='None',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Govern-02'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The CA governance register was manually confirmed on $($confirmation.Date) (CAInventory.ManualConfirmations); the confirmation expires on $($confirmation.Expires). The pack does not verify the content."
    }
    Complete-CAInvTest -Investigate -Summary "Confirm CA design ownership, change and review process, naming and documentation, and test, rollback and emergency procedures using the manual governance register.$($confirmation.Note)"
}
