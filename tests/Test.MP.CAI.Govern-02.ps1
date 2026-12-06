function Test-MpCaiGovern02 {
    [MaesterTest(Id='MP.CAI.Govern-02',Title='Governance and maintainability',Severity='Medium',Service='None',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CaiManualConfirmation -Id 'MP.CAI.Govern-02'
    if ($confirmation.Valid) {
        return Complete-CaiTest -Passed $true -Summary "The CA governance register was manually confirmed on $($confirmation.Date) (CAInventory.ManualConfirmations); the confirmation expires on $($confirmation.Expires). The pack does not verify the content."
    }
    Complete-CaiTest -Investigate -Summary "Confirm CA design ownership, change and review process, naming and documentation, and test, rollback and emergency procedures using the manual governance register.$($confirmation.Note)"
}
