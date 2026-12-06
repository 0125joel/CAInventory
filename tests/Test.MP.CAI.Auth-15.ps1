function Test-MpCaiAuth15 {
    [MaesterTest(Id='MP.CAI.Auth-15',Title='Self-service password reset',Severity='Medium',Service='None',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CaiManualConfirmation -Id 'MP.CAI.Auth-15'
    if ($confirmation.Valid) {
        return Complete-CaiTest -Passed $true -Summary "Self-service password reset was manually confirmed on $($confirmation.Date) (CAInventory.ManualConfirmations); the confirmation expires on $($confirmation.Expires). The pack does not verify the content."
    }
    Complete-CaiTest -Investigate -Summary "Manually verify self-service password reset enablement, targeting and password writeback in the Entra portal; Graph does not establish all of these.$($confirmation.Note)"
}
