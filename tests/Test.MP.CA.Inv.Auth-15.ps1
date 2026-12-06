function Test-MpCAInvAuth15 {
    [MaesterTest(Id='MP.CA.Inv.Auth-15',Title='Self-service password reset',Severity='Medium',Service='None',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Auth-15'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "Self-service password reset was manually confirmed on $($confirmation.Date) (CAInventory.ManualConfirmations); the confirmation expires on $($confirmation.Expires). The pack does not verify the content."
    }
    Complete-CAInvTest -Investigate -Summary "Manually verify self-service password reset enablement, targeting and password writeback in the Entra portal; Graph does not establish all of these.$($confirmation.Note)"
}
