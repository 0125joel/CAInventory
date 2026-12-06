function Test-MpCAInvEmergency06 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-06',Title='Break-glass procedure (manual)',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Emergency-06'
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The emergency access procedure was manually confirmed on $($confirmation.Date) (CAInventory.ManualConfirmations); the confirmation expires on $($confirmation.Expires). The pack does not verify the content."
    }
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        Complete-CAInvTest -Investigate -Summary "Manual evidence is required for credential vaulting, four-eyes access, privileged workstation use, physical access and the emergency runbook. Graph cannot approve these procedures; configured accounts are context only.$($confirmation.Note)" -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency procedure remains manual; account context unavailable: $($_.Exception.Message)$($confirmation.Note)" }
}
