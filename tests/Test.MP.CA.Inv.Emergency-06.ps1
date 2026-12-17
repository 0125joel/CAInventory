function Test-MpCAInvEmergency06 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-06',Title='Break-glass procedure (manual)',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Emergency-06' -ValidDays 90
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The emergency access procedure was confirmed on $($confirmation.Date). The confirmation expires on $($confirmation.Expires)."
    }
    $checklist = @(
        [pscustomobject]@{ Item = 'Credentials'; 'What to confirm' = 'Emergency account credentials are stored in a vault, and no single person can open it alone (four-eyes).' }
        [pscustomobject]@{ Item = 'Workstation'; 'What to confirm' = 'Emergency accounts are only used from a privileged access workstation.' }
        [pscustomobject]@{ Item = 'Physical access'; 'What to confirm' = 'Keys, tokens and printouts are kept in a physically secured place with a known list of who may get them.' }
        [pscustomobject]@{ Item = 'Runbook'; 'What to confirm' = 'A written emergency procedure exists and has been tested, with a report of the test.' }
        [pscustomobject]@{ Item = 'Assignment'; 'What to confirm' = 'The Global Administrator role of the emergency accounts is permanently active, not eligible through PIM.' }
        [pscustomobject]@{ Item = 'Test cadence'; 'What to confirm' = 'The accounts are tested at least every 90 days, and again after changes to IT staff or subscriptions.' }
    )
    $summary = "The emergency access procedure cannot be read from the tenant and needs a manual check.$($confirmation.Note)"
    $expected = 'Every item is confirmed by a person, and the date is recorded in CAInventory.ManualConfirmations.'
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        Complete-CAInvTest -Investigate -Summary $summary -Table $checklist -Expected $expected -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "$summary Account context was not available: $($_.Exception.Message)" -Table $checklist -Expected $expected }
}
