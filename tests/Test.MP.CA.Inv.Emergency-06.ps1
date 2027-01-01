function Test-MpCAInvEmergency06 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-06',Title='Break-glass procedure (manual)',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Emergency-06' -ValidDays 90
    if ($confirmation.Valid) {
        return Complete-CAInvTest -Passed $true -Summary "The emergency access procedure was confirmed on $($confirmation.Date). The confirmation expires on $($confirmation.Expires)." -Evidence ([pscustomobject]@{ Setting = 'CAInventory.ManualConfirmations'; Confirmation = $confirmation }) -Fix 'Nothing to fix.'
    }
    $checklist = @(
        [pscustomobject]@{ Item = 'Credentials'; 'What to confirm' = 'Stored in a vault that no single person can open alone.' }
        [pscustomobject]@{ Item = 'Workstation'; 'What to confirm' = 'Only used from a privileged access workstation.' }
        [pscustomobject]@{ Item = 'Physical access'; 'What to confirm' = 'Keys, tokens and printouts are locked away; you know who may get them.' }
        [pscustomobject]@{ Item = 'Runbook'; 'What to confirm' = 'A written emergency procedure exists and was tested, with a report.' }
        [pscustomobject]@{ Item = 'Response'; 'What to confirm' = 'Someone acts on the alert of a sign-in. MP.CA.Inv.Emergency-10 checks the alert itself.' }
        [pscustomobject]@{ Item = 'Assignment'; 'What to confirm' = 'Global Administrator is permanently active, not PIM-eligible.' }
        [pscustomobject]@{ Item = 'Test cadence'; 'What to confirm' = 'Tested at least every 90 days, and after IT staff or subscription changes.' }
    )
    $summary = 'The emergency access procedure cannot be read from the tenant and needs a manual check.'
    $expected = 'Every item is confirmed by a person, and the date is recorded in CAInventory.ManualConfirmations.'
    $facts = [ordered]@{ Confirmation = ($confirmation.Note -replace ' To record a completed review.*$').Trim() }
    $fix = Format-CAInvFix -Goal 'confirm the emergency access procedure and record it.' -Steps @(
        'Check each item in the table with the people who would use the procedure in an emergency.'
        'Test each emergency account: sign in with its key or certificate (`MP.CA.Inv.Emergency-05`).'
        'Is an item not right? Fix it first, such as a vault that no single person can open, and steps you can read when the tenant is unreachable.'
        'When all of it is right, add `MP.CA.Inv.Emergency-06=yyyy-MM-dd`, with today''s date, to `CAInventory.ManualConfirmations` under **GlobalSettings** in `maester-config.json`. It is valid for 90 days.'
    ) -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        $users = @($accounts | ForEach-Object { [pscustomobject]@{ 'Emergency account' = $_.userPrincipalName } })
        Complete-CAInvTest -Investigate -Summary $summary -Table $checklist -UserTable $users -Fact $facts -Expected $expected -Evidence $accounts -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "$summary Account context was not available: $($_.Exception.Message)" -Table $checklist -Fact $facts -Expected $expected -Fix $fix }
}
