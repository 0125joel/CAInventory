function Test-MpCAInvEmergency02 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-02',Title='Break-glass is cloud-only',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' }
        $ga = @(Get-CAInvPermanentGlobalAdminId)
        $evidence = @(foreach ($account in $accounts) {
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true); Enabled=$account.accountEnabled; PermanentGlobalAdmin=($account.id -in $ga) }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; 'Cloud-only' = -not $_.Synced; Enabled = ($_.Enabled -eq $true); 'Permanent Global Administrator' = [bool]$_.PermanentGlobalAdmin }
        })
        $affected = @($accounts | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
        $expected = 'Every emergency account is cloud-only, enabled and has a permanent (not PIM-eligible) Global Administrator assignment.'
        $synced = @($evidence | Where-Object Synced -eq $true)
        if ($synced.Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary "$($synced.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($synced.Count -eq 1) { 'is' } else { 'are' }) synchronized from on-premises, so an outage in the on-premises or hybrid chain can take $(if ($synced.Count -eq 1) { 'it' } else { 'them' }) down too." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence }
        $review = @($evidence | Where-Object { $_.Enabled -ne $true -or -not $_.PermanentGlobalAdmin })
        if ($review.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "No emergency account is synchronized, but $($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($review.Count -eq 1) { 'is' } else { 'are' }) disabled or $(if ($review.Count -eq 1) { 'has' } else { 'have' }) no permanent Global Administrator assignment." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account is cloud-only, enabled and permanently assigned Global Administrator." -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" }
}
