function Test-MpCAInvEmergency02 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-02',Title='Break-glass is cloud-only',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control=('cis-m365:1.1.1','cisa-scuba:MS.AAD.7.3'),Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess cloud-only status and permanent-GA readiness.' }
        $ga = @(Get-CAInvPermanentGlobalAdminId)
        $evidence = @(foreach ($account in $accounts) {
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true); Enabled=$account.accountEnabled; PermanentGlobalAdmin=($account.id -in $ga) }
        })
        if (@($evidence | Where-Object Synced -eq $true).Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary 'At least one confirmed emergency account is synchronized rather than cloud-only.' -Evidence $evidence }
        if (@($evidence | Where-Object { $_.Enabled -ne $true -or -not $_.PermanentGlobalAdmin }).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Confirmed emergency accounts are not synchronized, but enabled state or permanent Global Administrator assignment requires review.' -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'All confirmed emergency accounts are cloud-only, enabled and permanently assigned Global Administrator.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" }
}
