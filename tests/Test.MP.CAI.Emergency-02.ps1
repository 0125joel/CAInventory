function Test-MpCaiEmergency02 {
    [MaesterTest(Id='MP.CAI.Emergency-02',Title='Break-glass is cloud-only',Severity='High',Service='Graph',Product='entra',Control=('cis-m365:1.1.1','cisa-scuba:MS.AAD.7.3'),Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CaiEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CaiTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess cloud-only status and permanent-GA readiness.' }
        $ga = @(Get-CaiPermanentGlobalAdminId)
        $evidence = @(foreach ($account in $accounts) {
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true); Enabled=$account.accountEnabled; PermanentGlobalAdmin=($account.id -in $ga) }
        })
        if (@($evidence | Where-Object Synced -eq $true).Count -gt 0) { return Complete-CaiTest -Passed $false -Summary 'At least one confirmed emergency account is synchronized rather than cloud-only.' -Evidence $evidence }
        if (@($evidence | Where-Object { $_.Enabled -ne $true -or -not $_.PermanentGlobalAdmin }).Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Confirmed emergency accounts are not synchronized, but enabled state or permanent Global Administrator assignment requires review.' -Evidence $evidence
        }
        Complete-CaiTest -Passed $true -Summary 'All confirmed emergency accounts are cloud-only, enabled and permanently assigned Global Administrator.' -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" }
}
