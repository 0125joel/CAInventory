function Test-MpCaiEmergency02 {
    [MaesterTest(Id='MP.CAI.Emergency-02',Title='Break-glass is cloud-only',Severity='High',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CaiEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CaiTest -Investigate -Summary 'No explicitly configured emergency accounts; cloud-only status and permanent-GA readiness cannot be assessed.' }
        $roles = @(Read-CaiIdentityRole)
        $ga = @($roles | Where-Object {
            ($_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator') -and
            $_.assignmentType -eq 'Assigned' -and [string]::IsNullOrEmpty([string]$_.endDateTime)
        } | ForEach-Object principalId)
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
