function Test-MpCaiEmergency09 {
    [MaesterTest(Id='MP.CAI.Emergency-09',Title='Break-glass uses the .onmicrosoft.com domain',Severity='High',Service='Graph',Product='entra',Control='mcsb-v2:PA-5',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CaiEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CaiTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess emergency UPN domains.' }
        $gaps = @($accounts | Where-Object { [string]$_.userPrincipalName -notmatch '(?i)@[^@]+\.onmicrosoft\.com$' })
        Complete-CaiTest -Passed ($gaps.Count -eq 0) -Summary "$($gaps.Count) confirmed emergency accounts do not use an onmicrosoft.com UPN domain. This domain avoids custom-domain federation and DNS dependencies." -Evidence $accounts
    }
    catch { Complete-CaiTest -Investigate -Summary "Emergency-account UPN data unavailable: $($_.Exception.Message)" }
}
