function Test-MpCAInvEmergency09 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-09',Title='Break-glass uses the .onmicrosoft.com domain',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag='Emergency',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess emergency UPN domains.' }
        $gaps = @($accounts | Where-Object { [string]$_.userPrincipalName -notmatch '(?i)@[^@]+\.onmicrosoft\.com$' })
        Complete-CAInvTest -Passed ($gaps.Count -eq 0) -Summary "$($gaps.Count) confirmed emergency accounts do not use an onmicrosoft.com UPN domain. This domain avoids custom-domain federation and DNS dependencies." -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account UPN data unavailable: $($_.Exception.Message)" }
}
