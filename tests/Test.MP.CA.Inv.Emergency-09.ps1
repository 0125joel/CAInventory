function Test-MpCAInvEmergency09 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-09',Title='Break-glass uses the .onmicrosoft.com domain',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag='Emergency',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn.' }
        $gaps = @($accounts | Where-Object { [string]$_.userPrincipalName -notmatch '(?i)@[^@]+\.onmicrosoft\.com$' })
        $rows = @($accounts | ForEach-Object {
            [pscustomobject]@{ User = $_.userPrincipalName; 'UPN domain' = ([string]$_.userPrincipalName -replace '^.*@', ''); 'Uses onmicrosoft.com' = ([string]$_.userPrincipalName -match '(?i)@[^@]+\.onmicrosoft\.com$') }
        })
        if ($gaps.Count -gt 0) {
            $affected = @($gaps | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            return Complete-CAInvTest -Passed $false -Summary "$($gaps.Count) of $(Format-CAInvCount $accounts.Count 'emergency account') $(if ($gaps.Count -eq 1) { 'does' } else { 'do' }) not use an onmicrosoft.com address, so $(if ($gaps.Count -eq 1) { 'its' } else { 'their' }) sign-in depends on your custom domain, its federation and DNS." -Table $rows -Expected 'Every emergency account has a user principal name that ends in .onmicrosoft.com.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $accounts
        }
        Complete-CAInvTest -Passed $true -Summary "Every emergency account uses an onmicrosoft.com address, which does not depend on custom-domain federation or DNS." -Table $rows -Evidence $accounts
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account UPN data unavailable: $($_.Exception.Message)" }
}
