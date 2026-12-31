function Test-MpCAInvEmergency09 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-09',Title='Break-glass uses the .onmicrosoft.com domain',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag='Emergency',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        # Learn (set-up-tenants-windows-365-gcc): onmicrosoft.com for commercial, onmicrosoft.us for US Government. Learn names *.partner.onmschina.cn only as a Microsoft Entra endpoint in China, not as an account domain, so China is not accepted.
        $gaps = @($accounts | Where-Object { [string]$_.userPrincipalName -notmatch '(?i)@[^@]+\.onmicrosoft\.(com|us)$' })
        $rows = @($accounts | ForEach-Object {
            [pscustomobject]@{ User = $_.userPrincipalName; 'UPN domain' = ([string]$_.userPrincipalName -replace '^.*@', ''); 'Uses onmicrosoft domain' = ([string]$_.userPrincipalName -match '(?i)@[^@]+\.onmicrosoft\.(com|us)$') }
        })
        if ($gaps.Count -gt 0) {
            $affected = @($gaps | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            $names = @($gaps | ForEach-Object userPrincipalName)
            $fix = Format-CAInvFix -Goal "move $(Format-CAInvFixName $names) to your onmicrosoft domain: .onmicrosoft.com, or .onmicrosoft.us for US Government." -Steps @(
                "Go to **Entra ID** > **Users**, open $(Format-CAInvFixName $names) and change the user principal name to your onmicrosoft domain (.onmicrosoft.com, or .onmicrosoft.us for US Government)."
                'Update `CAInventory.EmergencyAccountUpn` if you use it. With `CAInventory.EmergencyAccountId` nothing changes.'
                'Update the written procedure, and sign in once to test the account and its key.'
            ) -WatchOut 'A passkey can still show the old name. If signing in fails, register the key again.' -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            return Complete-CAInvTest -Passed $false -Summary "$($gaps.Count) of $(Format-CAInvCount $accounts.Count 'emergency account') $(if ($gaps.Count -eq 1) { 'does' } else { 'do' }) not use an onmicrosoft address (.onmicrosoft.com or .onmicrosoft.us)." -Table $rows -Fact ([ordered]@{ Risk = 'Their sign-in depends on your custom domain, its federation and DNS.' }) -Expected 'Every emergency account has a user principal name that ends in .onmicrosoft.com or .onmicrosoft.us.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $accounts -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account uses an onmicrosoft address (.onmicrosoft.com or .onmicrosoft.us).' -Table $rows -Evidence $accounts -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account UPN data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All') }
}
