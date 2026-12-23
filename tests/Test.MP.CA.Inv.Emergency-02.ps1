function Test-MpCAInvEmergency02 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-02',Title='Break-glass is cloud-only',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        $ga = @(Get-CAInvPermanentGlobalAdminId)
        $evidence = @(foreach ($account in $accounts) {
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true); Enabled=$account.accountEnabled; PermanentGlobalAdmin=($account.id -in $ga) }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; 'Cloud-only' = -not $_.Synced; Enabled = ($_.Enabled -eq $true); 'Permanent Global Administrator' = [bool]$_.PermanentGlobalAdmin }
        })
        $expected = 'Every emergency account is cloud-only, enabled and has a permanent (not PIM-eligible) Global Administrator assignment.'
        $raw = [pscustomobject]@{ Accounts = $accounts; PermanentGlobalAdminIds = $ga; Assessment = $evidence }
        $synced = @($evidence | Where-Object Synced -eq $true)
        $disabled = @($evidence | Where-Object { $_.Synced -ne $true -and $_.Enabled -ne $true })
        $noGa = @($evidence | Where-Object { $_.Synced -ne $true -and -not $_.PermanentGlobalAdmin })
        $review = @($evidence | Where-Object { $_.Enabled -ne $true -or -not $_.PermanentGlobalAdmin })
        if ($synced.Count -gt 0 -or $review.Count -gt 0) {
            $steps = @(
                if ($synced.Count -gt 0) { "Replace $(Format-CAInvFixName @($synced.User)): create a cloud-only account on .onmicrosoft.com with permanent Global Administrator and a security key, excluded from Conditional Access." }
                if ($synced.Count -gt 0) { 'Put the new account in `CAInventory.EmergencyAccountUpn` instead of the synchronized one, and take the old one out of Global Administrator.' }
                if ($disabled.Count -gt 0) { "Go to **Entra ID** > **Users**, open $(Format-CAInvFixName @($disabled.User)) and enable the account. Sign in once to test it." }
                if ($noGa.Count -gt 0) { "Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and give $(Format-CAInvFixName @($noGa.User)) an **Active**, **Permanently assigned** Global Administrator assignment." }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'make every emergency account cloud-only, enabled and permanently Global Administrator.' -Steps $steps -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            $bad = @(@($synced.User) + @($review.User) | Select-Object -Unique)
            $affected = @($accounts | Where-Object { $_.userPrincipalName -in $bad } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            if ($synced.Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary "$($synced.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($synced.Count -eq 1) { 'is' } else { 'are' }) synchronized from on-premises." -Table $rows -Fact ([ordered]@{ Risk = 'An outage in the on-premises or hybrid chain can take a synchronized account down too.' }) -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix }
            return Complete-CAInvTest -Passed $false -Summary "No emergency account is synchronized, but $($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($review.Count -eq 1) { 'is' } else { 'are' }) disabled or not permanently Global Administrator." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account is cloud-only, enabled and permanently assigned Global Administrator.' -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'RoleManagement.Read.Directory') }
}
