function Test-MpCAInvEmergency02 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-02',Title='Break-glass is cloud-only',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'No emergency accounts are configured.' -Evidence $accounts -Fix (Get-CAInvEmergencyNoneFix) }
        $evidence = @(foreach ($account in $accounts) {
            # An invited user has #EXT# in the user principal name and signs in with another tenant or a personal account.
            $external = [string]$account.userPrincipalName -like '*#EXT#*'
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true -or $external); External=$external; Enabled=$account.accountEnabled }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; 'Cloud-only' = $(if ($_.External) { 'No, external account' } else { -not $_.Synced }); Enabled = ($_.Enabled -eq $true) }
        })
        $expected = 'Every emergency account is cloud-only and enabled.'
        $raw = [pscustomobject]@{ Accounts = $accounts; Assessment = $evidence }
        # Not cloud-only: synchronized, or an external account.
        $synced = @($evidence | Where-Object Synced -eq $true)
        $disabled = @($evidence | Where-Object { $_.Synced -ne $true -and $_.Enabled -ne $true })
        $review = @($evidence | Where-Object { $_.Enabled -ne $true })
        if ($synced.Count -gt 0 -or $review.Count -gt 0) {
            $steps = @(
                if ($synced.Count -gt 0) { "Replace $(Format-CAInvFixName @($synced.User)): create a cloud-only account on your onmicrosoft domain (.onmicrosoft.com, or .onmicrosoft.us for US Government) with permanent Global Administrator and a security key, excluded from Conditional Access." }
                if ($synced.Count -gt 0) { 'Put the new account in `CAInventory.EmergencyAccountUpn` instead of the old one, and take the old one out of Global Administrator.' }
                if ($disabled.Count -gt 0) { "Go to **Entra ID** > **Users**, open $(Format-CAInvFixName @($disabled.User)) and enable the account. Sign in once to test it." }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'make every emergency account cloud-only and enabled.' -Steps $steps -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            $bad = @(@($synced.User) + @($review.User) | Select-Object -Unique)
            $affected = @($accounts | Where-Object { $_.userPrincipalName -in $bad } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            $facts = [ordered]@{}
            $external = @($synced | Where-Object External).Count
            $onPremises = $synced.Count - $external
            if ($onPremises -gt 0) { $facts['Risk'] = 'An outage in the on-premises or hybrid chain can take a synchronized account down too.' }
            if ($external -gt 0) { $facts['External account'] = 'It signs in with another tenant or a personal account, so you do not control whether it still works.' }
            $cause = @(if ($onPremises -gt 0) { 'synchronized from on-premises' }; if ($external -gt 0) { $(if ($external -eq 1 -and $onPremises -eq 0) { 'an external account' } elseif ($onPremises -eq 0) { 'external accounts' } else { 'external' }) }) -join ' or '
            if ($synced.Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary "$($synced.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($synced.Count -eq 1) { 'is' } else { 'are' }) $cause." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix }
            return Complete-CAInvTest -Passed $false -Summary "No emergency account is synchronized, but $($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($review.Count -eq 1) { 'is' } else { 'are' }) disabled." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account is cloud-only and enabled.' -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All') }
}
