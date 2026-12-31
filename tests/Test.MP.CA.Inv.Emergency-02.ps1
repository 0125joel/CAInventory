function Test-MpCAInvEmergency02 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-02',Title='Break-glass is cloud-only',Product='entra',Feature='roles',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'No emergency accounts are configured.' -Fix (Get-CAInvEmergencyNoneFix) }
        $via = $null
        $ga = @()
        $rolesError = $null
        # Roles that cannot be read never hide an account that is synchronized, external or disabled.
        try { $ga = @(Get-CAInvPermanentGlobalAdminId -ViaGroup ([ref]$via)) }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $rolesError = $_
            $via = [pscustomobject]@{ Unproven = @(); Unread = @([string]$_.Exception.Message) }
        }
        $evidence = @(foreach ($account in $accounts) {
            # An invited user has #EXT# in the user principal name and signs in with another tenant or a personal account.
            $external = [string]$account.userPrincipalName -like '*#EXT#*'
            [pscustomobject]@{ User=$account.userPrincipalName; Synced=($account.onPremisesSyncEnabled -eq $true -or $external); External=$external; Enabled=$account.accountEnabled; PermanentGlobalAdmin=$(if ($account.id -in $ga) { $true } elseif ($account.id -in $via.Unproven) { 'Through a group' } elseif ($via.Unread.Count -gt 0) { 'Not known' } else { $false }) }
        })
        $rows = @($evidence | ForEach-Object {
            [pscustomobject]@{ User = $_.User; 'Cloud-only' = $(if ($_.External) { 'No, external account' } else { -not $_.Synced }); Enabled = ($_.Enabled -eq $true); 'Permanent Global Administrator' = $_.PermanentGlobalAdmin }
        })
        $expected = 'Every emergency account is cloud-only, enabled and has a permanent (not PIM-eligible) Global Administrator assignment.'
        $raw = [pscustomobject]@{ Accounts = $accounts; PermanentGlobalAdminIds = $ga; Assessment = $evidence }
        # Not cloud-only: synchronized, or an external account.
        $synced = @($evidence | Where-Object Synced -eq $true)
        $disabled = @($evidence | Where-Object { $_.Synced -ne $true -and $_.Enabled -ne $true })
        $noGa = @($evidence | Where-Object { $_.Synced -ne $true -and $_.PermanentGlobalAdmin -is [bool] -and -not $_.PermanentGlobalAdmin })
        $review = @($evidence | Where-Object { $_.Enabled -ne $true -or ($_.PermanentGlobalAdmin -is [bool] -and -not $_.PermanentGlobalAdmin) })
        if ($synced.Count -gt 0 -or $review.Count -gt 0) {
            # Without PIM there is no PIM page: the role is assigned under Roles & admins.
            $pim = Test-CAInvPimAvailable
            $steps = @(
                if ($synced.Count -gt 0) { "Replace $(Format-CAInvFixName @($synced.User)): create a cloud-only account on your onmicrosoft domain (.onmicrosoft.com, or .onmicrosoft.us for US Government) with permanent Global Administrator and a security key, excluded from Conditional Access." }
                if ($synced.Count -gt 0) { 'Put the new account in `CAInventory.EmergencyAccountUpn` instead of the old one, and take the old one out of Global Administrator.' }
                if ($disabled.Count -gt 0) { "Go to **Entra ID** > **Users**, open $(Format-CAInvFixName @($disabled.User)) and enable the account. Sign in once to test it." }
                if ($noGa.Count -gt 0 -and -not $pim) { "Go to **Entra ID** > **Roles & admins**, open **Global Administrator**, select **Add assignments** and add $(Format-CAInvFixName @($noGa.User))." }
                elseif ($noGa.Count -gt 0) { "Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and give $(Format-CAInvFixName @($noGa.User)) an **Active**, **Permanently assigned** Global Administrator assignment." }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'make every emergency account cloud-only, enabled and permanently Global Administrator.' -Steps $steps -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            $bad = @(@($synced.User) + @($review.User) | Select-Object -Unique)
            $affected = @($accounts | Where-Object { $_.userPrincipalName -in $bad } | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.userPrincipalName } })
            $facts = [ordered]@{}
            $external = @($synced | Where-Object External).Count
            $onPremises = $synced.Count - $external
            if ($onPremises -gt 0) { $facts['Risk'] = 'An outage in the on-premises or hybrid chain can take a synchronized account down too.' }
            if ($external -gt 0) { $facts['External account'] = 'It signs in with another tenant or a personal account, so you do not control whether it still works.' }
            if ($via.Unread.Count -gt 0) { $facts['Not checked'] = "Who holds Global Administrator: $($via.Unread[0])" }
            $cause = @(if ($onPremises -gt 0) { 'synchronized from on-premises' }; if ($external -gt 0) { $(if ($external -eq 1 -and $onPremises -eq 0) { 'an external account' } elseif ($onPremises -eq 0) { 'external accounts' } else { 'external' }) }) -join ' or '
            if ($synced.Count -gt 0) { return Complete-CAInvTest -Passed $false -Summary "$($synced.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($synced.Count -eq 1) { 'is' } else { 'are' }) $cause." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix }
            return Complete-CAInvTest -Passed $false -Summary "No emergency account is synchronized, but $($review.Count) of $(Format-CAInvCount $evidence.Count 'emergency account') $(if ($review.Count -eq 1) { 'is' } else { 'are' }) disabled or not permanently Global Administrator." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $raw -Fix $fix
        }
        $grouped = @($evidence | Where-Object { 'Through a group' -eq $_.PermanentGlobalAdmin })
        if ($grouped.Count -gt 0) {
            $names = Format-CAInvFixName @($grouped.User)
            $fix = Format-CAInvFix -Goal "make sure $names keeps Global Administrator when PIM fails." -Steps @(
                'Go to **ID Governance** > **Privileged Identity Management** > **Groups** and open the group that holds Global Administrator. Is it not listed there? Then its memberships are permanent.'
                "Is the membership of $names permanent and active? Then nothing is wrong. Otherwise assign the role to the account itself."
                'This check cannot read PIM for Groups, so it stays Investigate while the role comes through a group.'
            ) -Link ([ordered]@{ 'Manage emergency access accounts' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access' })
            return Complete-CAInvTest -Investigate -Summary "$(Format-CAInvCount $grouped.Count 'emergency account') $(if ($grouped.Count -eq 1) { 'holds' } else { 'hold' }) Global Administrator through a group. With PIM that membership can be temporary." -Table $rows -Expected $expected -Evidence $raw -Fix $fix
        }
        if ($rolesError) { throw $rolesError }
        if (@($evidence | Where-Object { 'Not known' -eq $_.PermanentGlobalAdmin }).Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Group members not read' -Summary 'A group that holds Global Administrator could not be read, so the assignment of every emergency account cannot be proven.' -Table $rows -Fact ([ordered]@{ 'Not read' = ($via.Unread -join ' ') }) -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'GroupMember.Read.All')
        }
        Complete-CAInvTest -Passed $true -Summary 'Every emergency account is cloud-only, enabled and permanently assigned Global Administrator.' -Table $rows -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency-account readiness data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'User.Read.All', 'RoleManagement.Read.Directory') }
}
